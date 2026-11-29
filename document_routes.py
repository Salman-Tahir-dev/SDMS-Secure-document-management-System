import os
import uuid
import io
import base64
from flask import Blueprint, request, jsonify, send_file, current_app, Response
from markupsafe import escape
from werkzeug.utils import secure_filename
from docx import Document as DocxDocument
from docx.oxml.text.paragraph import CT_P
from docx.oxml.table import CT_Tbl
from docx.text.paragraph import Paragraph
from docx.table import Table
from models import db, Document, DocumentAccess, User
from auth_middleware import login_required, get_current_user, get_client_ip
from crypto_engine import CryptoEngine
from audit_service import AuditLogger

doc_bp = Blueprint("documents", __name__, url_prefix="/api/documents")

def get_master_kek() -> bytes:
    """Retrieves 32-byte Master KEK from config."""
    kek_hex = current_app.config.get("MASTER_KEK_HEX")
    if not kek_hex or len(kek_hex) != 64:
        raise RuntimeError("MASTER_KEK_HEX must be a valid 64-character (32-byte) hex string.")
    return bytes.fromhex(kek_hex)


@doc_bp.route("/upload", methods=["POST"])
@login_required
def upload_document():
    """
    Accepts multipart/form-data upload:
    - Reads plaintext into memory (never saves raw plaintext to disk).
    - Computes SHA-512 baseline.
    - Generates random 256-bit DEK and encrypts via AES-256-GCM.
    - Encrypts DEK under Master KEK.
    - Saves encrypted bytes to disk under an opaque UUID: /storage/docs/<uuid>.enc.
    - Creates Document & DocumentAccess (OWNER) records in DB.
    """
    if "file" not in request.files:
        return jsonify({"error": "No file part in the request."}), 400

    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({"error": "No selected file."}), 400

    filename = secure_filename(file.filename)
    if not filename:
        filename = f"document_{uuid.uuid4().hex[:8]}.bin"

    plaintext_data = file.read()
    file_size = len(plaintext_data)

    if file_size == 0:
        return jsonify({"error": "Cannot upload an empty file."}), 400

    current_user = get_current_user()
    master_kek = get_master_kek()

    # Cryptographic Envelope
    doc_uuid = str(uuid.uuid4())
    dek = CryptoEngine.generate_key()
    encrypted_dek_str = CryptoEngine.encrypt_dek(dek, master_kek)

    crypto_result = CryptoEngine.encrypt_file(plaintext_data, dek)
    
    # Storage isolation: save solely the ciphertext under an opaque uuid
    storage_folder = current_app.config["STORAGE_FOLDER"]
    storage_filename = f"{doc_uuid}.enc"
    storage_path = os.path.join(storage_folder, storage_filename)

    with open(storage_path, "wb") as f:
        f.write(crypto_result["ciphertext"])

    # Create Database metadata
    document = Document(
        id=doc_uuid,
        original_filename=filename,
        storage_path=storage_path,
        mime_type=file.content_type or "application/octet-stream",
        file_size_bytes=file_size,
        plaintext_sha512=crypto_result["plaintext_sha512"],
        encryption_iv_hex=crypto_result["iv_hex"],
        gcm_auth_tag_hex=crypto_result["auth_tag_hex"],
        encrypted_dek_hex=encrypted_dek_str,
        owner_id=current_user.id
    )

    # Automatically grant OWNER permission in DAC table
    owner_access = DocumentAccess(
        document_id=doc_uuid,
        user_id=current_user.id,
        permission_level="OWNER",
        can_view=True,
        can_download=True,
        can_edit=True
    )

    db.session.add(document)
    db.session.add(owner_access)
    db.session.commit()

    AuditLogger.log_event(
        action="DOCUMENT_UPLOAD",
        user_id=current_user.id,
        target_doc_id=doc_uuid,
        ip_address=get_client_ip(),
        details=f"Uploaded encrypted file '{filename}', size={file_size} bytes"
    )

    return jsonify({
        "message": "Document encrypted and uploaded successfully.",
        "document": document.to_dict()
    }), 201


@doc_bp.route("/my-vault", methods=["GET"])
@login_required
def get_my_vault():
    """Returns all non-deleted documents owned by current user."""
    current_user = get_current_user()
    docs = Document.query.filter_by(owner_id=current_user.id, is_deleted=False).order_by(Document.created_at.desc()).all()
    return jsonify({"documents": [d.to_dict() for d in docs]}), 200

def verify_document_capability(document_id: str, user_id: int, capability: str = None):
    """
    Checks active, non-revoked, non-expired DAC access and required capability ('view', 'download', 'edit').
    Returns (doc, access, error_response, status_code).
    """
    access = DocumentAccess.query.filter_by(
        document_id=document_id,
        user_id=user_id,
        revoked=False
    ).first()

    if not access:
        AuditLogger.log_event(
            action="DOCUMENT_ACCESS_UNAUTHORIZED",
            user_id=user_id,
            target_doc_id=document_id,
            ip_address=get_client_ip(),
            details=f"Access denied on {capability or 'metadata'} attempt (IDOR/Unauthorized)"
        )
        return None, None, jsonify({"error": "Access denied. You do not have permission to access this document."}), 403

    if access.is_expired():
        AuditLogger.log_event(
            action="DOCUMENT_ACCESS_EXPIRED",
            user_id=user_id,
            target_doc_id=document_id,
            ip_address=get_client_ip(),
            details=f"Access denied: permission expired at {access.expires_at.isoformat()}"
        )
        return None, None, jsonify({"error": "Access denied. Your permission for this document has expired."}), 403

    if access.permission_level != "OWNER" and capability:
        cap_map = {
            "view": (access.can_view, "VIEW"),
            "download": (access.can_download, "DOWNLOAD"),
            "edit": (access.can_edit, "EDITOR/REPLACE"),
        }
        allowed, label = cap_map.get(capability, (False, capability.upper()))
        if not allowed:
            AuditLogger.log_event(
                action=f"DOCUMENT_{capability.upper()}_UNAUTHORIZED",
                user_id=user_id,
                target_doc_id=document_id,
                ip_address=get_client_ip(),
                details=f"Privilege misuse: missing {label} permission"
            )
            return None, None, jsonify({"error": f"Access denied. You do not have {label} permission for this document."}), 403

    doc = db.session.get(Document, document_id)
    if not doc or doc.is_deleted:
        return None, None, jsonify({"error": "Document not found."}), 404

    return doc, access, None, None


def decrypt_document_bytes(doc: Document, current_user):
    """Decrypts document in memory and verifies AES-GCM tag + SHA-512 integrity."""
    if not os.path.exists(doc.storage_path):
        return None, jsonify({"error": "Encrypted file missing from storage."}), 500

    master_kek = get_master_kek()
    try:
        dek = CryptoEngine.decrypt_dek(doc.encrypted_dek_hex, master_kek)
    except ValueError as e:
        return None, jsonify({"error": str(e)}), 500

    with open(doc.storage_path, "rb") as f:
        ciphertext_bytes = f.read()

    try:
        plaintext_bytes = CryptoEngine.decrypt_file(
            ciphertext_bytes=ciphertext_bytes,
            dek=dek,
            iv_hex=doc.encryption_iv_hex,
            auth_tag_hex=doc.gcm_auth_tag_hex,
            expected_sha512=doc.plaintext_sha512
        )
        return plaintext_bytes, None, None
    except ValueError as e:
        AuditLogger.log_event(
            action="DOCUMENT_TAMPER_DETECTED",
            user_id=current_user.id,
            target_doc_id=doc.id,
            ip_address=get_client_ip(),
            details=f"Tamper detected: {str(e)}"
        )
        return None, jsonify({"error": "Tamper detected!", "details": str(e)}), 422


@doc_bp.route("/<document_id>", methods=["GET"])
@login_required
def get_document_metadata(document_id):
    """Retrieves document metadata if the user has active non-expired access."""
    current_user = get_current_user()
    doc, access, err_resp, code = verify_document_capability(document_id, current_user.id)
    if err_resp:
        return err_resp, code

    result = doc.to_dict()
    result["my_permission"] = access.permission_level
    result["permissions"] = access.get_permissions_list()
    result["expires_at"] = access.expires_at.isoformat() if access.expires_at else None
    return jsonify({"document": result}), 200


def render_docx_to_html(plaintext_bytes: bytes) -> str:
    """Renders a .docx file in memory to clean, XSS-safe HTML preserving paragraphs, headings, and tables."""
    doc_obj = DocxDocument(io.BytesIO(plaintext_bytes))
    parts = []
    for child in doc_obj.element.body.iterchildren():
        if isinstance(child, CT_P):
            p = Paragraph(child, doc_obj)
            text = escape(p.text or "")
            if not text.strip():
                parts.append("<div style='height:8px;'></div>")
                continue
            style_name = (p.style.name or "").lower() if p.style else ""
            if "heading 1" in style_name or "title" in style_name:
                parts.append(f"<h2 style='color:#c6f432;margin:14px 0 8px;font-size:1.25rem;'>{text}</h2>")
            elif "heading 2" in style_name:
                parts.append(f"<h3 style='color:#ffffff;margin:12px 0 6px;font-size:1.05rem;'>{text}</h3>")
            elif "heading" in style_name:
                parts.append(f"<h4 style='color:#e2e8f0;margin:10px 0 4px;font-size:0.98rem;'>{text}</h4>")
            else:
                parts.append(f"<p style='margin:0 0 8px;line-height:1.6;color:#e5e7eb;'>{text}</p>")
        elif isinstance(child, CT_Tbl):
            tbl = Table(child, doc_obj)
            rows_html = []
            for r_idx, row in enumerate(tbl.rows):
                cells_html = []
                tag = "th" if r_idx == 0 else "td"
                bg = "background:#1e2022;color:#c6f432;font-weight:600;" if r_idx == 0 else "color:#e5e7eb;"
                for cell in row.cells:
                    cell_text = escape(cell.text.strip())
                    cells_html.append(f"<{tag} style='border:1px solid #2e3236;padding:8px 10px;text-align:left;{bg}'>{cell_text}</{tag}>")
                rows_html.append(f"<tr>{''.join(cells_html)}</tr>")
            parts.append(f"<table style='width:100%;border-collapse:collapse;margin:12px 0;font-size:0.88rem;'>{''.join(rows_html)}</table>")
    return "".join(parts) or "<p style='color:#9ca3af;'>Document is empty.</p>"


def build_preview_payload(doc: Document, plaintext_bytes: bytes) -> dict:
    """Builds a safe in-memory preview payload without triggering file downloads."""
    filename = doc.original_filename or "document"
    lower_name = filename.lower()
    mime = (doc.mime_type or "").lower()

    if lower_name.endswith(".docx") or "wordprocessingml.document" in mime:
        try:
            return {"kind": "html", "html": render_docx_to_html(plaintext_bytes), "filename": filename}
        except Exception:
            return {"kind": "unsupported", "filename": filename, "message": "Unable to render DOCX preview. DOWNLOAD permission is required."}

    is_image = mime.startswith("image/") or lower_name.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"))
    if is_image:
        b64 = base64.b64encode(plaintext_bytes).decode("ascii")
        img_mime = mime if mime.startswith("image/") else "image/png"
        return {"kind": "image", "data_url": f"data:{img_mime};base64,{b64}", "filename": filename}

    is_pdf = mime == "application/pdf" or lower_name.endswith(".pdf")
    if is_pdf:
        b64 = base64.b64encode(plaintext_bytes).decode("ascii")
        return {"kind": "pdf", "data_url": f"data:application/pdf;base64,{b64}", "filename": filename}

    is_text = (
        mime.startswith("text/")
        or mime in ("application/json", "application/xml", "application/javascript")
        or lower_name.endswith((".txt", ".md", ".json", ".csv", ".log", ".py", ".js", ".html", ".css", ".xml", ".yaml", ".yml", ".ini", ".sql"))
    )
    if is_text:
        text = plaintext_bytes.decode("utf-8", errors="replace")
        return {"kind": "text", "text": text, "filename": filename}

    return {
        "kind": "unsupported",
        "filename": filename,
        "message": f"Inline preview is not supported for this binary format ({mime or 'binary'}). DOWNLOAD permission is required to save this file."
    }


@doc_bp.route("/<document_id>/view", methods=["GET"])
@login_required
def view_document(document_id):
    """
    Streams decrypted document for in-app or browser viewing (requires VIEW or OWNER):
    - Enforces DAC VIEW permission and expiry check.
    - Verifies GCM tag and SHA-512 plaintext integrity.
    - Never triggers file downloads when opened in browser or preview modal.
    """
    current_user = get_current_user()
    doc, _, err_resp, code = verify_document_capability(document_id, current_user.id, capability="view")
    if err_resp:
        return err_resp, code

    plaintext_bytes, err_resp, code = decrypt_document_bytes(doc, current_user)
    if err_resp:
        return err_resp, code

    AuditLogger.log_event(
        action="DOCUMENT_VIEW_SUCCESS",
        user_id=current_user.id,
        target_doc_id=document_id,
        ip_address=get_client_ip(),
        details=f"Viewed '{doc.original_filename}'"
    )

    if request.args.get("format") == "preview":
        resp = jsonify(build_preview_payload(doc, plaintext_bytes))
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        resp.headers["Pragma"] = "no-cache"
        return resp, 200

    # Direct browser navigation (Accept: text/html) -> render read-only HTML page so browser NEVER downloads the file
    accept_header = (request.headers.get("Accept") or "").lower()
    if "text/html" in accept_header and request.args.get("raw") != "1":
        preview = build_preview_payload(doc, plaintext_bytes)
        if preview["kind"] == "html":
            body_html = preview["html"]
        elif preview["kind"] == "text":
            body_html = f"<pre style='margin:0;white-space:pre-wrap;word-break:break-word;font-family:monospace;line-height:1.55;color:#e5e7eb;'>{escape(preview['text'])}</pre>"
        elif preview["kind"] == "image":
            body_html = f"<div style='text-align:center;'><img src='{preview['data_url']}' style='max-width:100%;border-radius:6px;'></div>"
        elif preview["kind"] == "pdf":
            body_html = f"<iframe src='{preview['data_url']}#toolbar=0' style='width:100%;height:78vh;border:none;border-radius:6px;background:#fff;'></iframe>"
        else:
            body_html = f"<p style='color:#9ca3af;text-align:center;padding:32px;'>{escape(preview['message'])}</p>"

        html_page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>{escape(doc.original_filename)} — Secure DMS Viewer</title>
</head>
<body style="margin:0;background:#0b0b0c;color:#ffffff;font-family:Inter,system-ui,sans-serif;padding:28px;">
  <div style="max-width:860px;margin:0 auto;background:#151515;border:1px solid #262626;border-radius:10px;padding:24px;">
    <div style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #262626;padding-bottom:14px;margin-bottom:18px;">
      <div>
        <h1 style="margin:0;font-size:1.3rem;">{escape(doc.original_filename)}</h1>
        <div style="font-size:0.8rem;color:#c6f432;margin-top:4px;">Decrypted in memory • Read-Only View • Cache-Control: no-store</div>
      </div>
      <a href="/" style="color:#c6f432;text-decoration:none;font-size:0.85rem;border:1px solid #333;padding:6px 12px;border-radius:6px;">Back to DMS</a>
    </div>
    <div>{body_html}</div>
  </div>
</body>
</html>"""
        response = Response(html_page, mimetype="text/html; charset=utf-8")
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    response = send_file(
        io.BytesIO(plaintext_bytes),
        mimetype=doc.mime_type or "application/octet-stream",
        as_attachment=False,
        download_name=doc.original_filename
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@doc_bp.route("/<document_id>/download", methods=["GET"])
@login_required
def download_document(document_id):
    """
    Downloads and decrypts document on the fly (requires DOWNLOAD or OWNER):
    - Enforces DAC DOWNLOAD permission and expiry check.
    - Verifies GCM tag and SHA-512 plaintext integrity.
    - Streams plaintext as attachment with no-cache headers.
    """
    current_user = get_current_user()
    doc, _, err_resp, code = verify_document_capability(document_id, current_user.id, capability="download")
    if err_resp:
        return err_resp, code

    plaintext_bytes, err_resp, code = decrypt_document_bytes(doc, current_user)
    if err_resp:
        return err_resp, code

    AuditLogger.log_event(
        action="DOCUMENT_DOWNLOAD_SUCCESS",
        user_id=current_user.id,
        target_doc_id=document_id,
        ip_address=get_client_ip(),
        details=f"Downloaded '{doc.original_filename}'"
    )

    response = send_file(
        io.BytesIO(plaintext_bytes),
        mimetype=doc.mime_type,
        as_attachment=True,
        download_name=doc.original_filename
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"
    return response


@doc_bp.route("/<document_id>/replace", methods=["POST", "PUT"])
@login_required
def replace_document(document_id):
    """
    Replaces an existing document's encrypted content (requires EDITOR/REPLACE or OWNER):
    - Enforces DAC edit permission and expiry check.
    - Re-encrypts with a fresh 256-bit DEK, fresh 96-bit IV, and new SHA-512 baseline.
    """
    current_user = get_current_user()
    doc, _, err_resp, code = verify_document_capability(document_id, current_user.id, capability="edit")
    if err_resp:
        return err_resp, code

    if "file" not in request.files:
        return jsonify({"error": "No file part in the request."}), 400

    file = request.files["file"]
    if not file or not file.filename:
        return jsonify({"error": "No selected file."}), 400

    plaintext_data = file.read()
    file_size = len(plaintext_data)
    if file_size == 0:
        return jsonify({"error": "Cannot upload an empty file."}), 400

    new_filename = secure_filename(file.filename) or doc.original_filename
    master_kek = get_master_kek()
    new_dek = CryptoEngine.generate_key()
    encrypted_dek_str = CryptoEngine.encrypt_dek(new_dek, master_kek)
    crypto_result = CryptoEngine.encrypt_file(plaintext_data, new_dek)

    with open(doc.storage_path, "wb") as f:
        f.write(crypto_result["ciphertext"])

    doc.original_filename = new_filename
    doc.mime_type = file.content_type or doc.mime_type
    doc.file_size_bytes = file_size
    doc.plaintext_sha512 = crypto_result["plaintext_sha512"]
    doc.encryption_iv_hex = crypto_result["iv_hex"]
    doc.gcm_auth_tag_hex = crypto_result["auth_tag_hex"]
    doc.encrypted_dek_hex = encrypted_dek_str
    db.session.commit()

    AuditLogger.log_event(
        action="DOCUMENT_REPLACE",
        user_id=current_user.id,
        target_doc_id=document_id,
        ip_address=get_client_ip(),
        details=f"Replaced file with '{new_filename}', size={file_size} bytes"
    )

    return jsonify({
        "message": "Document replaced and re-encrypted successfully.",
        "document": doc.to_dict()
    }), 200


@doc_bp.route("/<document_id>", methods=["DELETE"])
@login_required
def delete_document(document_id):
    """
    Deletes document. Only the OWNER can delete a document.
    Securely removes ciphertext from disk and marks doc is_deleted=True.
    """
    current_user = get_current_user()

    access = DocumentAccess.query.filter_by(
        document_id=document_id,
        user_id=current_user.id,
        revoked=False
    ).first()

    if not access or access.permission_level != "OWNER":
        return jsonify({"error": "Access denied. Only the document OWNER can delete this document."}), 403

    doc = db.session.get(Document, document_id)
    if not doc or doc.is_deleted:
        return jsonify({"error": "Document not found."}), 404

    # Remove ciphertext from disk
    if os.path.exists(doc.storage_path):
        os.remove(doc.storage_path)

    doc.is_deleted = True
    db.session.commit()

    AuditLogger.log_event(
        action="DOCUMENT_DELETE",
        user_id=current_user.id,
        target_doc_id=document_id,
        ip_address=get_client_ip(),
        details="Document deleted and encrypted storage purged"
    )

    return jsonify({"message": "Document deleted successfully."}), 200

