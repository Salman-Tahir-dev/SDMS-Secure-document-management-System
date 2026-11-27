import os
import uuid
import io
from flask import Blueprint, request, jsonify, send_file, current_app
from werkzeug.utils import secure_filename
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
        permission_level="OWNER"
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

@doc_bp.route("/<document_id>", methods=["GET"])
@login_required
def get_document_metadata(document_id):
    """Retrieves document metadata if the user has active access."""
    current_user = get_current_user()

    # Check DAC permission
    access = DocumentAccess.query.filter_by(
        document_id=document_id,
        user_id=current_user.id,
        revoked=False
    ).first()

    if not access:
        return jsonify({"error": "Access denied or document does not exist."}), 403

    doc = db.session.get(Document, document_id)
    if not doc or doc.is_deleted:
        return jsonify({"error": "Document not found."}), 404

    result = doc.to_dict()
    result["my_permission"] = access.permission_level
    return jsonify({"document": result}), 200


@doc_bp.route("/<document_id>/download", methods=["GET"])
@login_required
def download_document(document_id):
    """
    Downloads and decrypts document on the fly:
    - Enforces DAC permission check.
    - Decrypts DEK using Master KEK.
    - Reads ciphertext from disk.
    - Verifies GCM tag and SHA-512 plaintext integrity.
    - Streams plaintext into response buffer with no-cache headers.
    """
    current_user = get_current_user()

    # Enforce DAC access (OWNER, EDITOR, VIEWER)
    access = DocumentAccess.query.filter_by(
        document_id=document_id,
        user_id=current_user.id,
        revoked=False
    ).first()

    if not access:
        AuditLogger.log_event(
            action="DOCUMENT_DOWNLOAD_UNAUTHORIZED",
            user_id=current_user.id,
            target_doc_id=document_id,
            ip_address=get_client_ip(),
            details="Access denied on download attempt (IDOR/Unauthorized)"
        )
        return jsonify({"error": "Access denied. You do not have permission to download this document."}), 403

    doc = db.session.get(Document, document_id)
    if not doc or doc.is_deleted:
        return jsonify({"error": "Document not found."}), 404

    if not os.path.exists(doc.storage_path):
        return jsonify({"error": "Encrypted file missing from storage."}), 500

    master_kek = get_master_kek()

    # Decrypt DEK
    try:
        dek = CryptoEngine.decrypt_dek(doc.encrypted_dek_hex, master_kek)
    except ValueError as e:
        return jsonify({"error": str(e)}), 500

    # Read ciphertext
    with open(doc.storage_path, "rb") as f:
        ciphertext_bytes = f.read()

    # Decrypt and verify integrity (AES-GCM tag + SHA-512)
    try:
        plaintext_bytes = CryptoEngine.decrypt_file(
            ciphertext_bytes=ciphertext_bytes,
            dek=dek,
            iv_hex=doc.encryption_iv_hex,
            auth_tag_hex=doc.gcm_auth_tag_hex,
            expected_sha512=doc.plaintext_sha512
        )
    except ValueError as e:
        # Tamper detected! Return 422 Unprocessable Entity
        AuditLogger.log_event(
            action="DOCUMENT_TAMPER_DETECTED",
            user_id=current_user.id,
            target_doc_id=document_id,
            ip_address=get_client_ip(),
            details=f"Tamper detected: {str(e)}"
        )
        return jsonify({
            "error": "Tamper detected!",
            "details": str(e)
        }), 422

    # Log successful download
    AuditLogger.log_event(
        action="DOCUMENT_DOWNLOAD_SUCCESS",
        user_id=current_user.id,
        target_doc_id=document_id,
        ip_address=get_client_ip(),
        details=f"Downloaded '{doc.original_filename}'"
    )

    # Stream in memory directly to client
    file_stream = io.BytesIO(plaintext_bytes)
    response = send_file(
        file_stream,
        mimetype=doc.mime_type,
        as_attachment=True,
        download_name=doc.original_filename
    )
    # Defense against client/proxy caching of confidential data
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"
    return response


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

