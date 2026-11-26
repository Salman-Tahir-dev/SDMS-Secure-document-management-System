from flask import Blueprint, request, jsonify
from models import db, Document, DocumentAccess, User
from auth_middleware import login_required, get_current_user, get_client_ip
from audit_service import AuditLogger

sharing_bp = Blueprint("sharing", __name__, url_prefix="/api/documents")

# Strict DAC Permission Hierarchy:
# OWNER: Can view, download, update, share, revoke, and delete.
# EDITOR: Can view, download, and update document content.
# VIEWER: Can view metadata and download document only.
VALID_PERMISSIONS = ["VIEWER", "EDITOR", "OWNER"]


def verify_owner_access(doc_id: str, user_id: int):
    """
    Enforces authorization: Only an active OWNER can manage sharing/revocation.
    Blocks IDOR, privilege misuse, and unauthorized grant attempts.
    """
    doc = db.session.get(Document, doc_id)
    if not doc or doc.is_deleted:
        return None, jsonify({"error": "Document not found."}), 404

    access = DocumentAccess.query.filter_by(
        document_id=doc_id,
        user_id=user_id,
        revoked=False
    ).first()

    if not access or access.permission_level != "OWNER":
        return None, jsonify({"error": "Access denied. Only the document OWNER can perform this operation."}), 403

    return doc, None, None


@sharing_bp.route("/<document_id>/share", methods=["POST"])
@login_required
def share_document(document_id):
    """
    Grants access (VIEWER or EDITOR) to a target user.
    - Enforces that requester is the active OWNER.
    - Validates target user exists and is not self.
    - Creates or un-revokes DocumentAccess record.
    """
    current_user = get_current_user()
    doc, err_resp, code = verify_owner_access(document_id, current_user.id)
    if err_resp:
        return err_resp, code

    data = request.get_json() or {}
    target_username = (data.get("username") or "").strip()
    target_email = (data.get("email") or "").strip().lower()
    permission_level = (data.get("permission_level") or "VIEWER").strip().upper()

    if permission_level not in ["VIEWER", "EDITOR"]:
        return jsonify({"error": "Invalid permission level. Must be 'VIEWER' or 'EDITOR'."}), 400

    target_user = None
    if target_username:
        target_user = User.query.filter_by(username=target_username).first()
    elif target_email:
        target_user = User.query.filter_by(email=target_email).first()

    if not target_user:
        return jsonify({"error": "Target user not found."}), 404

    if target_user.id == current_user.id:
        return jsonify({"error": "You already own this document."}), 400

    # Look for existing grant
    existing_grant = DocumentAccess.query.filter_by(
        document_id=document_id,
        user_id=target_user.id
    ).first()

    if existing_grant:
        existing_grant.permission_level = permission_level
        existing_grant.revoked = False
    else:
        new_grant = DocumentAccess(
            document_id=document_id,
            user_id=target_user.id,
            permission_level=permission_level,
            revoked=False
        )
        db.session.add(new_grant)

    db.session.commit()

    AuditLogger.log_event(
        action="DOCUMENT_SHARE",
        user_id=current_user.id,
        target_doc_id=document_id,
        ip_address=get_client_ip(),
        details=f"Shared doc with {target_user.username} as {permission_level}"
    )

    return jsonify({
        "message": f"Document successfully shared with {target_user.username}.",
        "shared_with": target_user.username,
        "permission_level": permission_level
    }), 200


@sharing_bp.route("/<document_id>/revoke", methods=["POST"])
@login_required
def revoke_access(document_id):
    """
    Instantly revokes access previously granted to a user.
    - Enforces that requester is the active OWNER.
    - Cannot revoke access from oneself (OWNER).
    - Sets revoked=True immediately in the DAC table.
    """
    current_user = get_current_user()
    doc, err_resp, code = verify_owner_access(document_id, current_user.id)
    if err_resp:
        return err_resp, code

    data = request.get_json() or {}
    target_user_id = data.get("user_id")
    target_username = (data.get("username") or "").strip()

    target_user = None
    if target_user_id:
        target_user = db.session.get(User, target_user_id)
    elif target_username:
        target_user = User.query.filter_by(username=target_username).first()

    if not target_user:
        return jsonify({"error": "Target user not found."}), 404

    if target_user.id == current_user.id:
        return jsonify({"error": "Cannot revoke access from the document OWNER."}), 400

    grant = DocumentAccess.query.filter_by(
        document_id=document_id,
        user_id=target_user.id,
        revoked=False
    ).first()

    if not grant:
        return jsonify({"error": "No active permission found for this user on this document."}), 404

    # Instant revocation
    grant.revoked = True
    db.session.commit()

    AuditLogger.log_event(
        action="DOCUMENT_REVOKE",
        user_id=current_user.id,
        target_doc_id=document_id,
        ip_address=get_client_ip(),
        details=f"Revoked access for user {target_user.username}"
    )

    return jsonify({
        "message": f"Access for user {target_user.username} has been permanently revoked.",
        "revoked_user": target_user.username,
        "document_id": document_id
    }), 200


@sharing_bp.route("/<document_id>/permissions", methods=["GET"])
@login_required
def list_permissions(document_id):
    """
    Lists all active access grants for a document.
    Restricted strictly to the OWNER.
    """
    current_user = get_current_user()
    doc, err_resp, code = verify_owner_access(document_id, current_user.id)
    if err_resp:
        return err_resp, code

    grants = DocumentAccess.query.filter_by(document_id=document_id).all()
    results = []
    for g in grants:
        u = db.session.get(User, g.user_id)
        results.append({
            "user_id": g.user_id,
            "username": u.username if u else "unknown",
            "permission_level": g.permission_level,
            "granted_at": g.granted_at.isoformat(),
            "revoked": g.revoked
        })

    return jsonify({
        "document_id": document_id,
        "permissions": results
    }), 200


@sharing_bp.route("/shared-with-me", methods=["GET"])
@login_required
def list_shared_documents():
    """Returns all documents that have been shared with the current user."""
    current_user = get_current_user()

    grants = DocumentAccess.query.filter(
        DocumentAccess.user_id == current_user.id,
        DocumentAccess.permission_level != "OWNER",
        DocumentAccess.revoked == False
    ).all()

    shared_docs = []
    for g in grants:
        doc = db.session.get(Document, g.document_id)
        if doc and not doc.is_deleted:
            owner = db.session.get(User, doc.owner_id)
            d = doc.to_dict()
            d["shared_by"] = owner.username if owner else "Unknown"
            d["my_permission"] = g.permission_level
            shared_docs.append(d)

    return jsonify({"shared_documents": shared_docs}), 200

