from flask import Blueprint, jsonify, request
from models import db, AuditLog
from auth_middleware import login_required, admin_required, get_client_ip
from audit_service import AuditLogger

audit_bp = Blueprint("audit", __name__, url_prefix="/api/audit")

@audit_bp.route("/logs", methods=["GET"])
@admin_required
def get_audit_logs():
    """
    Retrieves audit logs. Restricted strictly to Administrators.
    Principle of Least Privilege: Admin can see events, but NOT private document contents!
    """
    limit = min(int(request.args.get("limit", 100)), 500)
    logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(limit).all()
    return jsonify({
        "total_returned": len(logs),
        "logs": [log.to_dict() for log in logs]
    }), 200

@audit_bp.route("/verify-integrity", methods=["GET"])
@admin_required
def verify_logs():
    """
    Executes the cryptographic chain verification across all audit records.
    Returns whether the ledger is pristine or reports the tampered block ID.
    """
    is_valid, message, tampered_record = AuditLogger.verify_chain_integrity()
    return jsonify({
        "integrity_verified": is_valid,
        "message": message,
        "tampered_record": tampered_record
    }), (200 if is_valid else 409)

