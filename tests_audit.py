import pytest
from app import create_app
from models import db, AuditLog
from audit_service import AuditLogger

@pytest.fixture
def client(tmp_path):
    storage_dir = str(tmp_path / "test_storage")
    test_config = {
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "SECRET_KEY": "test-secret-key",
        "MASTER_KEK_HEX": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "STORAGE_FOLDER": storage_dir
    }
    app = create_app(test_config)
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client

def test_audit_hash_chain_and_tamper_detection(client):
    # 1. Create an admin user and a normal user
    client.post("/api/auth/register", json={"username": "superadmin", "email": "admin@sec.org", "password": "AdminPassword123!", "role": "admin"})
    client.post("/api/auth/register", json={"username": "alice", "email": "alice@sec.org", "password": "UserPassword123!"})

    # 2. Login as admin and verify initial chain integrity
    client.post("/api/auth/login", json={"username_or_email": "superadmin", "password": "AdminPassword123!"})
    
    verify_resp = client.get("/api/audit/verify-integrity")
    assert verify_resp.status_code == 200
    assert verify_resp.json["integrity_verified"] is True

    # 3. Fetch audit logs (should show USER_REGISTER and AUTH_LOGIN events)
    logs_resp = client.get("/api/audit/logs")
    assert logs_resp.status_code == 200
    logs = logs_resp.json["logs"]
    assert len(logs) >= 3

    # Check that prev_hash of first block equals genesis 128 zeros
    assert logs[-1]["prev_hash"] == "0" * 128
    # Check that block 2 points to block 1
    assert logs[-2]["prev_hash"] == logs[-1]["record_hash"]

    # 4. Non-admin user attempts to view audit logs -> MUST FAIL (403 Forbidden - Least Privilege)
    client.post("/api/auth/login", json={"username_or_email": "alice", "password": "UserPassword123!"})
    unauth_audit = client.get("/api/audit/logs")
    assert unauth_audit.status_code == 403

    # 5. ADVERSARIAL TAMPER TEST: Modify an audit row directly in the database!
    with client.application.app_context():
        # Attacker tries to change an action or hide an event in record #2
        target_record = AuditLog.query.filter_by(id=2).first()
        assert target_record is not None
        target_record.action = "COVERT_TAMPERED_ACTION"
        db.session.commit()

    # 6. Admin checks audit integrity -> MUST DETECT TAMPERING (409 Conflict)
    client.post("/api/auth/login", json={"username_or_email": "superadmin", "password": "AdminPassword123!"})
    tamper_verify = client.get("/api/audit/verify-integrity")
    assert tamper_verify.status_code == 409
    assert tamper_verify.json["integrity_verified"] is False
    assert "Tampered record content detected" in tamper_verify.json["message"]
    assert tamper_verify.json["tampered_record"]["id"] == 2

