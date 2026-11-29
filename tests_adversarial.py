"""
CS3002 Information Security - Adversarial Security Demonstration Suite
This suite executes and validates the system's defenses against the 7 mandatory attack scenarios:
1. Unauthorized document access
2. Identifier manipulation (IDOR)
3. Storage exposure
4. Document modification (Ciphertext tampering)
5. Privilege misuse
6. Permission revocation
7. Audit tampering
"""
import io
import os
import pytest
from app import create_app
from models import db, Document, AuditLog

@pytest.fixture
def client(tmp_path):
    storage_dir = str(tmp_path / "adversarial_storage")
    os.makedirs(storage_dir, exist_ok=True)

    test_config = {
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "SECRET_KEY": "adversarial-suite-secret-key",
        "MASTER_KEK_HEX": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "STORAGE_FOLDER": storage_dir
    }
    app = create_app(test_config)
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client

# Helper fixtures
def create_test_users(client):
    """Creates admin, alice (owner), and mallory (adversary)."""
    client.post("/api/auth/register", json={"username": "admin", "email": "admin@sec.edu", "password": "AdminPassword123!", "role": "admin"})
    client.post("/api/auth/register", json={"username": "alice", "email": "alice@sec.edu", "password": "AlicePassword123!"})
    client.post("/api/auth/register", json={"username": "mallory", "email": "mallory@attacker.com", "password": "MalloryPassword123!"})

def upload_sample_doc(client, username="alice", filename="confidential_thesis.pdf", content=b"TOP SECRET RESEARCH THESIS"):
    client.post("/api/auth/login", json={"username_or_email": username, "password": "AlicePassword123!"})
    res = client.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(content), filename)},
        content_type="multipart/form-data"
    )
    return res.json["document"]["id"]


# ==============================================================================
# SCENARIO 1: Unauthorized Document Access
# Threat: An unauthenticated or unauthorized user attempts to view/download a file.
# ==============================================================================
def test_scenario_1_unauthorized_access(client):
    create_test_users(client)
    doc_id = upload_sample_doc(client)

    # 1. Unauthenticated request (no session cookie)
    client.post("/api/auth/logout")
    resp_no_auth = client.get(f"/api/documents/{doc_id}/download")
    assert resp_no_auth.status_code == 401
    assert "Authentication required" in resp_no_auth.json["error"]

    # 2. Authenticated as adversary (Mallory) who has no access grant
    client.post("/api/auth/login", json={"username_or_email": "mallory", "password": "MalloryPassword123!"})
    resp_unauth = client.get(f"/api/documents/{doc_id}/download")
    assert resp_unauth.status_code == 403
    assert "Access denied" in resp_unauth.json["error"]


# ==============================================================================
# SCENARIO 2: Identifier Manipulation (IDOR)
# Threat: Mallory alters URL parameters or document IDs to probe for other files.
# ==============================================================================
def test_scenario_2_identifier_manipulation_idor(client):
    create_test_users(client)
    alice_doc_id = upload_sample_doc(client, username="alice")

    # Mallory logs in and uploads her own file
    client.post("/api/auth/login", json={"username_or_email": "mallory", "password": "MalloryPassword123!"})
    mallory_doc_resp = client.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(b"Mallory's innocent file"), "mallory_file.txt")},
        content_type="multipart/form-data"
    )
    mallory_doc_id = mallory_doc_resp.json["document"]["id"]

    # Mallory verifies she can access her own file
    own_res = client.get(f"/api/documents/{mallory_doc_id}/download")
    assert own_res.status_code == 200

    # IDOR Attack: Mallory substitutes her doc ID with Alice's doc ID in the request
    idor_res = client.get(f"/api/documents/{alice_doc_id}")
    assert idor_res.status_code == 403

    idor_dl_res = client.get(f"/api/documents/{alice_doc_id}/download")
    assert idor_dl_res.status_code == 403
    assert "Access denied" in idor_dl_res.json["error"]


# ==============================================================================
# SCENARIO 3: Storage Exposure
# Threat: Attacker steals disk storage volume or gains OS read access to /storage/docs.
# What can be learned? Only opaque UUID filenames and high-entropy ciphertext.
# What cannot be learned? Original filenames, contents, mime-types, or keys.
# ==============================================================================
def test_scenario_3_storage_exposure(client):
    create_test_users(client)
    secret_bytes = b"PROPRIETARY ALGORITHM PATENT - RESTRICTED DISTRIBUTION"
    doc_id = upload_sample_doc(client, content=secret_bytes)

    with client.application.app_context():
        doc = db.session.get(Document, doc_id)
        storage_file = doc.storage_path

        # 1. Filename is opaque UUID, not 'confidential_thesis.pdf'
        basename = os.path.basename(storage_file)
        assert basename == f"{doc_id}.enc"
        assert "confidential" not in basename

        # 2. Disk content inspection
        with open(storage_file, "rb") as f:
            raw_disk_data = f.read()

        # Secret plaintext MUST NOT exist anywhere in disk file
        assert secret_bytes not in raw_disk_data
        # Length matches ciphertext, zero leakage
        assert len(raw_disk_data) == len(secret_bytes)


# ==============================================================================
# SCENARIO 4: Document Modification (Ciphertext / Bit-Flipping Tampering)
# Threat: An adversary with disk access alters the stored file outside the application.
# ==============================================================================
def test_scenario_4_document_modification_tamper(client):
    create_test_users(client)
    doc_id = upload_sample_doc(client)

    storage_path = None
    with client.application.app_context():
        doc = db.session.get(Document, doc_id)
        storage_path = doc.storage_path

    # Adversary flips 1 byte inside the stored ciphertext file on disk
    with open(storage_path, "r+b") as f:
        byte = f.read(1)
        f.seek(0)
        f.write(bytes([byte[0] ^ 0xAA]))

    # Alice attempts to download her modified document
    client.post("/api/auth/login", json={"username_or_email": "alice", "password": "AlicePassword123!"})
    tamper_resp = client.get(f"/api/documents/{doc_id}/download")
    
    # Must immediately fail with 422 Unprocessable Entity
    assert tamper_resp.status_code == 422
    assert "Tamper detected!" in tamper_resp.json["error"]


# ==============================================================================
# SCENARIO 5: Privilege Misuse
# Threat: A VIEWER attempts operations reserved for the OWNER (e.g. Delete or Share).
# ==============================================================================
def test_scenario_5_privilege_misuse(client):
    create_test_users(client)
    doc_id = upload_sample_doc(client)

    # Alice shares doc with Mallory as VIEWER
    client.post(f"/api/documents/{doc_id}/share", json={
        "username": "mallory",
        "permission_level": "VIEWER"
    })

    # Mallory logs in
    client.post("/api/auth/login", json={"username_or_email": "mallory", "password": "MalloryPassword123!"})

    # Privilege Misuse 1: Mallory attempts to delete Alice's file
    del_attempt = client.delete(f"/api/documents/{doc_id}")
    assert del_attempt.status_code == 403
    assert "Only the document OWNER" in del_attempt.json["error"]

    # Privilege Misuse 2: Mallory attempts to share Alice's file with someone else
    share_attempt = client.post(f"/api/documents/{doc_id}/share", json={
        "username": "admin",
        "permission_level": "EDITOR"
    })
    assert share_attempt.status_code == 403
    assert "Only the document OWNER" in share_attempt.json["error"]


# ==============================================================================
# SCENARIO 6: Permission Revocation
# Threat: User accesses document after their permission has been revoked.
# ==============================================================================
def test_scenario_6_permission_revocation(client):
    create_test_users(client)
    doc_id = upload_sample_doc(client)

    # 1. Alice shares with Mallory (VIEW + DOWNLOAD)
    client.post(f"/api/documents/{doc_id}/share", json={"username": "mallory", "permissions": ["VIEW", "DOWNLOAD"]})

    # 2. Mallory can access and download
    client.post("/api/auth/login", json={"username_or_email": "mallory", "password": "MalloryPassword123!"})
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 200

    # 3. Alice instantly revokes Mallory's access
    client.post("/api/auth/login", json={"username_or_email": "alice", "password": "AlicePassword123!"})
    revoke_res = client.post(f"/api/documents/{doc_id}/revoke", json={"username": "mallory"})
    assert revoke_res.status_code == 200

    # 4. Mallory attempts to download again immediately after revocation
    client.post("/api/auth/login", json={"username_or_email": "mallory", "password": "MalloryPassword123!"})
    post_revoke_dl = client.get(f"/api/documents/{doc_id}/download")
    assert post_revoke_dl.status_code == 403
    assert "Access denied" in post_revoke_dl.json["error"]


# ==============================================================================
# SCENARIO 7: Audit Tampering
# Threat: An adversary alters an audit log row or attempts to delete audit records.
# ==============================================================================
def test_scenario_7_audit_tampering(client):
    create_test_users(client)
    upload_sample_doc(client)

    # 1. Admin verifies audit log starts intact
    client.post("/api/auth/login", json={"username_or_email": "admin", "password": "AdminPassword123!"})
    pre_verify = client.get("/api/audit/verify-integrity")
    assert pre_verify.status_code == 200
    assert pre_verify.json["integrity_verified"] is True

    # 2. Malicious DBA modifies an audit row (e.g. changes action or IP)
    with client.application.app_context():
        row = AuditLog.query.order_by(AuditLog.id.asc()).first()
        row.ip_address = "192.168.1.99"  # Tamper with IP address
        db.session.commit()

    # 3. Admin verification routine catches the exact altered record
    post_verify = client.get("/api/audit/verify-integrity")
    assert post_verify.status_code == 409
    assert post_verify.json["integrity_verified"] is False
    assert "Tampered record content detected" in post_verify.json["message"]
    assert post_verify.json["tampered_record"]["id"] == 1

