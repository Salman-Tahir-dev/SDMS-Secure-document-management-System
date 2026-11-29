import io
import os
import pytest
from app import create_app
from models import db, Document, DocumentAccess

@pytest.fixture
def client(tmp_path):
    storage_dir = str(tmp_path / "test_storage")
    os.makedirs(storage_dir, exist_ok=True)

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

def test_access_control_sharing_and_instant_revocation(client):
    # 1. Create User 1 (Alice - Owner) and User 2 (Bob - Recipient)
    client.post("/api/auth/register", json={"username": "alice", "email": "alice@fast.edu.pk", "password": "Password123"})
    client.post("/api/auth/register", json={"username": "bob", "email": "bob@fast.edu.pk", "password": "Password123"})

    # 2. Login as Alice and upload a confidential document
    client.post("/api/auth/login", json={"username_or_email": "alice", "password": "Password123"})
    upload_resp = client.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(b"Confidential Report for Alice"), "report.pdf")},
        content_type="multipart/form-data"
    )
    doc_id = upload_resp.json["document"]["id"]

    # 3. Bob attempts unauthorized access (IDOR attempt before sharing) -> MUST BE 403
    client.post("/api/auth/login", json={"username_or_email": "bob", "password": "Password123"})
    bob_unauth_dl = client.get(f"/api/documents/{doc_id}/download")
    assert bob_unauth_dl.status_code == 403
    assert "Access denied" in bob_unauth_dl.json["error"]

    # 4. Bob attempts to share Alice's document (Privilege Misuse attempt) -> MUST BE 403
    bob_share_attempt = client.post(f"/api/documents/{doc_id}/share", json={
        "username": "bob",
        "permission_level": "VIEWER"
    })
    assert bob_share_attempt.status_code == 403
    assert "Only the document OWNER" in bob_share_attempt.json["error"]

    # 5. Alice logs back in and shares the document with Bob with VIEW only (no DOWNLOAD, no EDITOR)
    client.post("/api/auth/login", json={"username_or_email": "alice", "password": "Password123"})
    share_resp = client.post(f"/api/documents/{doc_id}/share", json={
        "username": "bob",
        "permissions": ["VIEW"]
    })
    assert share_resp.status_code == 200
    assert share_resp.json["permissions"] == ["VIEW"]

    # 6. Bob logs in: can VIEW in-app, but CANNOT download or replace
    client.post("/api/auth/login", json={"username_or_email": "bob", "password": "Password123"})

    shared_list_resp = client.get("/api/documents/shared-with-me")
    assert shared_list_resp.status_code == 200
    assert len(shared_list_resp.json["shared_documents"]) == 1

    bob_view_resp = client.get(f"/api/documents/{doc_id}/view")
    assert bob_view_resp.status_code == 200
    assert bob_view_resp.data == b"Confidential Report for Alice"

    bob_dl_resp = client.get(f"/api/documents/{doc_id}/download")
    assert bob_dl_resp.status_code == 403
    assert "DOWNLOAD" in bob_dl_resp.json["error"]

    bob_replace_resp = client.post(
        f"/api/documents/{doc_id}/replace",
        data={"file": (io.BytesIO(b"Tampered"), "report.pdf")},
        content_type="multipart/form-data"
    )
    assert bob_replace_resp.status_code == 403

    # 7. Bob attempts to delete the document (Privilege Misuse - VIEWER cannot delete) -> MUST BE 403
    bob_delete_resp = client.delete(f"/api/documents/{doc_id}")
    assert bob_delete_resp.status_code == 403
    assert "Only the document OWNER" in bob_delete_resp.json["error"]

    # 7b. Alice grants Bob VIEW + DOWNLOAD + EDITOR, Bob downloads and replaces, then test expiry
    client.post("/api/auth/login", json={"username_or_email": "alice", "password": "Password123"})
    client.post(f"/api/documents/{doc_id}/share", json={
        "username": "bob",
        "permissions": ["VIEW", "DOWNLOAD", "EDITOR"]
    })
    client.post("/api/auth/login", json={"username_or_email": "bob", "password": "Password123"})
    assert client.get(f"/api/documents/{doc_id}/download").status_code == 200
    replace_ok = client.post(
        f"/api/documents/{doc_id}/replace",
        data={"file": (io.BytesIO(b"Updated Report v2"), "report_v2.pdf")},
        content_type="multipart/form-data"
    )
    assert replace_ok.status_code == 200
    assert client.get(f"/api/documents/{doc_id}/view").data == b"Updated Report v2"

    # 7c. Alice sets an expired date -> Bob is immediately denied access
    client.post("/api/auth/login", json={"username_or_email": "alice", "password": "Password123"})
    client.post(f"/api/documents/{doc_id}/share", json={
        "username": "bob",
        "permissions": ["VIEW", "DOWNLOAD"],
        "expires_at": "2020-01-01T00:00:00Z"
    })
    client.post("/api/auth/login", json={"username_or_email": "bob", "password": "Password123"})
    expired_view = client.get(f"/api/documents/{doc_id}/view")
    assert expired_view.status_code == 403
    assert "expired" in expired_view.json["error"].lower()

    # 8. Alice revokes Bob's access
    client.post("/api/auth/login", json={"username_or_email": "alice", "password": "Password123"})
    revoke_resp = client.post(f"/api/documents/{doc_id}/revoke", json={"username": "bob"})
    assert revoke_resp.status_code == 200
    assert "permanently revoked" in revoke_resp.json["message"]

    # 9. Bob immediately tries to download again (Revocation Defense) -> MUST FAIL 403
    client.post("/api/auth/login", json={"username_or_email": "bob", "password": "Password123"})
    bob_post_revoke_dl = client.get(f"/api/documents/{doc_id}/download")
    assert bob_post_revoke_dl.status_code == 403
    assert "Access denied" in bob_post_revoke_dl.json["error"]

