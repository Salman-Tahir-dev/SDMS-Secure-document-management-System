import io
import os
import pytest
from app import create_app
from models import db, Document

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

def test_document_upload_encryption_and_tamper_detection(client):
    # 1. Register and login
    client.post("/api/auth/register", json={
        "username": "doc_owner",
        "email": "owner@example.com",
        "password": "Password123"
    })
    client.post("/api/auth/login", json={
        "username_or_email": "doc_owner",
        "password": "Password123"
    })

    # 2. Upload file
    secret_content = b"TOP SECRET UNIVERSITY EXAM ANSWERS - CONFIDENTIAL"
    upload_resp = client.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(secret_content), "exam.pdf")},
        content_type="multipart/form-data"
    )
    assert upload_resp.status_code == 201
    doc_data = upload_resp.json["document"]
    doc_id = doc_data["id"]

    # 3. Verify disk storage: file must exist, BUT MUST NOT contain plaintext
    storage_path = None
    with client.application.app_context():
        doc_record = db.session.get(Document, doc_id)
        storage_path = doc_record.storage_path
        assert os.path.exists(storage_path)
        with open(storage_path, "rb") as f:
            disk_bytes = f.read()
            # Confidentiality verification: raw plaintext must NEVER appear in disk storage
            assert secret_content not in disk_bytes

    # 4. Download and verify on-the-fly decryption
    dl_resp = client.get(f"/api/documents/{doc_id}/download")
    assert dl_resp.status_code == 200
    assert dl_resp.data == secret_content
    assert dl_resp.headers["Cache-Control"] == "no-store, no-cache, must-revalidate, private"

    # 5. TAMPER DEMONSTRATION: Modify 1 byte of the encrypted file on disk
    with open(storage_path, "r+b") as f:
        byte = f.read(1)
        f.seek(0)
        # Flip bit
        f.write(bytes([byte[0] ^ 0xFF]))

    # 6. Attempt download after tampering -> MUST FAIL with 422 Tamper Detected
    tamper_dl_resp = client.get(f"/api/documents/{doc_id}/download")
    assert tamper_dl_resp.status_code == 422
    assert "Tamper detected!" in tamper_dl_resp.json["error"]

    # 7. Delete document
    del_resp = client.delete(f"/api/documents/{doc_id}")
    assert del_resp.status_code == 200
    assert not os.path.exists(storage_path)

