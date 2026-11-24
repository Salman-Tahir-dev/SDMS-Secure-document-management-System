import pytest
from app import create_app
from models import db, User

@pytest.fixture
def client():
    test_config = {
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "SECRET_KEY": "test-secret-key",
        "STORAGE_FOLDER": "./test_storage"
    }
    app = create_app(test_config)
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client

def test_user_registration_and_login(client):
    # 1. Register user
    reg_resp = client.post("/api/auth/register", json={
        "username": "alice",
        "email": "alice@example.com",
        "password": "Password123"
    })
    assert reg_resp.status_code == 201
    assert reg_resp.json["user"]["username"] == "alice"

    # 2. Reject weak password
    weak_resp = client.post("/api/auth/register", json={
        "username": "bob",
        "email": "bob@example.com",
        "password": "pass"
    })
    assert weak_resp.status_code == 400

    # 3. Reject duplicate username/email
    dup_resp = client.post("/api/auth/register", json={
        "username": "alice",
        "email": "alice_different@example.com",
        "password": "Password123"
    })
    assert dup_resp.status_code == 409

    # 4. Successful Login
    login_resp = client.post("/api/auth/login", json={
        "username_or_email": "alice",
        "password": "Password123"
    })
    assert login_resp.status_code == 200
    assert "user" in login_resp.json

    # 5. Access protected route /me
    me_resp = client.get("/api/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.json["user"]["username"] == "alice"

    # 6. Logout
    logout_resp = client.post("/api/auth/logout")
    assert logout_resp.status_code == 200

    # 7. Access /me after logout should fail (401)
    me_after_logout = client.get("/api/auth/me")
    assert me_after_logout.status_code == 401

