import os

class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-insecure-secret-key-change-in-prod-f8319f72b9")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///dms_secure.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Master Key-Encrypting Key (KEK) for AES-256 envelope encryption (32 bytes hex = 64 chars)
    # In production, set via environment variable: export MASTER_KEK_HEX=...
    MASTER_KEK_HEX = os.environ.get("MASTER_KEK_HEX", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    
    # Storage configuration
    STORAGE_FOLDER = os.path.abspath(os.path.join(os.path.dirname(__file__), "storage", "docs"))
    
    # Session Cookie Security Flags
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Strict"
    SESSION_COOKIE_SECURE = False  # Set to True in HTTPS/Production
    PERMANENT_SESSION_LIFETIME = 3600  # 1 hour

