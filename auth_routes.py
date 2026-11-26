import re
import bcrypt
from flask import Blueprint, request, jsonify, session
from models import db, User
from auth_middleware import login_required, get_current_user, get_client_ip
from audit_service import AuditLogger

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

def hash_password(password: str) -> str:
    """Hashes password with bcrypt and workfactor 12."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")

def check_password(password: str, hashed: str) -> bool:
    """Verifies plain password against bcrypt hash in constant-time."""
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))

def validate_password_strength(password: str) -> tuple[bool, str]:
    """Enforces minimum length, digits, and character diversity."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one numerical digit."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    return True, ""


@auth_bp.route("/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    role = data.get("role", "user").strip().lower()

    if not username or not email or not password:
        return jsonify({"error": "Username, email, and password are required."}), 400

    if not re.match(r"^[a-zA-Z0-9_-]{3,30}$", username):
        return jsonify({"error": "Username must be 3-30 alphanumeric characters or underscores/hyphens."}), 400

    if not re.match(r"^[^@]+@[^@]+\.[^@]+$", email):
        return jsonify({"error": "Invalid email address format."}), 400

    is_strong, err_msg = validate_password_strength(password)
    if not is_strong:
        return jsonify({"error": err_msg}), 400

    # Ensure role is either 'user' or 'admin'
    if role not in ["user", "admin"]:
        role = "user"

    # Check for existing user (Anti-collision)
    if User.query.filter((User.username == username) | (User.email == email)).first():
        return jsonify({"error": "Username or email is already registered."}), 409

    hashed_pw = hash_password(password)
    new_user = User(
        username=username,
        email=email,
        password_hash=hashed_pw,
        role=role
    )

    db.session.add(new_user)
    db.session.commit()

    # Log security event
    AuditLogger.log_event(
        action="USER_REGISTER",
        user_id=new_user.id,
        ip_address=get_client_ip(),
        details=f"Registered username: {new_user.username}"
    )

    return jsonify({
        "message": "User registered successfully.",
        "user": new_user.to_dict()
    }), 201


@auth_bp.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username_or_email = (data.get("username_or_email") or "").strip()
    password = data.get("password") or ""

    if not username_or_email or not password:
        return jsonify({"error": "Username/email and password are required."}), 400

    user = User.query.filter(
        (User.username == username_or_email) | (User.email == username_or_email.lower())
    ).first()

    # Time-constant dummy check to prevent timing attacks on username enumeration
    dummy_hash = "$2b$12$e8r1e1uL5uX6Wn7/E3P9.Oq8r3F9I9k5wM3tE6u5v6x7y8z9a0b1c"
    hash_to_verify = user.password_hash if user else dummy_hash
    password_valid = check_password(password, hash_to_verify)

    if not user or not password_valid:
        AuditLogger.log_event(
            action="AUTH_LOGIN_FAILED",
            user_id=user.id if user else None,
            ip_address=get_client_ip(),
            details=f"Failed login attempt for identifier: {username_or_email}"
        )
        return jsonify({"error": "Invalid credentials."}), 401

    if not user.is_active:
        return jsonify({"error": "Account is deactivated."}), 403

    # Session fixation mitigation: Clear existing session before setting new credentials
    session.clear()
    session["user_id"] = user.id
    session["role"] = user.role
    session["username"] = user.username
    session.permanent = True

    AuditLogger.log_event(
        action="AUTH_LOGIN_SUCCESS",
        user_id=user.id,
        ip_address=get_client_ip(),
        details="User logged in successfully"
    )

    return jsonify({
        "message": "Login successful.",
        "user": user.to_dict()
    }), 200


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    user = get_current_user()
    if user:
        AuditLogger.log_event(
            action="AUTH_LOGOUT",
            user_id=user.id,
            ip_address=get_client_ip(),
            details="User logged out"
        )
    session.clear()
    return jsonify({"message": "Logout successful."}), 200


@auth_bp.route("/me", methods=["GET"])
@login_required
def me():
    user = get_current_user()
    return jsonify({"user": user.to_dict()}), 200

