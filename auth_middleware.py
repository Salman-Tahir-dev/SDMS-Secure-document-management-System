import functools
from flask import session, jsonify, request
from models import db, User

def login_required(f):
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Authentication required. Please log in."}), 401
        
        user = db.session.get(User, session["user_id"])
        if not user or not user.is_active:
            session.clear()
            return jsonify({"error": "Session invalid or account deactivated."}), 401
            
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if "user_id" not in session:
            return jsonify({"error": "Authentication required."}), 401
        
        user = db.session.get(User, session["user_id"])
        if not user or user.role != "admin":
            return jsonify({"error": "Access denied. Administrator privileges required."}), 403
            
        return f(*args, **kwargs)
    return decorated_function

def get_current_user():
    user_id = session.get("user_id")
    if user_id:
        return db.session.get(User, user_id)
    return None

def get_client_ip():
    if request.headers.get("X-Forwarded-For"):
        return request.headers.get("X-Forwarded-For").split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"
