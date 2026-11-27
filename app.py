import os
from flask import Flask, jsonify, render_template
from config import Config
from models import db
from auth_routes import auth_bp
from document_routes import doc_bp
from sharing_routes import sharing_bp
from audit_routes import audit_bp

def create_app(test_config=None):
    app = Flask(__name__)
    
    if test_config:
        app.config.from_mapping(test_config)
    else:
        app.config.from_object(Config)

    # Initialize database
    db.init_app(app)

    # Ensure storage folder exists
    os.makedirs(app.config["STORAGE_FOLDER"], exist_ok=True)

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(doc_bp)
    app.register_blueprint(sharing_bp)
    app.register_blueprint(audit_bp)

    @app.route("/", methods=["GET"])
    def index():
        return render_template("index.html")

    @app.route("/api/health", methods=["GET"])
    def health():
        return jsonify({"status": "healthy", "service": "Secure DMS"}), 200

    # Initialize tables
    with app.app_context():
        db.create_all()

    return app

if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5000, debug=True)

