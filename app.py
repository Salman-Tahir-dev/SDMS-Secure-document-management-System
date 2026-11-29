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

    # Initialize tables & safe SQLite schema migration for new DAC columns
    with app.app_context():
        db.create_all()
        if db.engine.dialect.name == "sqlite":
            cols = {row[1] for row in db.session.execute(db.text("PRAGMA table_info(document_access)"))}
            migrations = [
                ("can_view", "BOOLEAN NOT NULL DEFAULT 1"),
                ("can_download", "BOOLEAN NOT NULL DEFAULT 0"),
                ("can_edit", "BOOLEAN NOT NULL DEFAULT 0"),
                ("expires_at", "DATETIME NULL"),
            ]
            added_can_edit = "can_edit" not in cols
            for col_name, col_def in migrations:
                if col_name not in cols:
                    db.session.execute(db.text(f"ALTER TABLE document_access ADD COLUMN {col_name} {col_def}"))
            if added_can_edit:
                db.session.execute(db.text(
                    "UPDATE document_access SET can_view=1, can_download=1, can_edit=1 WHERE permission_level='OWNER'"
                ))
                db.session.execute(db.text(
                    "UPDATE document_access SET can_edit=1 WHERE permission_level='EDITOR'"
                ))
            db.session.commit()

    return app

if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5000, debug=True)

