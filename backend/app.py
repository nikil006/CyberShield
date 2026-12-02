import os
import socket
import sys
from flask import Flask, jsonify, request
from flask_cors import CORS
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.exceptions import HTTPException

from .config import Config
from .database import db, init_db
from .security.auth_utils import rate_limiter, get_client_ip
from .routes.auth import auth_bp
from .routes.dashboard import dashboard_bp
from .routes.scanner import scanner_bp
from .routes.alerts import alerts_bp
from .routes.threats import threats_bp
from .routes.intelligence import intelligence_bp
from .routes.reports import reports_bp
from .routes.settings import settings_bp


def create_app(config_object=None):
    app = Flask(__name__)
    app.config.from_object(config_object or Config)

    CORS(
        app,
        resources={r"/api/*": {"origins": app.config.get("CORS_ORIGINS", ["*"])}},
        supports_credentials=True,
    )

    db.init_app(app)
    init_db(app)

    # Register API blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(scanner_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(threats_bp)
    app.register_blueprint(intelligence_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(settings_bp)

    @app.before_request
    def apply_api_rate_limit():
        if request.method == "OPTIONS" or request.path == "/api/health":
            return None
        if request.path.startswith("/api/") and not app.config.get("TESTING"):
            ip = get_client_ip()
            allowed, retry_after = rate_limiter.is_allowed(
                f"api:{ip}",
                app.config.get("API_RATE_LIMIT_MAX", 120),
                app.config.get("API_RATE_LIMIT_WINDOW_SEC", 60),
            )
            if not allowed:
                return jsonify({
                    "error": f"Rate limit exceeded. Please retry in {retry_after} seconds.",
                    "retry_after": retry_after,
                }), 429
        return None

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    @app.route("/api/health", methods=["GET"])
    def health():
        return jsonify({
            "status": "ok",
            "service": "CyberShield API",
            "database": "connected",
        }), 200

    # Global Error Handlers (never expose raw Python tracebacks)
    @app.errorhandler(HTTPException)
    def handle_http_exception(err):
        return jsonify({
            "error": err.description or "Request error.",
            "code": err.code,
        }), err.code

    @app.errorhandler(SQLAlchemyError)
    def handle_db_error(err):
        db.session.rollback()
        app.logger.exception("Database error occurred")
        return jsonify({
            "error": "A database error occurred while processing your request.",
            "code": "DATABASE_ERROR",
        }), 500

    @app.errorhandler(Exception)
    def handle_unexpected_error(err):
        app.logger.exception("Unhandled server error")
        return jsonify({
            "error": "An unexpected internal error occurred. Please try again later.",
            "code": "INTERNAL_ERROR",
        }), 500

    return app


def _is_port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


if __name__ == "__main__":
    application = create_app()
    host = "127.0.0.1"
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    if _is_port_in_use(host, port):
        print(
            f"ERROR: Port {port} on {host} is already in use by another process. "
            "Stop the existing CyberShield backend process before starting a new one.",
            file=sys.stderr,
        )
        sys.exit(1)
    application.run(host=host, port=port, debug=debug)
