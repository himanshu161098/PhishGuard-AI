"""
PhishGuard AI — Flask Application Factory
==========================================
"""

from __future__ import annotations

from datetime import timedelta
import logging
import os
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from flask import Flask, jsonify, send_from_directory, session
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix

from api.routes import api_v1
from api.schemas import ErrorResponse
from config import settings
from ml.prediction import PhishingModelPredictor
from policy.policy_engine import PolicyEngine
from services.history_store import HistoryStore
from services.investigation import InvestigationService
from services.logging_utils import configure_logging
from services.threat_cache import ThreatCache


def create_app(test_config: Optional[dict[str, Any]] = None) -> Flask:
    """Create and configure the PhishGuard AI Flask application."""
    load_dotenv(settings.PROJECT_ROOT / ".env")

    app = Flask(__name__)
    app.config["FLASK_ENV"] = os.environ.get("FLASK_ENV", settings.FLASK_ENV)
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", settings.SECRET_KEY)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["API_AUTH_TOKEN"] = os.environ.get("API_AUTH_TOKEN", settings.API_AUTH_TOKEN)
    app.config["RATE_LIMIT_DEFAULT"] = os.environ.get("RATE_LIMIT_DEFAULT", settings.RATE_LIMIT_DEFAULT)
    app.config["RATE_LIMIT_SCAN"] = os.environ.get("RATE_LIMIT_SCAN", settings.RATE_LIMIT_SCAN)
    app.config["RATE_LIMIT_STORAGE_URI"] = os.environ.get(
        "RATE_LIMIT_STORAGE_URI", settings.RATE_LIMIT_STORAGE_URI
    )
    app.config["RATE_LIMIT_ALLOW_MEMORY_FALLBACK"] = (
        os.environ["RATE_LIMIT_ALLOW_MEMORY_FALLBACK"].lower() in ("true", "1", "yes")
        if "RATE_LIMIT_ALLOW_MEMORY_FALLBACK" in os.environ
        else settings.RATE_LIMIT_ALLOW_MEMORY_FALLBACK
    )
    app.config["THREAT_CACHE_REDIS_URL"] = os.environ.get(
        "THREAT_CACHE_REDIS_URL", settings.THREAT_CACHE_REDIS_URL
    )
    app.config["THREAT_CACHE_ALLOW_MEMORY_FALLBACK"] = (
        os.environ["THREAT_CACHE_ALLOW_MEMORY_FALLBACK"].lower() in ("true", "1", "yes")
        if "THREAT_CACHE_ALLOW_MEMORY_FALLBACK" in os.environ
        else settings.THREAT_CACHE_ALLOW_MEMORY_FALLBACK
    )
    app.config["REDIS_SSL_CA_CERTS"] = os.environ.get(
        "REDIS_SSL_CA_CERTS", settings.REDIS_SSL_CA_CERTS
    )
    app.config["TRUST_PROXY_COUNT"] = (
        int(os.environ["TRUST_PROXY_COUNT"])
        if "TRUST_PROXY_COUNT" in os.environ
        else None
    )
    app.config["ADMIN_USERNAME"] = os.environ.get("ADMIN_USERNAME", settings.ADMIN_USERNAME)
    app.config["ADMIN_PASSWORD_HASH"] = os.environ.get("ADMIN_PASSWORD_HASH", settings.ADMIN_PASSWORD_HASH)
    app.config["CORS_ALLOWED_ORIGINS"] = os.environ.get("CORS_ALLOWED_ORIGINS", settings.CORS_ALLOWED_ORIGINS)
    app.config["RATE_LIMIT_LOGIN"] = os.environ.get("RATE_LIMIT_LOGIN", "5/minute")
    app.config["LOG_LEVEL"] = os.environ.get("LOG_LEVEL", settings.LOG_LEVEL)
    app.config["LOG_FILE"] = os.environ.get("LOG_FILE", settings.LOG_FILE)
    app.config["MODEL_PATH"] = str(settings.MODELS_DIR / "phishing_rf_9_live.joblib")
    app.config["HISTORY_DB_PATH"] = str(settings.BASE_DIR / "phishguard.db")
    app.config["SCAN_HISTORY_ENABLED"] = settings.SCAN_HISTORY_ENABLED
    app.config["RATELIMIT_ENABLED"] = True
    app.config["ENABLE_LIVE_TI"] = True

    if test_config:
        app.config.update(test_config)

    is_production = str(app.config.get("FLASK_ENV", "development")).lower() == "production"
    if test_config and "FLASK_DEBUG" in test_config:
        flask_debug = bool(test_config["FLASK_DEBUG"])
    elif test_config and test_config.get("TESTING") and is_production:
        flask_debug = False
    elif "FLASK_DEBUG" in os.environ:
        flask_debug = os.environ["FLASK_DEBUG"].strip().lower() in ("true", "1", "yes")
    else:
        flask_debug = bool(settings.FLASK_DEBUG)

    app.config["FLASK_DEBUG"] = flask_debug
    app.config["DEBUG"] = False if is_production else flask_debug
    app.config["SESSION_COOKIE_SECURE"] = is_production
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

    if app.config.get("TRUST_PROXY_COUNT") is None:
        trust_proxy = 1 if is_production else 0
    else:
        try:
            trust_proxy = max(0, min(2, int(app.config["TRUST_PROXY_COUNT"])))
        except (TypeError, ValueError):
            trust_proxy = 0
    app.config["TRUST_PROXY_COUNT"] = trust_proxy

    if trust_proxy > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=trust_proxy,
            x_proto=trust_proxy,
            x_host=trust_proxy,
            x_prefix=0,
        )

    configure_logging(app)

    if is_production:
        settings.validate_production_config(
            secret_key=str(app.config.get("SECRET_KEY", "")),
            api_auth_token=str(app.config.get("API_AUTH_TOKEN", "")),
            rate_limit_storage_uri=str(app.config.get("RATE_LIMIT_STORAGE_URI", "memory://")),
            allow_memory_fallback=bool(app.config.get("RATE_LIMIT_ALLOW_MEMORY_FALLBACK", False)),
            threat_cache_redis_url=str(app.config.get("THREAT_CACHE_REDIS_URL", "")),
            allow_cache_memory_fallback=bool(app.config.get("THREAT_CACHE_ALLOW_MEMORY_FALLBACK", False)),
            flask_debug=flask_debug,
            cors_allowed_origins=str(app.config.get("CORS_ALLOWED_ORIGINS", "")),
            redis_ssl_ca_certs=str(app.config.get("REDIS_SSL_CA_CERTS", "")),
        )
        cors_origins: list[str] = [
            *settings.parse_production_cors_origins(str(app.config.get("CORS_ALLOWED_ORIGINS", ""))),
            r"^(chrome|edge)-extension://.*$",
        ]
    else:
        cors_origins = [
            r"^http://(127\.0\.0\.1|localhost)(:\d+)?$",
            r"^(chrome|edge)-extension://.*$",
        ]

    CORS(
        app,
        supports_credentials=True,
        resources={r"/api/*": {"origins": cors_origins}},
    )

    redis_ca_certs = str(app.config.get("REDIS_SSL_CA_CERTS") or "").strip()
    rate_limit_uri = str(app.config.get("RATE_LIMIT_STORAGE_URI", "memory://"))
    limiter_storage_options = settings.build_redis_tls_kwargs(rate_limit_uri, redis_ca_certs)

    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        default_limits=[app.config["RATE_LIMIT_DEFAULT"]],
        enabled=app.config.get("RATELIMIT_ENABLED", True),
        storage_uri=rate_limit_uri,
        storage_options=limiter_storage_options or None,
    )

    # Load ML predictor (degrade gracefully if missing or blocked by OS policy)
    predictor = PhishingModelPredictor(app.config["MODEL_PATH"])
    try:
        predictor.load()
    except (FileNotFoundError, ValueError, RuntimeError, ImportError, OSError) as exc:
        logging.warning("ML model could not be loaded: %s", exc)

    redis_url = str(app.config.get("THREAT_CACHE_REDIS_URL") or "").strip()
    allow_cache_fallback = bool(app.config.get("THREAT_CACHE_ALLOW_MEMORY_FALLBACK", False))
    threat_cache = ThreatCache(
        redis_url=redis_url,
        explicit_memory_fallback=(is_production and not redis_url and allow_cache_fallback),
        ssl_ca_certs=redis_ca_certs,
    )
    history_store = HistoryStore(
        db_path=app.config["HISTORY_DB_PATH"],
        enabled=app.config["SCAN_HISTORY_ENABLED"],
    )
    investigation_service = InvestigationService()
    policy_engine = PolicyEngine(
        predictor=predictor,
        threat_cache=threat_cache,
        investigation_service=investigation_service,
    )

    app.extensions["predictor"] = predictor
    app.extensions["threat_cache"] = threat_cache
    app.extensions["history_store"] = history_store
    app.extensions["investigation_service"] = investigation_service
    app.extensions["policy_engine"] = policy_engine
    app.extensions["limiter"] = limiter

    app.register_blueprint(api_v1)

    # Apply stricter rate limit specifically to /api/v1/scan and /api/v1/auth/login
    app.view_functions["api_v1.scan_url"] = limiter.limit(
        app.config["RATE_LIMIT_SCAN"]
    )(app.view_functions["api_v1.scan_url"])
    app.view_functions["api_v1.admin_login"] = limiter.limit(
        app.config["RATE_LIMIT_LOGIN"]
    )(app.view_functions["api_v1.admin_login"])

    # Serve Web Dashboard static files (Phase 5)
    dashboard_dir = settings.PROJECT_ROOT / "dashboard"

    @app.route("/", methods=["GET"])
    @limiter.exempt
    def serve_dashboard_index():
        if str(app.config.get("FLASK_ENV", "development")).lower() != "production":
            session["dashboard_authenticated"] = True
        return send_from_directory(str(dashboard_dir), "index.html")

    @app.route("/css/<path:filename>", methods=["GET"])
    @limiter.exempt
    def serve_dashboard_css(filename: str):
        return send_from_directory(str(dashboard_dir / "css"), filename)

    @app.route("/js/<path:filename>", methods=["GET"])
    @limiter.exempt
    def serve_dashboard_js(filename: str):
        return send_from_directory(str(dashboard_dir / "js"), filename)

    # Safe, non-leaking JSON error handlers
    @app.errorhandler(404)
    def handle_404(_err):
        return jsonify(ErrorResponse("not_found", "Endpoint not found.", 404).to_dict()), 404

    @app.errorhandler(405)
    def handle_405(_err):
        return jsonify(ErrorResponse("method_not_allowed", "HTTP method not allowed.", 405).to_dict()), 405

    @app.errorhandler(429)
    def handle_429(_err):
        return jsonify(ErrorResponse("rate_limit_exceeded", "Too many requests. Please slow down.", 429).to_dict()), 429

    @app.errorhandler(500)
    def handle_500(_err):
        return jsonify(ErrorResponse("internal_error", "An internal server error occurred.", 500).to_dict()), 500

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(
        host=settings.FLASK_HOST,
        port=settings.FLASK_PORT,
        debug=settings.FLASK_DEBUG,
    )
