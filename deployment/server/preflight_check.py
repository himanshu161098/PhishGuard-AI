"""
PhishGuard AI — Production / Staging Pre-Flight Configuration Validator
======================================================================

Validates environment configuration, secret hygiene, Redis TLS rules,
admin login setup, proxy count, and ML artifact availability without ever
printing secret values.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import settings  # noqa: E402


def run_preflight(check_redis_ping: bool = False) -> tuple[bool, list[str]]:
    """Run all staging/production checks and return (ok, safe_messages)."""
    messages: list[str] = []
    ok = True

    settings.reload_settings(override_env=False)
    env = os.environ.get("FLASK_ENV", settings.FLASK_ENV).strip().lower()
    if env != "production":
        ok = False
        messages.append(f"FAIL: FLASK_ENV is '{env}' (expected 'production').")
    else:
        messages.append("PASS: FLASK_ENV=production.")

    raw_debug = os.environ.get("FLASK_DEBUG", str(settings.FLASK_DEBUG))
    flask_debug = raw_debug.strip().lower() in ("true", "1", "yes")

    try:
        settings.validate_production_config(
            secret_key=os.environ.get("SECRET_KEY", settings.SECRET_KEY),
            api_auth_token=os.environ.get("API_AUTH_TOKEN", settings.API_AUTH_TOKEN),
            rate_limit_storage_uri=os.environ.get(
                "RATE_LIMIT_STORAGE_URI", settings.RATE_LIMIT_STORAGE_URI
            ),
            allow_memory_fallback=(
                os.environ.get(
                    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK",
                    str(settings.RATE_LIMIT_ALLOW_MEMORY_FALLBACK),
                ).lower()
                in ("true", "1", "yes")
            ),
            threat_cache_redis_url=os.environ.get(
                "THREAT_CACHE_REDIS_URL", settings.THREAT_CACHE_REDIS_URL
            ),
            allow_cache_memory_fallback=(
                os.environ.get(
                    "THREAT_CACHE_ALLOW_MEMORY_FALLBACK",
                    str(settings.THREAT_CACHE_ALLOW_MEMORY_FALLBACK),
                ).lower()
                in ("true", "1", "yes")
            ),
            flask_debug=flask_debug,
            cors_allowed_origins=os.environ.get(
                "CORS_ALLOWED_ORIGINS", settings.CORS_ALLOWED_ORIGINS
            ),
        )
        messages.append("PASS: Production secrets, FLASK_DEBUG=0, Redis TLS/fallback, and CORS validated.")
    except RuntimeError as exc:
        ok = False
        messages.append(f"FAIL: {exc}")

    admin_user = os.environ.get("ADMIN_USERNAME", settings.ADMIN_USERNAME).strip()
    admin_hash = os.environ.get("ADMIN_PASSWORD_HASH", settings.ADMIN_PASSWORD_HASH).strip()
    if admin_user and admin_hash.startswith(("scrypt:", "pbkdf2:")):
        messages.append("PASS: Production dashboard ADMIN_USERNAME and hashed ADMIN_PASSWORD_HASH configured.")
    else:
        ok = False
        messages.append("FAIL: ADMIN_USERNAME or valid scrypt/pbkdf2 ADMIN_PASSWORD_HASH missing.")

    model_file = settings.MODELS_DIR / "phishing_rf_9_live.joblib"
    if model_file.exists():
        messages.append("PASS: Live ML model artifact phishing_rf_9_live.joblib present.")
    else:
        ok = False
        messages.append("FAIL: phishing_rf_9_live.joblib not found under backend/models/.")

    redis_url = os.environ.get("THREAT_CACHE_REDIS_URL", settings.THREAT_CACHE_REDIS_URL).strip()
    if check_redis_ping and redis_url:
        try:
            import redis  # type: ignore

            client = redis.Redis.from_url(redis_url, socket_connect_timeout=3, socket_timeout=3)
            client.ping()
            messages.append("PASS: Live Redis PING succeeded.")
        except Exception as exc:
            ok = False
            messages.append(f"FAIL: Redis connectivity check failed ({type(exc).__name__}).")

    return ok, messages


def main() -> int:
    parser = argparse.ArgumentParser(description="PhishGuard AI Staging/Production Pre-Flight Validator")
    parser.add_argument("--check-redis", action="store_true", help="Attempt live Redis PING if URL set.")
    args = parser.parse_args()

    ok, msgs = run_preflight(check_redis_ping=args.check_redis)
    for m in msgs:
        print(m)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
