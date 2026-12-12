"""
PhishGuard AI — Phase 10C Production Deployment Readiness Tests
===============================================================

Covers:
1. FLASK_DEBUG=True rejected in production startup.
2. Production CORS rejects plaintext http:// origins and preserves https:// + extensions.
3. SecretRedactionFilter scrubs secrets, auth headers, and Redis credentials from logs.
4. Pre-flight validator (deployment/server/preflight_check.py) validates staging config cleanly.
"""

from __future__ import annotations

import logging
from pathlib import Path
import sys

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from services.logging_utils import SecretRedactionFilter, redact_sensitive_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
SERVER_DIR = PROJECT_ROOT / "deployment" / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from preflight_check import run_preflight  # noqa: E402

STRONG_SECRET = "phase10c-prod-secret-key-at-least-32-chars"
STRONG_TOKEN = "phase10c-prod-api-token-at-least-32-chars"


class TestProductionDebugAndCORS:
    """Verify FLASK_DEBUG=0 and HTTPS-only CORS enforcement in production."""

    def test_production_blocks_flask_debug_enabled(self, tmp_path):
        with pytest.raises(RuntimeError, match="FLASK_DEBUG"):
            create_app(
                {
                    "TESTING": True,
                    "FLASK_ENV": "production",
                    "FLASK_DEBUG": True,
                    "SECRET_KEY": STRONG_SECRET,
                    "API_AUTH_TOKEN": STRONG_TOKEN,
                    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                    "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                    "HISTORY_DB_PATH": str(tmp_path / "dbg_prod.db"),
                }
            )

    def test_production_rejects_plaintext_cors_origin_and_accepts_https(self, tmp_path):
        with pytest.raises(RuntimeError, match="CORS_ALLOWED_ORIGINS"):
            create_app(
                {
                    "TESTING": True,
                    "FLASK_ENV": "production",
                    "SECRET_KEY": STRONG_SECRET,
                    "API_AUTH_TOKEN": STRONG_TOKEN,
                    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                    "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                    "CORS_ALLOWED_ORIGINS": "http://localhost:3000",
                    "HISTORY_DB_PATH": str(tmp_path / "cors_bad.db"),
                }
            )

        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "API_AUTH_TOKEN": STRONG_TOKEN,
                "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                "CORS_ALLOWED_ORIGINS": "https://sec.phishguard.example",
                "HISTORY_DB_PATH": str(tmp_path / "cors_ok.db"),
            }
        )
        assert app.config["DEBUG"] is False
        with app.test_client() as c:
            ok_preflight = c.options(
                "/api/v1/health",
                headers={
                    "Origin": "https://sec.phishguard.example",
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert ok_preflight.headers.get("Access-Control-Allow-Origin") == "https://sec.phishguard.example"

            blocked_local = c.options(
                "/api/v1/health",
                headers={
                    "Origin": "http://localhost:5500",
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert blocked_local.headers.get("Access-Control-Allow-Origin") is None


class TestSecretRedactionLogging:
    """Verify SecretRedactionFilter strips credentials before log emission."""

    def test_redact_sensitive_text_scrubs_headers_tokens_and_redis_passwords(self):
        fake_google_key = "AIza" + ("0" * 24)
        sample = (
            "Authorization: Bearer abcdef1234567890 | "
            "X-Goog-Api-Key: secret_gsb_val_12345 | "
            "Auth-Key: urlhaus_key_99999 | "
            "redis=rediss://:myRedisSecretPass!@redis.example.com:6379/1 | "
            f"google={fake_google_key}"
        )
        scrubbed = redact_sensitive_text(sample, extra_secrets=["extra-secret-value-xyz"])
        for leaked in (
            "abcdef1234567890",
            "secret_gsb_val_12345",
            "urlhaus_key_99999",
            "myRedisSecretPass!",
            fake_google_key,
        ):
            assert leaked not in scrubbed
        assert "[REDACTED]" in scrubbed

    def test_logging_filter_redacts_records(self, caplog):
        flt = SecretRedactionFilter(extra_secrets=["my-runtime-secret-token-9876"])
        logger = logging.getLogger("phishguard.test.redact")
        logger.addFilter(flt)
        try:
            with caplog.at_level(logging.INFO):
                logger.warning("Failed call using my-runtime-secret-token-9876 on host")
            assert "my-runtime-secret-token-9876" not in caplog.text
            assert "[REDACTED]" in caplog.text
        finally:
            logger.removeFilter(flt)


class TestPreflightValidator:
    """Verify staging pre-flight validator without exposing secrets."""

    def test_preflight_fails_when_in_dev_and_passes_with_valid_staging_env(self, monkeypatch):
        monkeypatch.setenv("FLASK_ENV", "development")
        ok_dev, msgs_dev = run_preflight(check_redis_ping=False)
        assert ok_dev is False
        assert any("FAIL: FLASK_ENV" in m for m in msgs_dev)

        monkeypatch.setenv("FLASK_ENV", "production")
        monkeypatch.setenv("FLASK_DEBUG", "0")
        monkeypatch.setenv("SECRET_KEY", STRONG_SECRET)
        monkeypatch.setenv("API_AUTH_TOKEN", STRONG_TOKEN)
        monkeypatch.setenv("RATE_LIMIT_STORAGE_URI", "memory://")
        monkeypatch.setenv("RATE_LIMIT_ALLOW_MEMORY_FALLBACK", "true")
        monkeypatch.setenv("THREAT_CACHE_REDIS_URL", "")
        monkeypatch.setenv("THREAT_CACHE_ALLOW_MEMORY_FALLBACK", "true")
        monkeypatch.setenv("ADMIN_USERNAME", "staging-admin")
        monkeypatch.setenv("ADMIN_PASSWORD_HASH", generate_password_hash("StagingPass-2026!"))
        monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://staging.phishguard.example")

        ok_prod, msgs_prod = run_preflight(check_redis_ping=False)
        assert ok_prod is True
        joined = "\n".join(msgs_prod)
        assert STRONG_SECRET not in joined
        assert STRONG_TOKEN not in joined
        assert "StagingPass" not in joined
