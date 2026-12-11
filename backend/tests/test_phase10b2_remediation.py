"""
PhishGuard AI — Phase 10B.2 Security & Production Remediation Tests
===================================================================

Covers:
1. PROD-10B1-01: Non-loopback Redis TLS (`rediss://`) enforcement for cache & rate limiter.
2. PROD-10B1-02: Accurate `/api/v1/health` degradation in production fallback vs dev memory vs shared Redis.
3. PROD-10B1-03: Conservative Nginx `ProxyFix` & rate-limit IP handling (trusted vs spoofed).
4. Section 7: Production server-side Admin Login, CSRF protection, rate limiting, and Logout.
"""

from __future__ import annotations

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from services.threat_cache import ThreatCache
from tests.test_threat_cache_redis import FakeRedis


STRONG_SECRET = "prod-secret-key-at-least-32-characters-long"
STRONG_TOKEN = "prod-api-auth-token-at-least-32-characters"


class TestRedisTLSEnforcement:
    """Verify PROD-10B1-01 TLS requirements for production Redis endpoints."""

    def test_remote_plaintext_redis_rejected_in_production(self, tmp_path):
        with pytest.raises(RuntimeError, match="rediss://"):
            create_app(
                {
                    "TESTING": True,
                    "FLASK_ENV": "production",
                    "SECRET_KEY": STRONG_SECRET,
                    "API_AUTH_TOKEN": STRONG_TOKEN,
                    "RATE_LIMIT_STORAGE_URI": "redis://redis.prod.example:6379/0",
                    "THREAT_CACHE_REDIS_URL": "rediss://redis.prod.example:6379/1",
                    "HISTORY_DB_PATH": str(tmp_path / "tls1.db"),
                }
            )

        with pytest.raises(RuntimeError, match="rediss://"):
            create_app(
                {
                    "TESTING": True,
                    "FLASK_ENV": "production",
                    "SECRET_KEY": STRONG_SECRET,
                    "API_AUTH_TOKEN": STRONG_TOKEN,
                    "RATE_LIMIT_STORAGE_URI": "rediss://redis.prod.example:6379/0",
                    "THREAT_CACHE_REDIS_URL": "redis://redis.prod.example:6379/1",
                    "HISTORY_DB_PATH": str(tmp_path / "tls2.db"),
                }
            )

    def test_invalid_redis_schemes_rejected(self, tmp_path):
        for bad_uri in ("http://redis.local:6379/0", "rediss:///0", "ftp://redis:6379/0"):
            with pytest.raises(RuntimeError, match="Production startup blocked"):
                create_app(
                    {
                        "TESTING": True,
                        "FLASK_ENV": "production",
                        "SECRET_KEY": STRONG_SECRET,
                        "API_AUTH_TOKEN": STRONG_TOKEN,
                        "RATE_LIMIT_STORAGE_URI": "memory://",
                        "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                        "THREAT_CACHE_REDIS_URL": bad_uri,
                        "HISTORY_DB_PATH": str(tmp_path / "bad_scheme.db"),
                    }
                )

    def test_remote_rediss_and_loopback_redis_accepted_in_validation(self):
        from config.settings import validate_production_config

        validate_production_config(
            secret_key=STRONG_SECRET,
            api_auth_token=STRONG_TOKEN,
            rate_limit_storage_uri="rediss://:pass@redis.prod.example:6379/0",
            threat_cache_redis_url="rediss://:pass@redis.prod.example:6379/1",
        )
        validate_production_config(
            secret_key=STRONG_SECRET,
            api_auth_token=STRONG_TOKEN,
            rate_limit_storage_uri="redis://127.0.0.1:6379/0",
            threat_cache_redis_url="redis://localhost:6379/1",
        )


class TestProductionHealthAccuracy:
    """Verify PROD-10B1-02 cache health distinction across environments."""

    def test_production_explicit_memory_fallback_reports_degraded(self, tmp_path):
        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "API_AUTH_TOKEN": STRONG_TOKEN,
                "RATE_LIMIT_STORAGE_URI": "memory://",
                "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                "THREAT_CACHE_REDIS_URL": "",
                "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                "HISTORY_DB_PATH": str(tmp_path / "prod_fallback.db"),
            }
        )
        with app.test_client() as c:
            r = c.get("/api/v1/health")
            assert r.status_code == 200
            data = r.get_json()
            assert data["cache_mode"] == "memory_fallback"
            assert data["is_shared"] is False
            assert data["status"] == "degraded"
            assert data["ti_providers"]["local_threat_cache"] == "memory_fallback"

    def test_production_shared_redis_reports_healthy(self, tmp_path):
        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "API_AUTH_TOKEN": STRONG_TOKEN,
                "RATE_LIMIT_STORAGE_URI": "memory://",
                "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                "THREAT_CACHE_REDIS_URL": "",
                "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                "HISTORY_DB_PATH": str(tmp_path / "prod_redis.db"),
            }
        )
        app.extensions["threat_cache"] = ThreatCache(redis_client=FakeRedis())
        with app.test_client() as c:
            r = c.get("/api/v1/health")
            data = r.get_json()
            assert data["cache_mode"] == "redis"
            assert data["is_shared"] is True
            assert data["status"] == "healthy"

    def test_production_missing_cache_reports_unavailable_degraded(self, tmp_path):
        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "API_AUTH_TOKEN": STRONG_TOKEN,
                "RATE_LIMIT_STORAGE_URI": "memory://",
                "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                "THREAT_CACHE_REDIS_URL": "",
                "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                "HISTORY_DB_PATH": str(tmp_path / "prod_nocache.db"),
            }
        )
        app.extensions["threat_cache"] = None
        with app.test_client() as c:
            data = c.get("/api/v1/health").get_json()
            assert data["cache_mode"] == "unavailable"
            assert data["is_shared"] is False
            assert data["status"] == "degraded"


class TestProxyFixAndRateLimiting:
    """Verify PROD-10B1-03 ProxyFix behavior against spoofed vs Nginx-forwarded IPs."""

    def test_direct_dev_ignores_spoofed_forwarded_headers(self, tmp_path):
        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "development",
                "SECRET_KEY": STRONG_SECRET,
                "API_AUTH_TOKEN": STRONG_TOKEN,
                "RATE_LIMIT_SCAN": "2/minute",
                "TRUST_PROXY_COUNT": 0,
                "ENABLE_LIVE_TI": False,
                "HISTORY_DB_PATH": str(tmp_path / "proxy_dev.db"),
            }
        )
        headers_base = {"Authorization": f"Bearer {STRONG_TOKEN}"}
        with app.test_client() as c:
            # Changing spoofed X-Forwarded-For in direct mode must NOT evade rate limit
            assert c.post("/api/v1/scan", json={"url": "https://example.com"}, headers={**headers_base, "X-Forwarded-For": "203.0.113.10"}).status_code == 200
            assert c.post("/api/v1/scan", json={"url": "https://example.com"}, headers={**headers_base, "X-Forwarded-For": "203.0.113.11"}).status_code == 200
            r3 = c.post("/api/v1/scan", json={"url": "https://example.com"}, headers={**headers_base, "X-Forwarded-For": "203.0.113.12"})
            assert r3.status_code == 429

    def test_production_single_proxy_uses_rightmost_hop_and_blocks_prefix_spoofing(self, tmp_path):
        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "API_AUTH_TOKEN": STRONG_TOKEN,
                "RATE_LIMIT_STORAGE_URI": "memory://",
                "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                "RATE_LIMIT_SCAN": "2/minute",
                "TRUST_PROXY_COUNT": 1,
                "ENABLE_LIVE_TI": False,
                "HISTORY_DB_PATH": str(tmp_path / "proxy_prod.db"),
            }
        )
        headers_base = {"Authorization": f"Bearer {STRONG_TOKEN}"}
        with app.test_client() as c:
            # Spoofed left prefix with real Nginx-appended right IP 198.51.100.25 shares bucket
            assert c.post("/api/v1/scan", json={"url": "https://example.com"}, headers={**headers_base, "X-Forwarded-For": "9.9.9.1, 198.51.100.25"}).status_code == 200
            assert c.post("/api/v1/scan", json={"url": "https://example.com"}, headers={**headers_base, "X-Forwarded-For": "9.9.9.2, 198.51.100.25"}).status_code == 200
            assert c.post("/api/v1/scan", json={"url": "https://example.com"}, headers={**headers_base, "X-Forwarded-For": "9.9.9.3, 198.51.100.25"}).status_code == 429
            # Different genuine client IP 198.51.100.26 has its own bucket
            assert c.post("/api/v1/scan", json={"url": "https://example.com"}, headers={**headers_base, "X-Forwarded-For": "198.51.100.26"}).status_code == 200


class TestProductionDashboardAdminAuth:
    """Verify server-side production Admin Login, CSRF protection, cookies, rate limits, and Logout."""

    def test_unconfigured_admin_login_fails_closed_no_default_credentials(self, tmp_path):
        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "API_AUTH_TOKEN": STRONG_TOKEN,
                "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                "ADMIN_USERNAME": "",
                "ADMIN_PASSWORD_HASH": "",
                "HISTORY_DB_PATH": str(tmp_path / "auth_unconf.db"),
            }
        )
        with app.test_client() as c:
            assert c.post("/api/v1/session").status_code == 403
            st = c.get("/api/v1/auth/status").get_json()
            assert st["mode"] == "admin_login"
            assert st["login_configured"] is False
            resp = c.post(
                "/api/v1/auth/login",
                json={"username": "admin", "password": "password"},
                headers={"X-CSRF-Token": st["csrf_token"]},
            )
            assert resp.status_code == 503

    def test_admin_login_csrf_secure_cookies_rate_limit_and_logout(self, tmp_path):
        admin_pw = "Correct-Horse-Battery-Staple-2026!"
        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "production",
                "SECRET_KEY": STRONG_SECRET,
                "API_AUTH_TOKEN": STRONG_TOKEN,
                "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                "RATE_LIMIT_LOGIN": "4/minute",
                "ADMIN_USERNAME": "secadmin",
                "ADMIN_PASSWORD_HASH": generate_password_hash(admin_pw),
                "ENABLE_LIVE_TI": False,
                "HISTORY_DB_PATH": str(tmp_path / "auth_full.db"),
            }
        )
        with app.test_client() as c:
            # 1. Status issues CSRF token and reports unauthenticated
            st = c.get("/api/v1/auth/status").get_json()
            csrf = st["csrf_token"]
            assert st["authenticated"] is False
            assert st["login_configured"] is True

            # 2. Missing CSRF on login -> 403
            assert c.post("/api/v1/auth/login", json={"username": "secadmin", "password": admin_pw}).status_code == 403

            # 3. Wrong password -> 401
            bad = c.post(
                "/api/v1/auth/login",
                json={"username": "secadmin", "password": "wrong-password"},
                headers={"X-CSRF-Token": csrf},
            )
            assert bad.status_code == 401
            assert c.get("/api/v1/history").status_code == 401

            # 4. Valid login -> 200 with rotated CSRF & secure HttpOnly SameSite cookie
            ok_login = c.post(
                "/api/v1/auth/login",
                json={"username": "secadmin", "password": admin_pw},
                headers={"X-CSRF-Token": csrf},
            )
            assert ok_login.status_code == 200
            login_json = ok_login.get_json()
            assert login_json["authenticated"] is True
            new_csrf = login_json["csrf_token"]
            assert new_csrf and new_csrf != csrf
            assert STRONG_TOKEN not in ok_login.get_data(as_text=True)

            # Verify Secure + HttpOnly + SameSite=Lax flags on Set-Cookie header
            set_cookie = "\n".join(ok_login.headers.getlist("Set-Cookie"))
            assert "HttpOnly" in set_cookie
            assert "Secure" in set_cookie
            assert "SameSite=Lax" in set_cookie

            # 5. State-changing POST without CSRF header -> 403; with valid CSRF -> 200
            assert c.post("/api/v1/scan", json={"url": "https://example.com"}).status_code == 403
            scan_ok = c.post(
                "/api/v1/scan",
                json={"url": "https://example.com"},
                headers={"X-CSRF-Token": new_csrf},
            )
            assert scan_ok.status_code == 200

            # 6. Logout without CSRF -> 403; with CSRF -> 200 and invalidates session
            assert c.post("/api/v1/auth/logout").status_code == 403
            out = c.post("/api/v1/auth/logout", headers={"X-CSRF-Token": new_csrf})
            assert out.status_code == 200
            assert c.get("/api/v1/history").status_code == 401

            # 7. Login brute-force rate limiting triggers 429 (2 prior login calls already used)
            st2 = c.get("/api/v1/auth/status").get_json()
            c.post("/api/v1/auth/login", json={"username": "secadmin", "password": "bad"}, headers={"X-CSRF-Token": st2["csrf_token"]})
            c.post("/api/v1/auth/login", json={"username": "secadmin", "password": "bad"}, headers={"X-CSRF-Token": st2["csrf_token"]})
            rate_limited = c.post("/api/v1/auth/login", json={"username": "secadmin", "password": "bad"}, headers={"X-CSRF-Token": st2["csrf_token"]})
            assert rate_limited.status_code == 429
