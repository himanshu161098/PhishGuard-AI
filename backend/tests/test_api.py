"""
PhishGuard AI — Flask REST API Integration & Security Tests
============================================================
"""

import pytest

from app import create_app


TEST_TOKEN = "test-secret-token-12345"


@pytest.fixture
def client(tmp_path):
    """Create a test Flask client with isolated SQLite DB."""
    app = create_app(
        {
            "TESTING": True,
            "API_AUTH_TOKEN": TEST_TOKEN,
            "HISTORY_DB_PATH": str(tmp_path / "test_history.db"),
            "RATELIMIT_ENABLED": False,
            "ENABLE_LIVE_TI": False,
        }
    )
    with app.test_client() as test_client:
        yield test_client, app


def _auth_headers():
    return {"Authorization": f"Bearer {TEST_TOKEN}"}


class TestHealthEndpoint:
    """Verify /api/v1/health."""

    def test_health_no_auth_required(self, client):
        c, _ = client
        resp = c.get("/api/v1/health")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["api_version"] == "v1"
        assert data["status"] in ("healthy", "degraded")


class TestAuthAndValidation:
    """Verify Bearer auth, input validation, and SSRF protection."""

    def test_scan_requires_auth(self, client):
        c, _ = client
        resp = c.post("/api/v1/scan", json={"url": "https://example.com"})
        assert resp.status_code == 401
        assert resp.get_json()["error"] == "unauthorized"

    def test_scan_rejects_invalid_token(self, client):
        c, _ = client
        resp = c.post(
            "/api/v1/scan",
            json={"url": "https://example.com"},
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert resp.status_code == 401

    def test_scan_missing_url_field_returns_400(self, client):
        c, _ = client
        resp = c.post("/api/v1/scan", json={}, headers=_auth_headers())
        assert resp.status_code == 400
        assert resp.get_json()["error"] == "validation_error"

    def test_scan_invalid_scheme_returns_400(self, client):
        c, _ = client
        resp = c.post(
            "/api/v1/scan",
            json={"url": "file:///etc/passwd"},
            headers=_auth_headers(),
        )
        assert resp.status_code == 400
        data = resp.get_json()
        assert data["classification"] == "unavailable"
        assert "invalid_url" in data["reason_codes"]

    def test_scan_ssrf_blocked_returns_400(self, client):
        c, _ = client
        resp = c.post(
            "/api/v1/scan",
            json={"url": "http://127.0.0.1:5000/admin"},
            headers=_auth_headers(),
        )
        assert resp.status_code == 400
        data = resp.get_json()
        assert data["classification"] == "unavailable"
        assert "ssrf_blocked" in data["reason_codes"]


class TestScanAndHistoryFlow:
    """Verify end-to-end scan, cache blocking, and history CRUD."""

    def test_scan_valid_url_and_history_crud(self, client):
        c, _ = client
        resp = c.post(
            "/api/v1/scan",
            json={"url": "https://example.com/login"},
            headers=_auth_headers(),
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["classification"] in ("safe", "uncertain", "unavailable")
        assert data["decision"] in ("allow", "warn", "not_checked")
        assert "request_id" in data

        # History should now contain 1 entry
        hist = c.get("/api/v1/history", headers=_auth_headers())
        assert hist.status_code == 200
        hist_data = hist.get_json()
        assert hist_data["total"] == 1
        assert hist_data["entries"][0]["url"] == "https://example.com/login"

        # Clear history
        cleared = c.delete("/api/v1/history", headers=_auth_headers())
        assert cleared.status_code == 200
        assert cleared.get_json()["deleted_count"] == 1

        hist_after = c.get("/api/v1/history", headers=_auth_headers())
        assert hist_after.get_json()["total"] == 0

    def test_cache_known_malicious_blocks(self, client):
        c, app = client
        app.extensions["threat_cache"].set(
            "phish-test.example",
            verdict="malicious",
            source="controlled_test",
            reason="Approved test destination",
        )
        resp = c.post(
            "/api/v1/scan",
            json={"url": "https://phish-test.example/verify"},
            headers=_auth_headers(),
        )
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["classification"] == "phishing"
        assert data["decision"] == "block"


class TestRateLimitingAndErrorHandling:
    """Verify rate limiting and non-leaking error responses."""

    def test_rate_limit_enforced(self, tmp_path):
        app = create_app(
            {
                "TESTING": True,
                "API_AUTH_TOKEN": TEST_TOKEN,
                "HISTORY_DB_PATH": str(tmp_path / "rl.db"),
                "RATELIMIT_ENABLED": True,
                "RATE_LIMIT_DEFAULT": "100/minute",
                "RATE_LIMIT_SCAN": "2/minute",
                "ENABLE_LIVE_TI": False,
            }
        )
        with app.test_client() as c:
            for _ in range(2):
                r = c.post(
                    "/api/v1/scan",
                    json={"url": "https://example.com"},
                    headers=_auth_headers(),
                )
                assert r.status_code == 200
            r3 = c.post(
                "/api/v1/scan",
                json={"url": "https://example.com"},
                headers=_auth_headers(),
            )
            assert r3.status_code == 429
            assert r3.get_json()["error"] == "rate_limit_exceeded"

    def test_404_returns_clean_json(self, client):
        c, _ = client
        resp = c.get("/api/v1/does-not-exist")
        assert resp.status_code == 404
        assert resp.get_json()["error"] == "not_found"


class TestInvestigateEndpoints:
    """Verify /api/v1/investigate and export endpoints."""

    def test_investigate_ssrf_blocked(self, client):
        c, _ = client
        resp = c.post(
            "/api/v1/investigate",
            json={"url": "http://127.0.0.1/secret"},
            headers=_auth_headers(),
        )
        assert resp.status_code == 400
        assert resp.get_json()["investigation_status"] == "blocked"

    def test_investigate_and_export_markdown(self, client):
        from unittest.mock import patch
        from services.ti_providers import ProviderResult
        from tests.test_investigation import MockProvider

        c, app = client
        mock_p = MockProvider(
            "ip_geo_asn",
            ProviderResult(
                provider="ip_geo_asn",
                status="available",
                verdict="unknown",
                confidence="low",
                data={"asn": "AS15169", "asn_org": "Demo Host", "approximate_location": "US (Region-level only)"},
                reason="Demo geo",
            ),
        )
        app.extensions["investigation_service"].providers = [mock_p]

        with patch("services.investigation.resolve_and_validate_host", return_value=(["93.184.216.34"], False)):
            resp = c.post(
                "/api/v1/investigate",
                json={"url": "https://example.com/login"},
                headers=_auth_headers(),
            )
        assert resp.status_code == 200
        data = resp.get_json()
        req_id = data["request_id"]
        assert data["destination_ip"] == "93.184.216.34"

        # Retrieve saved investigation
        get_resp = c.get(f"/api/v1/investigate/{req_id}", headers=_auth_headers())
        assert get_resp.status_code == 200
        assert get_resp.get_json()["request_id"] == req_id

        # Export Markdown
        md_resp = c.get(f"/api/v1/investigate/{req_id}/export?format=markdown", headers=_auth_headers())
        assert md_resp.status_code == 200
        assert b"# PhishGuard AI" in md_resp.data


class TestThreatRulesEndpoint:
    """Verify /api/v1/threat-rules for browser extension DNR sync."""

    def test_threat_rules_requires_auth(self, client):
        c, _ = client
        resp = c.get("/api/v1/threat-rules")
        assert resp.status_code == 401

    def test_threat_rules_returns_active_malicious_only(self, client):
        c, app = client
        cache = app.extensions["threat_cache"]
        cache.set("bad-phish.example.org", verdict="malicious", reason="Test phish", ttl_seconds=3600)
        cache.set("good-site.example.org", verdict="safe", reason="Allowlisted", ttl_seconds=3600)
        cache.set("expired-phish.example.org", verdict="malicious", reason="Expired", ttl_seconds=-10)

        resp = c.get("/api/v1/threat-rules", headers=_auth_headers())
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["count"] == 1
        assert data["rules"][0]["domain"] == "bad-phish.example.org"

