"""
PhishGuard AI — Web Dashboard Integration & Security Tests
===========================================================
"""

import pytest

from app import create_app


TEST_TOKEN = "dashboard-test-token-98765"


@pytest.fixture
def dash_client(tmp_path):
    """Create a test Flask client serving both dashboard and API."""
    app = create_app(
        {
            "TESTING": True,
            "API_AUTH_TOKEN": TEST_TOKEN,
            "SECRET_KEY": "dashboard-flask-secret-xyz",
            "HISTORY_DB_PATH": str(tmp_path / "dash_test.db"),
            "RATELIMIT_ENABLED": False,
            "ENABLE_LIVE_TI": False,
        }
    )
    with app.test_client() as client:
        yield client, app


def _auth():
    return {"Authorization": f"Bearer {TEST_TOKEN}"}


class TestDashboardServingAndSecrets:
    """Verify dashboard assets load and never expose backend secrets."""

    def test_index_serves_all_required_sections(self, dash_client):
        c, _ = dash_client
        resp = c.get("/")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        for section in (
            "section-overview",
            "section-scanner",
            "section-investigation",
            "section-history",
            "section-profile",
            "section-settings",
        ):
            assert section in html
        assert "section-threat-intel" not in html
        assert "section-coverage" not in html
        assert "System &amp; Provider Health" not in html
        assert "Profile Information" in html
        assert "Update email" in html
        assert "Update password" in html
        assert "Visibility and safety" in html
        assert "Danger zone" in html
        assert "userMenuDropdown" in html
        assert "Privacy &amp; Security Controls" in html
        assert "Application Preferences" in html
        assert "authModal" not in html
        assert "tokenInput" not in html
        assert ">API Key<" not in html
        # Never expose backend secrets in HTML
        assert TEST_TOKEN not in html
        assert "dashboard-flask-secret-xyz" not in html

    def test_css_and_js_assets_served(self, dash_client):
        c, _ = dash_client
        css = c.get("/css/styles.css")
        js = c.get("/js/app.js")
        assert css.status_code == 200
        assert js.status_code == 200
        js_text = js.get_data(as_text=True)
        assert TEST_TOKEN not in js_text
        assert "GOOGLE_SAFE_BROWSING_API_KEY" not in js_text


class TestDashboardAPIIntegration:
    """Verify end-to-end dashboard flows against Flask REST API."""

    def test_history_pagination_and_clear(self, dash_client):
        c, _ = dash_client
        for i in range(3):
            r = c.post(
                "/api/v1/scan",
                json={"url": f"https://example-{i}.com/login"},
                headers=_auth(),
            )
            assert r.status_code == 200

        page1 = c.get("/api/v1/history?limit=2&offset=0", headers=_auth())
        assert page1.status_code == 200
        d1 = page1.get_json()
        assert d1["total"] == 3
        assert len(d1["entries"]) == 2

        page2 = c.get("/api/v1/history?limit=2&offset=2", headers=_auth())
        assert page2.status_code == 200
        assert len(page2.get_json()["entries"]) == 1

        del_r = c.delete("/api/v1/history", headers=_auth())
        assert del_r.status_code == 200
        assert del_r.get_json()["deleted_count"] == 3

    def test_same_origin_dashboard_session_auth_without_manual_token(self, dash_client):
        c, _ = dash_client
        # Without loading GET / or Bearer header, API remains protected (401)
        unauth = c.get("/api/v1/history")
        assert unauth.status_code == 401

        # Loading GET / establishes HttpOnly same-origin session for the dashboard
        home = c.get("/")
        assert home.status_code == 200
        hist = c.get("/api/v1/history")
        assert hist.status_code == 200

    def test_local_session_bootstrap_endpoint(self, dash_client):
        c, _ = dash_client
        boot = c.post("/api/v1/session", environ_base={"REMOTE_ADDR": "127.0.0.1"})
        assert boot.status_code == 200
        assert boot.get_json()["authenticated"] is True
        hist = c.get("/api/v1/history")
        assert hist.status_code == 200

        # Non-loopback remote address must be rejected
        remote = c.post("/api/v1/session", environ_base={"REMOTE_ADDR": "203.0.113.10"})
        assert remote.status_code == 403
