"""
PhishGuard AI — Windows sklearn DLL Fallback Verification Tests
================================================================

Verifies that when ``sklearn`` DLL loading fails (e.g., blocked by Windows
Application Control), the Flask backend:
1. Does not crash on startup.
2. Reports ``model_loaded: false`` and ``status: "degraded"`` on ``/api/v1/health``.
3. Continues the URL scanning pipeline (Threat Cache & TI still run).
4. Never classifies a URL as ``safe`` merely because ML is unavailable.
5. Logs a diagnostic warning without exposing ``API_AUTH_TOKEN``.
"""

import logging
from unittest.mock import patch

from app import create_app


TEST_TOKEN = "fallback-secret-token-99999"


def test_sklearn_dll_import_error_graceful_fallback(tmp_path, caplog):
    with caplog.at_level(logging.WARNING):
        with patch(
            "ml.prediction.PhishingModelPredictor.load",
            side_effect=ImportError("DLL load failed while importing _seq_dataset: An Application Control policy has blocked this file."),
        ):
            app = create_app(
                {
                    "TESTING": True,
                    "API_AUTH_TOKEN": TEST_TOKEN,
                    "HISTORY_DB_PATH": str(tmp_path / "fallback.db"),
                    "RATELIMIT_ENABLED": False,
                    "ENABLE_LIVE_TI": False,
                }
            )

    # Diagnostic logged without exposing API token
    assert any("ML model could not be loaded" in rec.message for rec in caplog.records)
    assert TEST_TOKEN not in caplog.text

    with app.test_client() as client:
        # 1. Health reports degraded, model_loaded=False
        h = client.get("/api/v1/health").get_json()
        assert h["status"] == "degraded"
        assert h["model_loaded"] is False
        assert h["model_version"] == "none"

        # 2. Unknown URL must return unavailable/not_checked — NEVER safe
        s1 = client.post(
            "/api/v1/scan",
            json={"url": "https://example.com/login"},
            headers={"Authorization": f"Bearer {TEST_TOKEN}"},
        )
        assert s1.status_code == 200
        d1 = s1.get_json()
        assert d1["classification"] == "unavailable"
        assert d1["decision"] == "not_checked"
        assert d1["classification"] != "safe"

        # 3. Known malicious ThreatCache entry still blocks even without ML
        app.extensions["threat_cache"].set(
            "malicious-fallback.example",
            verdict="malicious",
            source="test_cache",
            reason="Confirmed threat",
        )
        s2 = client.post(
            "/api/v1/scan",
            json={"url": "https://malicious-fallback.example/"},
            headers={"Authorization": f"Bearer {TEST_TOKEN}"},
        )
        assert s2.status_code == 200
        d2 = s2.get_json()
        assert d2["classification"] == "phishing"
        assert d2["decision"] == "block"
