"""
PhishGuard AI — Windows Desktop Companion Automated Tests
=========================================================

Tests all 15+ required desktop scenarios with mocked backend responses
and offscreen Qt rendering (QT_QPA_PLATFORM=offscreen).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

DESKTOP_DIR = Path(__file__).resolve().parent.parent
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))

import pytest
import requests
from PySide6.QtWidgets import QApplication, QMessageBox

from common.api_client import BackendClient
from common.browser_detector import BrowserStatus
from common.config_manager import ConfigManager, DesktopConfig, validate_backend_url
from windows.main_window import PhishGuardMainWindow


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication([])
    yield app


def _make_mock_request(
    health_status=200,
    health_body=None,
    scan_status=200,
    scan_body=None,
    history_status=200,
    history_body=None,
):
    def _req(method, url, **kwargs):
        resp = MagicMock()
        if url.endswith("/api/v1/health"):
            if isinstance(health_body, Exception):
                raise health_body
            resp.status_code = health_status
            resp.json.return_value = health_body or {
                "status": "healthy",
                "model_loaded": True,
                "model_version": "rf-9-live-v1",
                "ti_providers": {
                    "google_safe_browsing": "disabled",
                    "virustotal": "disabled",
                    "urlhaus": "available",
                    "passive_dns": "available",
                    "local_threat_cache": "available",
                },
            }
            return resp
        if url.endswith("/api/v1/scan"):
            if isinstance(scan_body, Exception):
                raise scan_body
            resp.status_code = scan_status
            resp.json.return_value = scan_body or {
                "classification": "safe",
                "decision": "allow",
                "url": "https://example.com/",
                "reason_codes": ["model_low_risk"],
                "model_version": "rf-9-live-v1",
                "user_message": "Available checks did not identify a threat.",
            }
            return resp
        if url.endswith("/api/v1/history"):
            if method == "DELETE":
                resp.status_code = 200
                resp.json.return_value = {"deleted_count": 1}
                return resp
            resp.status_code = history_status
            resp.json.return_value = history_body or {"entries": [], "total": 0}
            return resp
        resp.status_code = 404
        return resp

    return _req


class TestConfigAndSecurity:
    def test_backend_url_validation_requires_https_for_remote(self):
        assert validate_backend_url("http://127.0.0.1:5000")[0] is True
        assert validate_backend_url("http://localhost:5000")[0] is True
        assert validate_backend_url("https://api.phishguard.example")[0] is True
        assert validate_backend_url("http://api.phishguard.example")[0] is False

    def test_config_persistence_and_clear(self, tmp_path):
        mgr = ConfigManager(tmp_path / "cfg.json")
        ok, _ = mgr.save(
            DesktopConfig(
                backend_url="http://127.0.0.1:5000",
                api_auth_token="test-tok-123",
                protection_enabled=False,
                notifications_enabled=False,
            )
        )
        assert ok is True
        raw_json = (tmp_path / "cfg.json").read_text(encoding="utf-8")
        assert "test-tok-123" not in raw_json
        assert "api_auth_token" not in raw_json
        loaded = mgr.load()
        assert loaded.api_auth_token == "test-tok-123"
        assert loaded.protection_enabled is False
        assert loaded.notifications_enabled is False

        mgr.clear()
        reset = mgr.load()
        assert reset.api_auth_token == ""
        assert reset.protection_enabled is True

    def test_legacy_plaintext_token_migrated_and_scrubbed(self, tmp_path):
        cfg_file = tmp_path / "legacy_cfg.json"
        cfg_file.write_text(
            '{"backend_url": "http://127.0.0.1:5000", "api_auth_token": "legacy-secret-99"}',
            encoding="utf-8",
        )
        mgr = ConfigManager(cfg_file)
        loaded = mgr.load()
        assert loaded.api_auth_token == "legacy-secret-99"
        scrubbed_raw = cfg_file.read_text(encoding="utf-8")
        assert "legacy-secret-99" not in scrubbed_raw
        assert "api_auth_token" not in scrubbed_raw
        mgr.clear()

    def test_credential_store_oserror_returns_failure_without_plaintext_fallback(self, tmp_path):
        failing_store = MagicMock()
        failing_store.get_token.return_value = ""
        failing_store.set_token.side_effect = OSError("Credential Manager access denied")

        cfg_file = tmp_path / "fail_cfg.json"
        mgr = ConfigManager(cfg_file, secret_store=failing_store)
        ok, msg = mgr.save(
            DesktopConfig(
                backend_url="http://127.0.0.1:5000",
                api_auth_token="do-not-leak-plaintext",
            )
        )
        assert ok is False
        assert "Credential Manager" in msg
        assert not cfg_file.exists()

    def test_ui_save_settings_shows_error_when_credential_store_fails(self, qapp, tmp_path):
        failing_store = MagicMock()
        failing_store.get_token.return_value = ""
        failing_store.set_token.side_effect = OSError("Credential store write error")

        mgr = ConfigManager(tmp_path / "ui_fail.json", secret_store=failing_store)
        client = BackendClient(
            "http://127.0.0.1:5000",
            "",
            request_fn=_make_mock_request(health_body={"status": "healthy", "model_loaded": True, "ti_providers": {}}),
        )
        win = PhishGuardMainWindow(config_manager=mgr, api_client=client, auto_refresh=False)
        win.set_url_input.setText("http://127.0.0.1:5000")
        win.set_token_input.setText("secret-token-xyz")
        win.save_settings()

        assert "Failed to store API token" in win.settings_feedback_lbl.text()
        assert win.api_client.api_auth_token == ""
        win.close()


class TestDesktopWindowAndBackendIntegration:
    def _build_window(self, tmp_path, req_fn, browsers=None):
        mgr = ConfigManager(tmp_path / "win_cfg.json")
        mgr.save(DesktopConfig(backend_url="http://127.0.0.1:5000", api_auth_token="valid-tok"))
        client = BackendClient("http://127.0.0.1:5000", "valid-tok", request_fn=req_fn)
        browser_fn = lambda: (
            browsers
            if browsers is not None
            else [
                BrowserStatus("Google Chrome", True, r"C:\Chrome\chrome.exe", "unavailable", "Verify at chrome://extensions/"),
                BrowserStatus("Microsoft Edge", False, None, "unavailable", "Not installed"),
            ]
        )
        return PhishGuardMainWindow(
            config_manager=mgr,
            api_client=client,
            browser_detector_fn=browser_fn,
            auto_refresh=False,
        )

    def test_startup_and_dashboard_rendering_with_missing_api_keys(self, qapp, tmp_path):
        win = self._build_window(tmp_path, _make_mock_request())
        assert win.ov_backend_lbl.text() == "Healthy"
        assert win.ov_prot_lbl.text() == "Active"
        # GSB & VT disabled must show Not Configured / Disabled
        assert win.ti_table.rowCount() >= 5
        gsb_status = next(
            win.ti_table.item(r, 1).text()
            for r in range(win.ti_table.rowCount())
            if win.ti_table.item(r, 0).text() == "google_safe_browsing"
        )
        assert "Not Configured" in gsb_status
        win.close()

    def test_backend_unavailable_and_ml_unavailable(self, qapp, tmp_path):
        win = self._build_window(
            tmp_path,
            _make_mock_request(health_body=requests.ConnectionError("Offline")),
        )
        assert win.ov_backend_lbl.text() == "Unavailable"
        assert "unreachable" in win.be_error_lbl.text().lower()

        # ML unavailable on degraded backend
        win2 = self._build_window(
            tmp_path,
            _make_mock_request(
                health_body={"status": "degraded", "model_loaded": False, "model_version": "none", "ti_providers": {}},
                scan_body={"classification": "unavailable", "decision": "not_checked", "user_message": "ML unavailable."},
            ),
        )
        assert "unavailable" in win2.be_model_lbl.text().lower()
        win2.quick_url_input.setText("https://example.com")
        out = win2.run_quick_scan()
        assert out.classification == "unavailable"
        assert out.classification != "safe"

    def test_auth_failure_handled_safely(self, qapp, tmp_path):
        win = self._build_window(
            tmp_path,
            _make_mock_request(
                history_status=401,
                history_body={"message": "Invalid API authentication token."},
                scan_status=401,
                scan_body={"message": "Invalid API authentication token."},
            ),
        )
        assert "Failed" in win.be_auth_lbl.text()
        win.quick_url_input.setText("https://example.com")
        out = win.run_quick_scan()
        assert out.auth_error is True
        assert out.classification == "unavailable"

    def test_protection_toggle_with_confirmation(self, qapp, tmp_path, monkeypatch):
        win = self._build_window(tmp_path, _make_mock_request())
        monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.No)
        win.toggle_protection_with_confirm()
        assert win.config.protection_enabled is True

        monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
        win.toggle_protection_with_confirm()
        assert win.config.protection_enabled is False
        assert win.ov_prot_lbl.text() == "Paused"

    def test_scan_history_loaded_and_empty_state(self, qapp, tmp_path):
        win_empty = self._build_window(tmp_path, _make_mock_request(history_body={"entries": [], "total": 0}))
        assert "No scan history" in win_empty.history_status_lbl.text()
        assert win_empty.history_table.rowCount() == 0

        win_data = self._build_window(
            tmp_path,
            _make_mock_request(
                history_body={
                    "entries": [
                        {
                            "url": "https://example.com/",
                            "classification": "safe",
                            "decision": "allow",
                            "model_version": "rf-9-live-v1",
                            "checked_at": "2026-12-09T12:00:00Z",
                        }
                    ],
                    "total": 1,
                }
            ),
        )
        assert win_data.history_table.rowCount() == 1
        assert win_data.ov_scans_lbl.text() == "1"

    def test_malicious_uncertain_and_cache_integration(self, qapp, tmp_path):
        req_fn = _make_mock_request(
            scan_body={
                "classification": "phishing",
                "decision": "block",
                "url": "https://evil-test.example/",
                "reason_codes": ["ti_malicious"],
                "model_version": "rf-9-live-v1",
                "user_message": "Blocked malicious destination.",
            }
        )
        win = self._build_window(tmp_path, req_fn)
        win.quick_url_input.setText("https://evil-test.example/")
        out1 = win.run_quick_scan()
        assert out1.classification == "phishing"
        assert out1.decision == "block"

        # Second call returns cached outcome
        out2 = win.api_client.scan_url("https://evil-test.example/")
        assert out2.from_cache is True

        # Uncertain advisory response
        win_unc = self._build_window(
            tmp_path,
            _make_mock_request(
                scan_body={
                    "classification": "uncertain",
                    "decision": "warn",
                    "url": "https://uncertain.example/",
                    "reason_codes": ["model_high_risk"],
                    "user_message": "Advisory warning.",
                }
            ),
        )
        win_unc.quick_url_input.setText("https://uncertain.example/")
        out_unc = win_unc.run_quick_scan()
        assert out_unc.classification == "uncertain"
        assert out_unc.decision == "warn"

    def test_browser_status_honest_and_notification_prefs(self, qapp, tmp_path):
        win = self._build_window(tmp_path, _make_mock_request(), browsers=[])
        assert win.ov_ext_lbl.text() == "No Browser Found"

        # Notifications disabled prevents sending
        win.config.notifications_enabled = False
        assert win.send_notification("k1", "Title", "Body") is False
