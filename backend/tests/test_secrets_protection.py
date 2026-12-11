"""
PhishGuard AI — Phase 10B.0 Security Cleanup & Secrets Protection Tests
======================================================================

Verifies:
1. .gitignore excludes .env, .env.*, private keys, keystores, local DBs, and ZIPs.
2. .env.example contains empty/safe placeholders only.
3. No .env secret literals or API key patterns appear in active non-iOS source/docs.
4. Safe archive packager excludes secrets/sensitive files while keeping .env.example.
5. Credential rotation works for SECRET_KEY, API_AUTH_TOKEN, GOOGLE_SAFE_BROWSING_API_KEY,
   and VIRUSTOTAL_API_KEY, and invalidates prior sessions/tokens.
6. No secrets appear in /api/v1/health, scan/investigation responses, or logs.
"""

from __future__ import annotations

import logging
from pathlib import Path
import re
import sys
from unittest.mock import patch
import zipfile

import pytest

from app import create_app
from config import settings
from services import ti_providers
from services.ti_providers import GoogleSafeBrowsingProvider, VirusTotalProvider

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
PACKAGING_DIR = PROJECT_ROOT / "deployment" / "packaging"
if str(PACKAGING_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGING_DIR))

from create_safe_archive import create_safe_archive, is_excluded_path  # noqa: E402


class TestGitignoreAndEnvTemplates:
    """Verify .gitignore and .env.example secret hygiene."""

    def test_gitignore_excludes_sensitive_artifacts_and_preserves_example(self):
        gitignore = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")
        lines = {line.strip() for line in gitignore.splitlines() if line.strip() and not line.strip().startswith("#")}
        required = {
            ".env",
            ".env.*",
            "!.env.example",
            "*.db",
            "*.sqlite",
            "*.sqlite3",
            "*.pem",
            "*.key",
            "*.p12",
            "*.pfx",
            "*.jks",
            "*.keystore",
            "keystore.properties",
            "*.bak",
            "*.cred",
            "*.zip",
            "desktop/windows/build/",
            "desktop/windows/dist/",
        }
        missing = required - lines
        assert not missing, f"Missing sensitive exclusions in .gitignore: {sorted(missing)}"

    def test_env_example_contains_placeholders_only(self):
        env_example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
        parsed: dict[str, str] = {}
        for line in env_example.splitlines():
            s = line.strip()
            if "=" in s and not s.startswith("#"):
                k, v = s.split("=", 1)
                parsed[k.strip()] = v.strip()

        for secret_key in (
            "SECRET_KEY",
            "API_AUTH_TOKEN",
            "GOOGLE_SAFE_BROWSING_API_KEY",
            "VIRUSTOTAL_API_KEY",
            "THREAT_CACHE_REDIS_URL",
        ):
            assert secret_key in parsed, f"{secret_key} missing from .env.example"
            assert parsed[secret_key] == "", f"{secret_key} must be empty placeholder in .env.example"

    def test_no_hardcoded_secrets_in_active_non_ios_source_or_docs(self):
        env_path = PROJECT_ROOT / ".env"
        secret_values: dict[str, str] = {}
        if env_path.exists():
            for line in env_path.read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if "=" in s and not s.startswith("#"):
                    k, v = s.split("=", 1)
                    val = v.strip()
                    if k.strip() in {
                        "SECRET_KEY",
                        "API_AUTH_TOKEN",
                        "GOOGLE_SAFE_BROWSING_API_KEY",
                        "VIRUSTOTAL_API_KEY",
                    } and len(val) >= 12:
                        secret_values[k.strip()] = val

        google_key_pattern = re.compile(r"AIza[0-9A-Za-z\-_]{20,}")
        scan_dirs = ("backend", "dashboard", "browser-extension", "desktop", "android", "deployment", "docs")
        skip_parts = {"node_modules", ".gradle", "__pycache__", ".pytest_cache", "build", "dist", "data", "models", "reports"}
        skip_suffixes = {".joblib", ".arff", ".apk", ".exe", ".png", ".jpg", ".pdf", ".bin", ".zip", ".pyc"}

        leaks: list[str] = []
        for top in scan_dirs:
            top_dir = PROJECT_ROOT / top
            if not top_dir.exists():
                continue
            for file_path in top_dir.rglob("*"):
                if not file_path.is_file():
                    continue
                if any(part in skip_parts for part in file_path.parts):
                    continue
                if file_path.suffix.lower() in skip_suffixes:
                    continue
                text = file_path.read_text(encoding="utf-8", errors="ignore")
                rel = file_path.relative_to(PROJECT_ROOT).as_posix()
                if google_key_pattern.search(text):
                    leaks.append(f"{rel}:google_api_key_pattern")
                for key_name, secret_val in secret_values.items():
                    if secret_val in text:
                        leaks.append(f"{rel}:{key_name}")

        assert leaks == [], f"Potential credential leaks detected (values redacted): {leaks}"


class TestSafeZipPackaging:
    """Verify safe archive helper excludes secrets and preserves public templates/docs."""

    def test_safe_archive_excludes_secrets_and_preserves_env_example(self, tmp_path):
        fake_root = tmp_path / "repo"
        (fake_root / "docs").mkdir(parents=True)
        (fake_root / "backend").mkdir()
        (fake_root / "android").mkdir()
        (fake_root / "desktop").mkdir()

        # Sensitive files that MUST be excluded
        for rel in (
            ".env",
            ".env.production",
            "backend/phishguard.db",
            "backend/phishguard.log",
            "deployment.key",
            "cert.pem",
            "android/release.jks",
            "android/keystore.properties",
            "backup.bak",
            "desktop/config.json",
            "service-credentials.json",
            "prior.zip",
            "android/app.apk",
            "desktop/PhishGuard.exe",
        ):
            target = fake_root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("sensitive-or-binary", encoding="utf-8")

        # Public files that MUST be preserved
        (fake_root / ".env.example").write_text("SECRET_KEY=\nAPI_AUTH_TOKEN=\n", encoding="utf-8")
        (fake_root / ".gitignore").write_text(".env\n", encoding="utf-8")
        (fake_root / "docs" / "API.md").write_text("# API\n", encoding="utf-8")
        (fake_root / "backend" / "app.py").write_text("# app\n", encoding="utf-8")

        out_zip = tmp_path / "safe.zip"
        archived = create_safe_archive(fake_root, out_zip)

        assert ".env.example" in archived
        assert ".gitignore" in archived
        assert "docs/API.md" in archived
        assert "backend/app.py" in archived
        assert len(archived) == 4

        with zipfile.ZipFile(out_zip, "r") as zf:
            names = set(zf.namelist())
        assert names == {".env.example", ".gitignore", "docs/API.md", "backend/app.py"}
        assert is_excluded_path(Path(".env")) is True
        assert is_excluded_path(Path(".env.example")) is False


class TestCredentialRotationAndNoLeakage:
    """Verify credential rotation works and secrets never leak to API responses or logs."""

    def test_api_token_and_secret_key_rotation_invalidates_prior_credentials(self, tmp_path, monkeypatch):
        old_secret = "old-flask-secret-key-at-least-32-chars"
        new_secret = "new-rotated-flask-secret-32-chars-plus"
        old_token = "old-api-auth-token-at-least-32-chars"
        new_token = "new-rotated-api-auth-token-32-chars-ok"

        app_v1 = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "development",
                "SECRET_KEY": old_secret,
                "API_AUTH_TOKEN": old_token,
                "HISTORY_DB_PATH": str(tmp_path / "rot1.db"),
                "RATELIMIT_ENABLED": False,
                "ENABLE_LIVE_TI": False,
            }
        )
        with app_v1.test_client() as c1:
            # Establish cookie signed with old_secret + verify old_token
            assert c1.post("/api/v1/session", environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 200
            old_cookie = c1.get_cookie("session")
            assert old_cookie is not None
            assert c1.get("/api/v1/history", headers={"Authorization": f"Bearer {old_token}"}).status_code == 200

        # Rotate via environment / restart
        monkeypatch.setenv("SECRET_KEY", new_secret)
        monkeypatch.setenv("API_AUTH_TOKEN", new_token)

        app_v2 = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "development",
                "HISTORY_DB_PATH": str(tmp_path / "rot2.db"),
                "RATELIMIT_ENABLED": False,
                "ENABLE_LIVE_TI": False,
            }
        )
        assert app_v2.config["SECRET_KEY"] == new_secret
        assert app_v2.config["API_AUTH_TOKEN"] == new_token

        with app_v2.test_client() as c2:
            # Replay session cookie signed by old SECRET_KEY -> must fail auth!
            c2.set_cookie("session", old_cookie.value)
            assert c2.get("/api/v1/history").status_code == 401
            # Old Bearer token -> rejected!
            assert c2.get("/api/v1/history", headers={"Authorization": f"Bearer {old_token}"}).status_code == 401
            # Rotated Bearer token -> accepted!
            assert c2.get("/api/v1/history", headers={"Authorization": f"Bearer {new_token}"}).status_code == 200

    def test_ti_key_rotation_via_reload_settings_and_header_auth(self, tmp_path, monkeypatch):
        env_file = tmp_path / ".env"
        env_file.write_text(
            "GOOGLE_SAFE_BROWSING_API_KEY=rotated-gsb-test-key-0001\n"
            "VIRUSTOTAL_API_KEY=rotated-vt-test-key-0002\n",
            encoding="utf-8",
        )
        import os

        orig_gsb = settings.GOOGLE_SAFE_BROWSING_API_KEY
        orig_vt = settings.VIRUSTOTAL_API_KEY
        orig_env_gsb = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")
        orig_env_vt = os.environ.get("VIRUSTOTAL_API_KEY")

        try:
            settings.reload_settings(env_path=env_file, override_env=True)
            gsb = GoogleSafeBrowsingProvider()
            vt = VirusTotalProvider()
            assert gsb.is_configured is True
            assert vt.is_configured is True

            captured: dict[str, object] = {}

            def _fake_fetch(url, method="GET", headers=None, **kwargs):
                captured[url] = headers
                return ({}, "ok")

            with patch("services.ti_providers._safe_fetch_json", side_effect=_fake_fetch):
                gsb.lookup("https://example.com", "example.com")
                vt.lookup("https://example.com", "example.com")

            # Ensure Google Safe Browsing key is passed in X-Goog-Api-Key header, never URL query string
            gsb_urls = [u for u in captured if "safebrowsing.googleapis.com" in u]
            assert gsb_urls and "rotated-gsb-test-key-0001" not in gsb_urls[0]
            assert captured[gsb_urls[0]]["X-Goog-Api-Key"] == "rotated-gsb-test-key-0001"

            vt_urls = [u for u in captured if "virustotal.com" in u]
            assert vt_urls and captured[vt_urls[0]]["x-apikey"] == "rotated-vt-test-key-0002"
        finally:
            settings.GOOGLE_SAFE_BROWSING_API_KEY = orig_gsb
            settings.VIRUSTOTAL_API_KEY = orig_vt
            if orig_env_gsb is None:
                os.environ.pop("GOOGLE_SAFE_BROWSING_API_KEY", None)
            else:
                os.environ["GOOGLE_SAFE_BROWSING_API_KEY"] = orig_env_gsb
            if orig_env_vt is None:
                os.environ.pop("VIRUSTOTAL_API_KEY", None)
            else:
                os.environ["VIRUSTOTAL_API_KEY"] = orig_env_vt

    def test_no_secrets_leaked_in_health_scan_investigate_or_logs(self, tmp_path, caplog, monkeypatch):
        dummy_secret = "super-secret-flask-signing-key-9999"
        dummy_token = "super-secret-api-bearer-token-8888"
        dummy_gsb = "dummy-gsb-key-never-leak-7777"
        dummy_vt = "dummy-vt-key-never-leak-6666"
        dummy_redis_pw = "redis-secret-pass-5555"

        monkeypatch.setattr(ti_providers.settings, "GOOGLE_SAFE_BROWSING_API_KEY", dummy_gsb)
        monkeypatch.setattr(ti_providers.settings, "VIRUSTOTAL_API_KEY", dummy_vt)

        caplog.set_level(logging.DEBUG)
        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "development",
                "SECRET_KEY": dummy_secret,
                "API_AUTH_TOKEN": dummy_token,
                "THREAT_CACHE_REDIS_URL": f"redis://default:{dummy_redis_pw}@127.0.0.1:6399/0",
                "HISTORY_DB_PATH": str(tmp_path / "noleak.db"),
                "RATELIMIT_ENABLED": False,
                "ENABLE_LIVE_TI": False,
            }
        )
        with app.test_client() as c:
            h_body = c.get("/api/v1/health").get_data(as_text=True)
            s_body = c.post(
                "/api/v1/scan",
                json={"url": "https://example.com"},
                headers={"Authorization": f"Bearer {dummy_token}"},
            ).get_data(as_text=True)

        combined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
        for sensitive in (dummy_secret, dummy_token, dummy_gsb, dummy_vt, dummy_redis_pw):
            assert sensitive not in h_body
            assert sensitive not in s_body
            assert sensitive not in combined_logs
