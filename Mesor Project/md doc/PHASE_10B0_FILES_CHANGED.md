# PhishGuard AI — Phase 10B.0 Files Changed

**Phase:** 10B.0 — Security Cleanup & Secrets Protection  
**Date:** December 11, 2026

| File Path | Action | Summary of Change | Reason |
|---|---|---|---|
| `.gitignore` | Modified | Added `.env.*`, `!.env.example`, `*credentials*.json`, `*.bak`, `*.cred`, `desktop/config.json`, `desktop/windows/{build,dist,*.spec}`, `android/keystore.properties`, `keystore.properties`, `android/app/*.apk`, `*.jks`, `*.keystore`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.db`, `*.sqlite`, `*.sqlite3`, `*.zip`. | Prevent accidental Git tracking of environment files, DBs, keystores, private keys, and archives. |
| `browser-extension/tests/extension.test.mjs` | Modified | Removed literal `.env` `API_AUTH_TOKEN` from line 42 and replaced it with secret-free checks (`GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, `SECRET_KEY`, `AIza...`, `Bearer `). | Eliminated critical exposed `API_AUTH_TOKEN` literal in test file. |
| `backend/config/settings.py` | Modified | Added `reload_settings(env_path=None, override_env=True)` to refresh credentials and runtime flags cleanly. | Support explicit credential rotation for `SECRET_KEY`, `API_AUTH_TOKEN`, `GOOGLE_SAFE_BROWSING_API_KEY`, and `VIRUSTOTAL_API_KEY`. |
| `backend/app.py` | Modified | Updated `create_app()` to read runtime environment values (`FLASK_ENV`, `SECRET_KEY`, `API_AUTH_TOKEN`, rate-limit & Redis settings) dynamically from `os.environ` prior to `test_config`. | Ensure new app / worker initialization picks up rotated OS environment credentials without requiring module re-import. |
| `backend/services/ti_providers.py` | Modified | Updated `GoogleSafeBrowsingProvider.lookup()` to pass `X-Goog-Api-Key` via HTTP header instead of `?key=` query parameter. | Prevent Google Safe Browsing API key exposure in URLs, exceptions, or proxy logs. |
| `deployment/packaging/create_safe_archive.py` | Created | Added exclusion-enforcing project ZIP packager excluding `.env`, `.env.*`, DBs, private keys, keystores, backups, logs, and sensitive build outputs while preserving `.env.example` and docs. | Ensure future shareable project ZIP files never leak credentials or user scan databases. |
| `deployment/packaging/README.md` | Created | Documented safe archive generation command and exclusion policy. | Prevent unsafe raw directory zipping. |
| `backend/tests/test_secrets_protection.py` | Created | Added 7 automated regression tests for Git exclusions, placeholders, secret leakage scanning, ZIP safety, rotation invalidation, header auth, and clean logs/responses. | Automated verification for Phase 10B.0 security controls. |
| `Mesor Project/md doc/PHASE_10B0_*.md` | Created (5 files) | `SECURITY_CLEANUP_REPORT.md`, `SECRETS_AUDIT.md`, `TEST_RESULTS.md`, `FILES_CHANGED.md`, `PENDING_ISSUES.md`. | Required Phase 10B.0 deliverables stored in `Mesor Project/md doc/`. |
