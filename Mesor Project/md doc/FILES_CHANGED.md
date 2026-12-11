# PhishGuard AI — Files Changed During Post-Audit Remediation
**Date:** December 10, 2026

## Modified Files
1. `backend/services/history_store.py` — Converted `_connect()` to `@contextmanager` closing `sqlite3.Connection` in `finally:` (eliminates SQLite `ResourceWarning`s).
2. `backend/config/settings.py` — Added `RATE_LIMIT_STORAGE_URI`, `RATE_LIMIT_ALLOW_MEMORY_FALLBACK`, `PLACEHOLDER_SECRETS`, and `validate_production_config()`.
3. `backend/app.py` — Enforced `validate_production_config()` when `FLASK_ENV=production` and wired `RATE_LIMIT_STORAGE_URI` to `Limiter`.
4. `desktop/common/config_manager.py` — Replaced plaintext JSON token storage with `WindowsCredentialStore` (`CredWriteW`/`CredReadW`/`CredDeleteW`) and added legacy plaintext `config.json` token migration/scrubbing.
5. `desktop/tests/test_desktop_app.py` — Added assertions verifying `api_auth_token` is absent from `config.json` and added `test_legacy_plaintext_token_migrated_and_scrubbed`.

## Created Files
1. `deployment/server/wsgi.py` — Production WSGI entry point (Gunicorn / Waitress).
2. `deployment/server/nginx_phishguard.conf` — Production Nginx TLS 1.2/1.3 reverse proxy config.
3. `deployment/server/README.md` — Production WSGI, TLS, Redis rate-limit, and secret setup guide.
4. `backend/tests/test_production_security.py` — Tests for production secret/Redis validation and SQLite `ResourceWarning` cleanup.
5. `POST_AUDIT_REMEDIATION_REPORT.md`
6. `SECURITY_REMEDIATION_REPORT.md`
7. `PRODUCTION_DEPLOYMENT_REPORT.md`
8. `PLATFORM_VERIFICATION_STATUS.md`
9. `UPDATED_TEST_RESULTS.md`
10. `UPDATED_PENDING_ISSUES.md`
11. `FILES_CHANGED.md`
