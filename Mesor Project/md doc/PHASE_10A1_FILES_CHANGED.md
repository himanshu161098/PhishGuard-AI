# PhishGuard AI — Phase 10A.1 Files Changed
**Date:** December 10, 2026

## Modified Files
1. `backend/config/settings.py` — Added `THREAT_CACHE_ALLOW_MEMORY_FALLBACK` and `THREAT_CACHE_REDIS_URL` validation in `validate_production_config()`.
2. `backend/app.py` — Passed `THREAT_CACHE_REDIS_URL` and `THREAT_CACHE_ALLOW_MEMORY_FALLBACK` into `validate_production_config()`.
3. `backend/api/schemas.py` — Added `cache_mode` and `is_shared` fields to `HealthResponse`.
4. `backend/api/routes.py` — Updated `GET /api/v1/health` to report actual `cache_mode`, `is_shared`, and `degraded` status on `memory_fallback`.
5. `backend/services/threat_cache.py` — Sanitized Redis warning logs (`type(exc).__name__` only).
6. `backend/tests/test_production_security.py` — Added `test_production_requires_threat_cache_redis_unless_fallback_explicit`.
7. `backend/tests/test_threat_cache_redis.py` — Added `test_health_endpoint_reports_accurate_cache_mode_and_no_credentials`.
8. `desktop/common/config_manager.py` — Caught `OSError` from `secret_store.set_token()` in `ConfigManager.save()`.
9. `desktop/tests/test_desktop_app.py` — Added `test_credential_store_oserror_returns_failure_without_plaintext_fallback` and `test_ui_save_settings_shows_error_when_credential_store_fails`.
10. `.env.example` — Added `THREAT_CACHE_ALLOW_MEMORY_FALLBACK=false`.
11. `deployment/server/README.md` — Documented `THREAT_CACHE_ALLOW_MEMORY_FALLBACK=false`.

## Created Files
1. `backend/tests/integration/test_redis_multiprocess.py` — Optional real Redis multi-process integration test.
2. `Mesor Project/md doc/PHASE_10A1_REMEDIATION_REPORT.md`
3. `Mesor Project/md doc/PHASE_10A1_SECURITY_REPORT.md`
4. `Mesor Project/md doc/PHASE_10A1_TEST_RESULTS.md`
5. `Mesor Project/md doc/PHASE_10A1_FILES_CHANGED.md`
6. `Mesor Project/md doc/PHASE_10A1_PENDING_ISSUES.md`
