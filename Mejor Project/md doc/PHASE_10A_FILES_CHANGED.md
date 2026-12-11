# PhishGuard AI — Phase 10A Files Changed
**Date:** December 10, 2026

## Modified Files
1. `backend/services/threat_cache.py` — Added optional Redis client/URL support, `is_shared`/`cache_mode` properties, safe fallback to local memory on Redis errors, and `ttl <= 0` Redis key deletion.
2. `backend/config/settings.py` — Added `THREAT_CACHE_REDIS_URL`.
3. `backend/app.py` — Passed `THREAT_CACHE_REDIS_URL` to `ThreatCache`.
4. `deployment/server/README.md` — Documented `requirements-prod.txt` installation and `THREAT_CACHE_REDIS_URL`.
5. `desktop/README.md` — Documented `WindowsCredentialStore` and legacy token migration.
6. `docs/DESKTOP_SECURITY.md` — Updated security doc to reflect Windows Credential Manager storage and safe clearing.
7. `docs/EXTENSION_SECURITY.md` — Documented MV3 `chrome.storage.local` threat model and fixed numbering.
8. `.env.example` — Added `RATE_LIMIT_STORAGE_URI`, `RATE_LIMIT_ALLOW_MEMORY_FALLBACK`, `THREAT_CACHE_REDIS_URL`, and backend-only TI key notes.

## Created Files
1. `deployment/server/requirements-prod.txt` — Pinned `gunicorn==23.0.0`, `waitress==3.0.2`, `redis==5.2.1`.
2. `backend/tests/test_threat_cache_redis.py` — 4 unit tests for local memory, shared multi-worker Redis, startup failure, and runtime fallback.
3. `PHASE_10A_REMEDIATION_REPORT.md`
4. `PHASE_10A_SECURITY_REPORT.md`
5. `PHASE_10A_TEST_RESULTS.md`
6. `PHASE_10A_FILES_CHANGED.md`
7. `PHASE_10A_PENDING_ISSUES.md`
