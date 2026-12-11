# PhishGuard AI — Phase 10A Remediation Report
**Phase:** Phase 10A — Security & Backend Production Remediation  
**Date:** December 10, 2026  
**Excluded Components:** iOS Application (`PENDING — FUTURE UPDATE`), Safari Web Extension (`PENDING — FUTURE UPDATE`)

---

## 1. Remediations Implemented

### 1. `AUD-API-01` — Redis-Compatible Shared `ThreatCache`
- **Files Changed:** `backend/services/threat_cache.py`, `backend/config/settings.py`, `backend/app.py`, `backend/tests/test_threat_cache_redis.py`
- **Implementation:** Added optional Redis support (`THREAT_CACHE_REDIS_URL` / `redis_client`) with `KEY_PREFIX = "pg:tc:"` and TTL expiration (`ex=`). Preserves local in-memory mode (`cache_mode="memory"`, `is_shared=False`) when unconfigured. On Redis connection or runtime errors, logs a warning and degrades safely (`cache_mode="memory_fallback"`, `is_shared=False`) without silently claiming shared state or classifying URLs as `Safe`.
- **Test Evidence:** `test_threat_cache_redis.py` (**4/4 passed** within `142/142` backend `pytest`).

### 2. `AUD-DEP-01` — Production WSGI & Redis Dependencies
- **Files Created/Modified:** `deployment/server/requirements-prod.txt`, `deployment/server/README.md`
- **Implementation:** Pinned `gunicorn==23.0.0` (non-Windows), `waitress==3.0.2`, and `redis==5.2.1` alongside `-r ../../backend/requirements.txt`, and documented `pip install -r deployment/server/requirements-prod.txt` and `THREAT_CACHE_REDIS_URL`.

### 3. `AUD-DOC-01` — Windows Desktop Security Documentation
- **Files Modified:** `desktop/README.md`, `docs/DESKTOP_SECURITY.md`
- **Implementation:** Documented `WindowsCredentialStore` (`CredWriteW` / `CredReadW` / `CredDeleteW` via `advapi32.dll`), non-secret `config.json`, automatic migration/scrubbing of legacy plaintext tokens, and `ConfigManager.clear()` deletion of both JSON and Credential Manager entries.

### 4. `AUD-EXT-02` — Chrome/Edge MV3 Token Security Documentation
- **Files Modified:** `docs/EXTENSION_SECURITY.md`
- **Implementation:** Documented the MV3 `chrome.storage.local` threat model (unencrypted browser-profile storage, why custom JS crypto is avoided, and strict isolation from `content-script.js`, DOM, logs, and URLs).

### 5. `AUD-TI-01` — Threat Intelligence & Production Env Configuration
- **Files Modified:** `.env.example`
- **Implementation:** Documented `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, `URLHAUS_ENABLED`, `RATE_LIMIT_STORAGE_URI`, `RATE_LIMIT_ALLOW_MEMORY_FALLBACK`, and `THREAT_CACHE_REDIS_URL` with safe empty/dev defaults and explicit note that missing keys leave providers `disabled`/`not_configured` (never `Safe`).
