# PhishGuard AI — Backend & REST API Audit
**Audit Date:** December 10, 2026  
**Inspected:** `backend/app.py`, `backend/api/routes.py`, `backend/api/schemas.py`, `backend/config/settings.py`, `backend/services/history_store.py`, `backend/services/threat_cache.py`, `backend/services/url_validator.py`

---

## 1. Verified Controls
- **Endpoints (`backend/api/routes.py`):** `GET /api/v1/health`, `POST /api/v1/scan`, `GET/DELETE /api/v1/history`, `POST /api/v1/investigate`, `GET /api/v1/investigate/<id>`, `GET /api/v1/investigate/<id>/export`, `GET /api/v1/threat-rules` — zero broken or duplicate endpoints.
- **Auth & Production Fail-Fast:** `require_auth` uses `hmac.compare_digest`; `validate_production_config()` (`backend/config/settings.py`) blocks weak/placeholder `SECRET_KEY` or `API_AUTH_TOKEN` and `memory://` rate limiting when `FLASK_ENV=production` unless fallback is explicitly enabled.
- **SQLite Cleanup:** `HistoryStore._connect()` (`backend/services/history_store.py`) uses `@contextmanager` closing `conn` in `finally:`; **0 `ResourceWarning`s** in `138/138` pytest run.
- **SSRF & DNS Rebinding:** IPv4/IPv6 private, loopback, link-local, and metadata ranges blocked.

## 2. Issue Details

### `AUD-API-01`
- **Severity:** Medium
- **Exact File & Component:** `backend/services/threat_cache.py` — `ThreatCache` (`__init__`, `set`, `lookup`)
- **Evidence:** `self._entries: dict[str, ThreatCacheEntry] = {}` protected only by `threading.Lock()`.
- **Actual Impact:** Under multi-worker WSGI (`gunicorn --workers 4`), cached malicious verdicts and `/api/v1/threat-rules` are not shared across worker processes.
- **Recommended Fix:** Back `ThreatCache` with Redis (or SQLite) when `FLASK_ENV=production`.
- **Blocks Release?** Yes (for multi-worker production scaling); No (for single-worker/dev).
- **Verification Status:** Confirmed by source inspection.
