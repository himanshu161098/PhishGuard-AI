# PhishGuard AI — Backend & API Audit
**Audit Date:** December 10, 2026  
**Inspected Files:** `backend/app.py`, `backend/api/routes.py`, `backend/api/schemas.py`, `backend/config/settings.py`

---

## 1. Endpoint Inventory & Schema Consistency

| Endpoint | Auth (`require_auth`) | Rate Limit | Request / Query | Response Schema | Status |
|---|---|---|---|---|---|
| `GET /api/v1/health` | Public (No auth) | Default (`60/minute`) | — | `HealthResponse` (`status`, `model_loaded`, `model_version`, `ti_providers`, `api_version`, `server_time`) | **PASS** |
| `POST /api/v1/scan` | Bearer (`hmac.compare_digest`) | Stricter (`30/minute`) | `{"url": "..."}` | `DetectionResponse` (`request_id`, `url`, `classification`, `decision`, `reason_codes`, `model_version`, `checked_at`, `user_message`) | **PASS** |
| `GET /api/v1/history` | Bearer | Default | `?limit=50&offset=0` | `entries[]`, `total`, `limit`, `offset` | **PASS** |
| `DELETE /api/v1/history` | Bearer | Default | — | `{"message": ..., "deleted_count": N}` | **PASS** |
| `POST /api/v1/investigate` | Bearer | Default | `{"url": "..."}` | `InvestigationReport` | **PASS** |
| `GET /api/v1/investigate/<id>` | Bearer | Default | Path `request_id` | `InvestigationReport` or `404` | **PASS** |
| `GET /api/v1/investigate/<id>/export` | Bearer | Default | `?format=json\|markdown` | JSON or Markdown attachment | **PASS** |
| `GET /api/v1/threat-rules` | Bearer | Default | — | `{"rules": [...], "count": N}` | **PASS** |

---

## 2. Findings

| ID | Severity | Evidence | Status | Recommended Action | Blocks Release? |
|---|---|---|---|---|---|
| API-01 | **Medium** | `backend/app.py` lines 53–56 (`CORS` origins list `localhost`, `127.0.0.1`, `(chrome\|edge)-extension://.*`, omitting `safari-web-extension://.*`) | Mitigated in Phase 9 via native `SafariWebExtensionHandler` (`URLSession`) | Add `^safari-web-extension://.*$` only if direct Safari JS fetch is ever introduced | No (mitigated) |
| API-02 | **Medium** | `backend/app.py` lines 61–67 (`storage_uri="memory://"`) & `backend/config/settings.py` (`FLASK_DEBUG=True`, `FLASK_HOST="127.0.0.1"`) | Dev-only configuration | Configure production WSGI + Redis rate-limit backend + `FLASK_DEBUG=False` before public deployment | **Yes (Prod Deployment)** |
| API-03 | **Low** | `backend/tests/test_dashboard.py::TestDashboardAPIIntegration::test_history_pagination_and_clear` emits 2 SQLite `ResourceWarning`s | Minor test/store cleanup | Explicitly close SQLite connections in `HistoryStore` or context-manage connections cleanly | No |
| API-04 | **Info** | `backend/api/routes.py` — Zero duplicate, broken, or unused endpoints found | Clean | Maintain canonical `/api/v1/` contract | No |
