# PhishGuard AI — Production Deployment Audit
**Audit Date:** December 10, 2026  
**Inspected:** `deployment/server/wsgi.py`, `deployment/server/nginx_phishguard.conf`, `deployment/server/README.md`, `backend/requirements.txt`, `backend/app.py`, `backend/config/settings.py`

---

## 1. Verified Controls
- **WSGI Entry Point:** `deployment/server/wsgi.py` exposes `application = create_app()` with `FLASK_ENV=production`.
- **Nginx TLS Config:** `deployment/server/nginx_phishguard.conf` enforces TLS 1.2/1.3, HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
- **Fail-Fast Validation:** `validate_production_config()` enforces strong secrets and Redis rate limiting unless fallback is explicit.

## 2. Issue Details

### `AUD-DEP-01`
- **Severity:** Medium
- **Exact File & Component:** `backend/requirements.txt` & `deployment/server/`
- **Evidence:** `backend/requirements.txt` omits `waitress`, `gunicorn`, and `redis`, and no `deployment/server/requirements-prod.txt` exists.
- **Actual Impact:** Automated deployment using `pip install -r backend/requirements.txt` will not install the WSGI server or Redis rate-limit client.
- **Recommended Fix:** Create `deployment/server/requirements-prod.txt` (`waitress`, `gunicorn`, `redis`).
- **Blocks Release?** Yes (for automated production deployment).
- **Verification Status:** Confirmed by file inspection.

### `AUD-DEP-02`
- **Severity:** Low
- **Exact File & Component:** `deployment/server/` (Operations)
- **Evidence:** No live production server or scheduled SQLite backup job is running in this workspace.
- **Actual Impact:** Target server provisioning and backup automation remain to be executed at deployment time.
- **Recommended Fix:** Provision target server with Nginx + Gunicorn/Waitress + Redis + scheduled `sqlite3 .backup` job.
- **Blocks Release?** Yes (for live hosting); No (for repository readiness).
- **Verification Status:** Confirmed.
