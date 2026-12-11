# PhishGuard AI — Production Deployment Report
**Date:** December 10, 2026  
**Files Created:** `deployment/server/wsgi.py`, `deployment/server/nginx_phishguard.conf`, `deployment/server/README.md`

---

## 1. WSGI Server Configuration
- `deployment/server/wsgi.py` exposes `application` (`create_app()`) with `FLASK_ENV=production` default for **Gunicorn** (Linux/macOS) and **Waitress** (Windows).

## 2. TLS Reverse Proxy Configuration
- `deployment/server/nginx_phishguard.conf` configures HTTP→HTTPS redirect, TLS 1.2/1.3 termination, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `X-Forwarded-For` proxying to `127.0.0.1:8000`.

## 3. Redis Rate Limiting & Fallback Policy
- `backend/app.py` reads `RATE_LIMIT_STORAGE_URI` (e.g., `redis://127.0.0.1:6379/0`).
- In `FLASK_ENV=production`, `memory://` is rejected at startup unless `RATE_LIMIT_ALLOW_MEMORY_FALLBACK=true` is explicitly configured for single-worker deployments.
- `FLASK_ENV=development` preserves `memory://` and local defaults for developer convenience.

## 4. Secret Hygiene
- Provider API keys (`GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`) remain strictly backend-only environment variables and are never returned to clients.
