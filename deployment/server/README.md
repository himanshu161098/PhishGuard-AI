# PhishGuard AI — Production Server Deployment Guide

## 1. Mandatory Production Environment Variables
Before starting with `FLASK_ENV=production`, configure `.env` with strong (>= 24 chars), non-placeholder values:
```ini
FLASK_ENV=production
FLASK_DEBUG=false
SECRET_KEY=<64-hex-random-secret>
API_AUTH_TOKEN=<48-char-urlsafe-random-token>
RATE_LIMIT_STORAGE_URI=redis://127.0.0.1:6379/0
RATE_LIMIT_ALLOW_MEMORY_FALLBACK=false
THREAT_CACHE_REDIS_URL=redis://127.0.0.1:6379/1
THREAT_CACHE_ALLOW_MEMORY_FALLBACK=false
```
If `SECRET_KEY` or `API_AUTH_TOKEN` is missing, shorter than 24 characters, or matches a development placeholder, `create_app()` raises `RuntimeError` and refuses to start.

## 2. Production Dependency Installation
Install all backend + production WSGI/Redis dependencies from the project root:
```bash
pip install -r deployment/server/requirements-prod.txt
```

## 3. Rate Limiting & Shared ThreatCache (Redis + Safe Fallback Policy)
- **Production default:** Requires `RATE_LIMIT_STORAGE_URI=redis://...` so rate limits are shared across WSGI workers, and supports `THREAT_CACHE_REDIS_URL=redis://...` for shared `ThreatCache` verdicts across workers.
- **Documented fallback:** If Redis is unreachable at runtime, `ThreatCache` degrades safely to per-worker local memory (`cache_mode="memory_fallback"`, `is_shared=False`) without claiming shared state or classifying URLs as `Safe`. For single-process deployments without Redis, set `RATE_LIMIT_ALLOW_MEMORY_FALLBACK=true` explicitly.

## 4. Production WSGI Startup
- **Linux / macOS (Gunicorn):**
  ```bash
  gunicorn --workers 4 --bind 127.0.0.1:8000 deployment.server.wsgi:application
  ```
- **Windows (Waitress):**
  ```powershell
  waitress-serve --host=127.0.0.1 --port=8000 deployment.server.wsgi:application
  ```

## 5. TLS Reverse Proxy
Place `deployment/server/nginx_phishguard.conf` (or Caddy/Traefik equivalent) in front of `127.0.0.1:8000` to enforce TLS 1.2/1.3, HSTS, and `X-Forwarded-For`. Never expose the Flask development server directly to the public internet.
