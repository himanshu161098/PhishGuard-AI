# PhishGuard AI — Production Server Deployment Guide

## 1. Mandatory Production Environment Variables
Before starting with `FLASK_ENV=production`, configure `.env` with strong ($\ge 24$ chars), non-placeholder values:
```ini
FLASK_ENV=production
FLASK_DEBUG=false
SECRET_KEY=<64-hex-random-secret>
API_AUTH_TOKEN=<48-char-urlsafe-random-token>

# Remote Redis endpoints MUST use rediss:// (TLS enabled);
# plaintext redis:// is permitted ONLY for loopback (127.0.0.1 / localhost / ::1).
RATE_LIMIT_STORAGE_URI=rediss://:password@redis.example.com:6379/0
RATE_LIMIT_ALLOW_MEMORY_FALLBACK=false
THREAT_CACHE_REDIS_URL=rediss://:password@redis.example.com:6379/1
THREAT_CACHE_ALLOW_MEMORY_FALLBACK=false

# Reverse-proxy topology (1 = single Nginx proxy on loopback; 0 = direct)
TRUST_PROXY_COUNT=1

# Production Admin Dashboard Login (NEVER use default passwords)
ADMIN_USERNAME=security-admin
ADMIN_PASSWORD_HASH=<werkzeug-scrypt-or-pbkdf2-hash>

# Threat Intelligence API Keys (backend-only)
GOOGLE_SAFE_BROWSING_API_KEY=<restricted-google-cloud-api-key>
VIRUSTOTAL_API_KEY=<virustotal-api-key>
URLHAUS_ENABLED=true
URLHAUS_AUTH_KEY=<abuse-ch-urlhaus-auth-key>
```

Generate `ADMIN_PASSWORD_HASH` privately on the server (never embed plaintext passwords in `.env` or code):
```bash
python -c "from werkzeug.security import generate_password_hash; import getpass; print(generate_password_hash(getpass.getpass()))"
```

If `SECRET_KEY` or `API_AUTH_TOKEN` is missing, shorter than 24 characters, matches a development placeholder, or if a non-loopback Redis URL uses plaintext `redis://`, `create_app()` raises `RuntimeError` and refuses to start.

## 2. Production Dependency Installation
Install all backend + production WSGI/Redis dependencies from the project root:
```bash
pip install -r deployment/server/requirements-prod.txt
```

## 3. Rate Limiting & Shared ThreatCache Health Behavior
- **Production multi-worker default:** Requires `rediss://` (or loopback `redis://`) for both `RATE_LIMIT_STORAGE_URI` and `THREAT_CACHE_REDIS_URL`.
- **`GET /api/v1/health` accuracy:** Reports `"healthy"` in production **only** when the ML model is loaded and live shared Redis is active (`cache_mode="redis"`, `is_shared=True`). Explicit single-worker fallback (`THREAT_CACHE_ALLOW_MEMORY_FALLBACK=true`) and runtime Redis outages report `cache_mode="memory_fallback"`, `is_shared=False`, and `status="degraded"`.

## 4. Trusted Reverse Proxy Topology (Nginx → Gunicorn)
Place `deployment/server/nginx_phishguard.conf` directly in front of Gunicorn/Waitress:
1. Terminate HTTPS (TLS 1.2/1.3) in Nginx (`443 ssl`), forwarding `X-Forwarded-For`, `X-Forwarded-Proto`, and `Host`.
2. Bind Gunicorn strictly to loopback `127.0.0.1:8000` (firewall port `8000` from direct external traffic so clients cannot spoof `X-Forwarded-For` directly against Gunicorn):
   ```bash
   gunicorn --workers 4 --bind 127.0.0.1:8000 deployment.server.wsgi:application
   ```
3. `TRUST_PROXY_COUNT=1` configures `ProxyFix(x_for=1, x_proto=1, x_host=1, x_prefix=0)` so Flask-Limiter identifies the right-most proxy-appended client IP and ignores client-injected header prefixes.

## 5. Production Web Dashboard Authentication
- Local loopback auto-session (`/api/v1/session`) is strictly disabled (`HTTP 403`) when `FLASK_ENV=production`.
- Operators authenticate via `POST /api/v1/auth/login` using `ADMIN_USERNAME` + `ADMIN_PASSWORD_HASH`, receiving an `HttpOnly`, `SameSite=Lax`, `Secure` session cookie + `X-CSRF-Token` CSRF protection (rate-limited at `5/minute`). `API_AUTH_TOKEN` is never exposed to frontend JavaScript.
