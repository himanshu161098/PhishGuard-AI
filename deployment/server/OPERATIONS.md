# PhishGuard AI — Operations, Monitoring, Backup & Rollback Guide

## 1. Pre-Flight Validation (Before Starting WSGI)
Run the non-secret pre-flight validator in the staging/production environment:
```bash
python deployment/server/preflight_check.py --check-redis
```
All checks must exit `0` (`PASS`) before opening traffic.

## 2. Firewall & Reverse-Proxy Network Topology
- **Public Ingress:** Open **only** TCP ports `80` (HTTPS redirect) and `443` (Nginx TLS 1.2/1.3) on the host firewall (`ufw allow 80/tcp; ufw allow 443/tcp`).
- **Blocked Internal Ports:** Deny direct external access to Gunicorn/Waitress (`8000`) and Redis (`6379`):
  - Linux (`ufw`): `ufw deny 8000/tcp; ufw deny 6379/tcp`
  - Bind Gunicorn strictly to `127.0.0.1:8000` on bare-metal/VM hosts so clients cannot bypass Nginx and forge `X-Forwarded-For` headers (`TRUST_PROXY_COUNT=1`).
- **Nginx Validation:** Run `nginx -t` after any edit to `deployment/server/nginx_phishguard.conf`, then `systemctl reload nginx`.

## 3. Graceful Startup, Monitoring & Secret-Redacted Logging
- **WSGI Startup (Linux):**
  ```bash
  gunicorn --workers 4 --bind 127.0.0.1:8000 --graceful-timeout 30 deployment.server.wsgi:application
  ```
- **Health Monitoring (`GET /api/v1/health`):**
  - `200 OK` with `"status": "healthy"` requires loaded ML model + active shared Redis (`cache_mode="redis"`, `is_shared=true`).
  - `"status": "degraded"` indicates single-process fallback (`memory_fallback`), Redis disconnection, missing cache (`unavailable`), or unavailable ML (`model_loaded=false`).
- **Logging (`backend/phishguard.log`):**
  - `SecretRedactionFilter` automatically scrubs `SECRET_KEY`, `API_AUTH_TOKEN`, TI keys, `ADMIN_PASSWORD_HASH`, `Bearer` tokens, `X-Goog-Api-Key`, `Auth-Key`, and Redis passwords from rotated logs (`maxBytes=5MB`, `backupCount=3`).

## 4. Redis Outage & Recovery Behavior
- **During Outage:** `ThreatCache` catches Redis connection/operation exceptions, logs the exception class only (no credentials), flips `is_shared=false` and `cache_mode="memory_fallback"`, and causes `/api/v1/health` to report `"status": "degraded"`. Unavailable TI/cache **never** classifies URLs as `Safe`.
- **On Recovery:** Verify Redis TLS health, then run `test_redis_multiprocess.py` against staging Redis and restart/reload Gunicorn workers cleanly (`kill -HUP <master_pid>`).

## 5. SQLite Backup & Recovery (`backend/phishguard.db`)
- **Online Consistent Backup (safe while backend runs):**
  ```bash
  sqlite3 backend/phishguard.db ".backup '/var/backups/phishguard/phishguard_$(date +%F_%H%M).db'"
  ```
- **Restore Procedure:**
  1. Stop Gunicorn (`systemctl stop phishguard`).
  2. Copy verified backup over `backend/phishguard.db` (restrict file permissions: `chmod 600 backend/phishguard.db`).
  3. Start Gunicorn (`systemctl start phishguard`) and verify `/api/v1/health` and `/api/v1/history`.

## 6. Deployment Rollback Procedure
1. Preserve `.env` and `backend/phishguard.db` (never overwrite runtime secrets or user history during rollback).
2. Check out the previous verified Git tag/commit (`git checkout <prior_stable_commit>`).
3. Verify dependencies (`pip install -r deployment/server/requirements-prod.txt`) and run `python deployment/server/preflight_check.py`.
4. Gracefully restart Gunicorn/Waitress and verify `GET /api/v1/health` and `POST /api/v1/auth/login`.
