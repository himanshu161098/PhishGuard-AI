# PhishGuard AI — Operations, Monitoring, Backup & Rollback Guide

## 1. Environment Variable Contract (Redis, TLS CA & Staging)
Keep runtime Redis settings strictly separate from optional integration tests:

| Variable | Purpose | Consumer(s) | Required? |
|---|---|---|---|
| `THREAT_CACHE_REDIS_URL` | Runtime URL for multi-worker `ThreatCache` (`rediss://` for remote TLS, `redis://127.0.0.1` loopback only) | `backend/config/settings.py`, `backend/app.py`, `deployment/server/preflight_check.py` | Required in prod unless fallback enabled |
| `RATE_LIMIT_STORAGE_URI` | Runtime storage URI for `Flask-Limiter` | `backend/config/settings.py`, `backend/app.py`, `deployment/server/preflight_check.py` | Required in prod unless fallback enabled |
| `THREAT_CACHE_ALLOW_MEMORY_FALLBACK` | Single-worker in-memory cache opt-in (marks `/health` `degraded`) | `settings.py`, `app.py`, `preflight_check.py` | Optional (`false` default) |
| `RATE_LIMIT_ALLOW_MEMORY_FALLBACK` | Single-worker rate-limit memory opt-in | `settings.py`, `app.py`, `preflight_check.py` | Optional (`false` default) |
| `REDIS_SSL_CA_CERTS` | Path to PEM CA cert/bundle for `rediss://` verification (`ssl_cert_reqs="required"` always kept) | `settings.py`, `ThreatCache`, `app.py` (`Limiter`), `preflight_check.py`, `test_redis_multiprocess.py`, `docker-compose.staging.yml` | Optional (default `/certs/redis-ca.crt` in Docker staging) |
| `REDIS_PASSWORD` | Password passed to `redis-staging` container `--requirepass` / `healthcheck` | `deployment/server/docker-compose.staging.yml` | Required for Compose stack |
| `PHISHGUARD_REAL_REDIS_URL` | Dedicated live Redis URL for cross-process integration tests (target isolated DB e.g. `/15`) | `backend/tests/integration/test_redis_multiprocess.py` | Test-only (leave unset in runtime `.env`) |

---

## 2. Supported Deployment Topologies (Do Not Mix Assumptions)

### A. Docker Compose Separate-Container Staging (`docker-compose.staging.yml` + `nginx_phishguard.docker.conf`)
- **Bridge Isolation:** All three services attach strictly to private bridge network `phishguard_internal`.
  - `redis-staging` (`expose: 6379`, NO `ports:`): TLS-only `--tls-port 6379 --port 0` with `--tls-ca-cert-file /certs/ca.crt`.
  - `phishguard-api` (`expose: 8000`, NO `ports:`): Gunicorn binds `0.0.0.0:8000` inside the bridge network only (`TRUST_PROXY_COUNT=1`). Public host traffic cannot reach `:8000` directly.
  - `nginx-proxy` (`ports: 80, 443`): Mounts `deployment/server/nginx_phishguard.docker.conf` and proxies via `upstream phishguard_backend { server phishguard-api:8000; }`.

### B. Host / Bare-Metal Linux VM (`nginx_phishguard.conf`)
- Host Nginx terminates TLS (`443 ssl http2`) using `deployment/server/nginx_phishguard.conf` (`upstream phishguard_backend { server 127.0.0.1:8000; }`).
- Bind Gunicorn strictly to host loopback (`--bind 127.0.0.1:8000`) and block external access with firewall rules (`ufw allow 80/tcp; ufw allow 443/tcp; ufw deny 8000/tcp; ufw deny 6379/tcp`).
- After editing host Nginx config, run `sudo nginx -t && sudo systemctl reload nginx`.

---

## 3. Private Provisioning of Redis & Nginx TLS Certificates (Staging)
Provision certificates privately on the Linux staging host before starting containers (**never commit `.crt`, `.pem`, or `.key` files**):

```text
deployment/server/certs/
├── redis/
│   ├── ca.crt      # Public CA cert (chmod 644) -> mounted into redis-staging & as ca-only (:ro) into phishguard-api
│   ├── redis.crt   # Redis server cert signed by ca.crt (chmod 644, SAN/CN matching redis-staging)
│   └── redis.key   # Redis private key (chmod 600, owned/readable by Redis UID 999 ONLY; never mounted into phishguard-api)
└── nginx/
    ├── fullchain.pem  # Staging HTTPS certificate chain (chmod 644)
    └── privkey.pem    # HTTPS private key (chmod 600)
```

> **Important:** `deployment/server/certs/redis/ca.crt` MUST exist as a regular readable file **before** `docker compose up -d`; otherwise Docker creates a directory at `/certs/redis-ca.crt` and TLS verification fails cleanly with an error.

Verify preflight before starting the stack:
```bash
python deployment/server/preflight_check.py --verify-tls-files
```
Once `redis-staging` is reachable from staging host/container, verify connectivity and cross-process sharing:
```bash
python deployment/server/preflight_check.py --verify-tls-files --check-redis
```

---

## 4. Graceful Startup, Monitoring & Secret-Redacted Logging
- **Docker Compose Staging Startup:**
  ```bash
  docker compose -f deployment/server/docker-compose.staging.yml up -d
  ```
- **Host/VM WSGI Startup (Linux):**
  ```bash
  gunicorn --workers 4 --bind 127.0.0.1:8000 --graceful-timeout 30 deployment.server.wsgi:application
  ```
- **Multi-Process Real Redis Integration Check (inside running staging container):**
  ```bash
  docker compose -f deployment/server/docker-compose.staging.yml exec \
    -e PHISHGUARD_REAL_REDIS_URL="rediss://:${REDIS_PASSWORD}@redis-staging:6379/15" \
    -e REDIS_SSL_CA_CERTS="/certs/redis-ca.crt" \
    phishguard-api python -m pytest backend/tests/integration/test_redis_multiprocess.py -v
  ```
- **Health Monitoring (`GET /api/v1/health`):**
  - `200 OK` with `"status": "healthy"` requires loaded ML model + active shared Redis (`cache_mode="redis"`, `is_shared=true`).
  - `"status": "degraded"` indicates single-process fallback (`memory_fallback`), Redis disconnection, missing cache (`unavailable`), or unavailable ML (`model_loaded=false`).
- **Logging (`backend/phishguard.log`):**
  - `SecretRedactionFilter` scrubs `SECRET_KEY`, `API_AUTH_TOKEN`, TI keys, `ADMIN_PASSWORD_HASH`, `REDIS_PASSWORD`, `Bearer` tokens, `X-Goog-Api-Key`, `Auth-Key`, and `rediss?://...@` passwords from rotated logs (`maxBytes=5MB`, `backupCount=3`).

---

## 5. Staging Troubleshooting Guide
1. **`CERTIFICATE_VERIFY_FAILED` when connecting to `rediss://`:**
   - Ensure `REDIS_SSL_CA_CERTS` points to the mounted public CA file (`/certs/redis-ca.crt` in Docker or `/etc/phishguard/certs/redis-ca.crt` on VM), verify `redis.crt` SAN includes `redis-staging` (or your Redis hostname), and verify `./certs/redis/ca.crt` is a file, not a directory stub created by Docker.
2. **Nginx `502 Bad Gateway` / `connect() failed (111: Connection refused)`:**
   - In Docker Compose, confirm `nginx-proxy` mounts `./nginx_phishguard.docker.conf` (upstream `phishguard-api:8000`), NOT host `./nginx_phishguard.conf` (`127.0.0.1:8000`). Confirm `phishguard-api` passed its container healthcheck.
3. **Redis integration test skips as `ENVIRONMENT UNAVAILABLE`:**
   - Ensure `PHISHGUARD_REAL_REDIS_URL` (separate from runtime `THREAT_CACHE_REDIS_URL`) and optional `REDIS_SSL_CA_CERTS` are set in the execution shell/container.

---

## 6. Redis Outage, SQLite Backup & Rollback Procedures
- **During Redis Outage:** `ThreatCache` catches connection/operation exceptions, logs exception class only (no credentials), flips `is_shared=false` and `cache_mode="memory_fallback"`, and causes `/api/v1/health` to report `"status": "degraded"`. Unavailable TI/cache **never** classifies URLs as `Safe`.
- **SQLite Online Backup (`backend/phishguard.db`):**
  ```bash
  sqlite3 backend/phishguard.db ".backup '/var/backups/phishguard/phishguard_$(date +%F_%H%M).db'"
  ```
- **Restore & Rollback:**
  1. Stop Gunicorn (`systemctl stop phishguard` or `docker compose ... down`), preserve `.env` and `certs/`, restore backup (`chmod 600 backend/phishguard.db`), check out prior verified commit, run `python deployment/server/preflight_check.py --verify-tls-files --check-redis`, restart, and verify `GET /api/v1/health` + `POST /api/v1/auth/login`.
