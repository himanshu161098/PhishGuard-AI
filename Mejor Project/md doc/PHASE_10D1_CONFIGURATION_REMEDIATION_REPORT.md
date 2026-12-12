# PhishGuard AI — Phase 10D.1 Staging Configuration Remediation & Pre-Deployment Audit Report

**Report Date:** December 12, 2026  
**Repository:** `c:\Users\himan\Downloads\pd\Project\PhishGuard-AI\` (`https://github.com/himanshu161098/PhishGuard-AI.git`)  
**Excluded Components:**  
- **iOS Application (`ios/PhishGuard/`):** `PENDING — FUTURE UPDATE` *(unmodified, excluded from totals)*  
- **Safari Web Extension (`ios/PhishGuard/PhishGuardSafariExtension/`):** `PENDING — FUTURE UPDATE` *(unmodified, excluded from totals)*

---

## 1. Exact Root Cause of Each Staging Mismatch

1. **Mismatch 1 — Redis Integration Test Environment Variable Contract:**
   - **Root Cause:** [docker-compose.staging.yml](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/docker-compose.staging.yml) documented `THREAT_CACHE_TEST_REDIS_URL="rediss://:..."` in its usage header while [test_redis_multiprocess.py](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/backend/tests/integration/test_redis_multiprocess.py) read `PHISHGUARD_REAL_REDIS_URL`, causing staging test invocations to silently skip as `ENVIRONMENT UNAVAILABLE`. Meanwhile, application runtime uses `THREAT_CACHE_REDIS_URL` and `RATE_LIMIT_STORAGE_URI`.
   - **Fix:** Standardized strictly on **`PHISHGUARD_REAL_REDIS_URL`** for optional isolated multi-process tests (`test_redis_multiprocess.py`, typically DB `/15`), completely separated from runtime `THREAT_CACHE_REDIS_URL` and `RATE_LIMIT_STORAGE_URI`. Removed the deprecated alias across configs/docs and updated `preflight_check.py` to reject `THREAT_CACHE_TEST_REDIS_URL` if set.

2. **Mismatch 2 — Nginx Upstream Loopback Assumption in Separate-Container Docker Compose:**
   - **Root Cause:** [nginx_phishguard.conf](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/nginx_phishguard.conf) hardcoded `proxy_pass http://127.0.0.1:8000;` (designed for single-host VM installs where Nginx and Gunicorn share loopback) AND was mounted directly into `nginx-proxy` inside `docker-compose.staging.yml` (`bridge` driver), where `127.0.0.1:8000` points back at `nginx-proxy` instead of `phishguard-api`.
   - **Fix:** Separated topologies cleanly without mixing host and bridge assumptions:
     - Created [nginx_phishguard.docker.conf](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/nginx_phishguard.docker.conf) with `upstream phishguard_backend { server phishguard-api:8000; }` for Compose bridge networking, mounted into `nginx-proxy` with `depends_on: phishguard-api: condition: service_healthy`.
     - Scoped [nginx_phishguard.conf](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/nginx_phishguard.conf) explicitly to Host / Bare-Metal VM deployments (`upstream phishguard_backend { server 127.0.0.1:8000; }`).

3. **Mismatch 3 — Custom Redis TLS CA Trust Configuration & Least-Privilege Mount:**
   - **Root Cause:** `docker-compose.staging.yml` configured `redis-staging` with custom CA `--tls-ca-cert-file /certs/ca.crt`, but neither mounted the public CA cert into `phishguard-api` nor forwarded an explicit `ssl_ca_certs` path into `ThreatCache`, `Flask-Limiter`, `preflight_check.py`, or `test_redis_multiprocess.py`.
   - **Fix:** Added standardized `REDIS_SSL_CA_CERTS` support via shared helpers `validate_redis_ca_cert_file()` and `build_redis_tls_kwargs()` in `backend/config/settings.py` (strictly keeping `ssl_cert_reqs="required"`), wired it into `ThreatCache`, `create_app()` (`Limiter` `storage_options` and `validate_production_config`), `preflight_check.py`, and `test_redis_multiprocess.py`, and updated `docker-compose.staging.yml` to mount **only the public CA cert** (`./certs/redis/ca.crt:/certs/redis-ca.crt:ro`, never `./certs/redis/redis.key`) into `phishguard-api` with `REDIS_SSL_CA_CERTS: ${REDIS_SSL_CA_CERTS:-/certs/redis-ca.crt}`.

---

## 2. Files Changed

| File | Action | Purpose |
|---|---|---|
| `backend/config/settings.py` | Modified | Added `REDIS_SSL_CA_CERTS`, `validate_redis_ca_cert_file()`, `build_redis_tls_kwargs()`, production CA checks, and `reload_settings()` support |
| `backend/services/threat_cache.py` | Modified | Added `ssl_ca_certs` support for `rediss://`, fail-closed CA check to `memory_fallback`, strict `ssl_cert_reqs="required"` |
| `backend/app.py` | Modified | Wired `REDIS_SSL_CA_CERTS` into `validate_production_config()`, `Limiter(storage_options=...)`, and `ThreatCache(ssl_ca_certs=...)` |
| `backend/services/logging_utils.py` | Modified | Added `REDIS_PASSWORD` to `SENSITIVE_ENV_VARS` scrubbed by `SecretRedactionFilter` |
| `backend/tests/integration/test_redis_multiprocess.py` | Modified | Standardized `PHISHGUARD_REAL_REDIS_URL` + optional `REDIS_SSL_CA_CERTS` via shared `build_redis_tls_kwargs` & `validate_redis_ca_cert_file` |
| `deployment/server/nginx_phishguard.docker.conf` | Created | Standalone Docker Compose Nginx reverse-proxy config (`upstream phishguard_backend { server phishguard-api:8000; }`) |
| `deployment/server/nginx_phishguard.conf` | Modified | Explicit Host/VM topology (`upstream phishguard_backend { server 127.0.0.1:8000; }`, Nginx 1.18+ compatible) |
| `deployment/server/docker-compose.staging.yml` | Modified | Fixed test command contract, `nginx_phishguard.docker.conf` mount, CA-only `:ro` mount + `REDIS_SSL_CA_CERTS`, `expose` without host `ports`, API `healthcheck` |
| `deployment/server/preflight_check.py` | Modified | Added deprecated variable rejection, `TRUST_PROXY_COUNT` bounds check, PEM CA validation, static Compose/Nginx validation, `--verify-tls-files`, dual Redis PING with custom CA |
| `deployment/server/OPERATIONS.md` | Modified | Documented complete variable contract table, separated Docker Compose vs Host VM topologies, private TLS provisioning, permissions, troubleshooting |
| `deployment/server/README.md` | Modified | Updated `REDIS_SSL_CA_CERTS` template and dual reverse-proxy topology instructions |
| `.env.example` | Modified | Added `REDIS_SSL_CA_CERTS`, plus non-secret reference notes for `REDIS_PASSWORD` & `PHISHGUARD_REAL_REDIS_URL` |
| `.gitignore` | Modified | Added `*.crt` and `deployment/server/certs/` to keep private staging certificates untracked |
| `deployment/packaging/create_safe_archive.py` | Modified | Excluded `*.crt` alongside `*.pem`/`*.key` in safe archives |
| `backend/pytest.ini` | Created | Registered `integration` pytest marker cleanly |
| `backend/tests/test_phase10d1_staging_configs.py` | Created | Added 11 static & unit/mock tests for env contracts, Compose/Nginx topologies, custom Redis CA trust, preflight failures, and log redaction |

*(Refreshed local gitignored staging archive `deployment/packaging/phishguard-ai-staging.zip`: `10,442,838 bytes`, `298` entries, `SHA-256: eee334c6b9cc95dd572e382b301f66fc0943da3db76a9d671074e9961e59a2b7`, `CRC_BAD: None`, `FORBIDDEN: []` — kept local, NOT published.)*

---

## 3. Environment Variable Contract Table (Traced From Source)

| Variable Name | Purpose | Actual Source Consumers | Required? |
|---|---|---|---|
| `THREAT_CACHE_REDIS_URL` | Runtime shared `ThreatCache` Redis URI (`rediss://` remote, loopback `redis://` allowed) | `settings.py`, `app.py`, `preflight_check.py` | Required in prod unless fallback=true |
| `RATE_LIMIT_STORAGE_URI` | Runtime `Flask-Limiter` storage backend URI | `settings.py`, `app.py`, `preflight_check.py` | Required in prod unless fallback=true |
| `THREAT_CACHE_ALLOW_MEMORY_FALLBACK` | Opt-in single-worker memory fallback (forces `/health` `degraded`) | `settings.py`, `app.py`, `preflight_check.py` | Optional (`false` default) |
| `RATE_LIMIT_ALLOW_MEMORY_FALLBACK` | Opt-in single-worker in-memory rate limit | `settings.py`, `app.py`, `preflight_check.py` | Optional (`false` default) |
| `REDIS_SSL_CA_CERTS` | Path to trusted PEM CA file for `rediss://` (`ssl_cert_reqs="required"` always kept) | `settings.py`, `ThreatCache`, `app.py` (`Limiter`), `preflight_check.py`, `test_redis_multiprocess.py`, `docker-compose.staging.yml` | Optional (`/certs/redis-ca.crt` default in Compose) |
| `REDIS_PASSWORD` | Redis server `--requirepass` & container healthcheck auth password | `docker-compose.staging.yml`, `logging_utils.py` (redacted) | Required for Compose stack |
| `PHISHGUARD_REAL_REDIS_URL` | Test-only live Redis URI for cross-process sharing test (e.g., isolated DB `/15`) | `backend/tests/integration/test_redis_multiprocess.py` | Test-only (unset in runtime `.env`) |

---

## 4. Docker Networking Design (Separate-Container Bridge Topology)

- **Internal Bridge (`phishguard_internal`):** Shared exclusively by `redis-staging`, `phishguard-api`, and `nginx-proxy`.
- **External Exposure Control:**
  - `redis-staging` declares `expose: ["6379"]` with **no `ports:`**; host and external clients cannot connect to Redis directly.
  - `phishguard-api` runs Gunicorn (`--workers 4 --bind 0.0.0.0:8000`) with `expose: ["8000"]` and **no `ports:`**, reachable only via `nginx-proxy` over `phishguard_internal`.
  - `nginx-proxy` is the **only** container binding host ingress ports (`80:80` redirecting to `443:443`), resolving `http://phishguard_backend` (`server phishguard-api:8000;`) via Docker's internal DNS (`127.0.0.11`) after `phishguard-api` passes its Python healthcheck (`/api/v1/health`).
- **Host / Bare-Metal Topology Separation:** Bare-metal Linux VM installs use [nginx_phishguard.conf](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/nginx_phishguard.conf) (`127.0.0.1:8000`) with Gunicorn bound strictly to `127.0.0.1:8000` and host firewall (`ufw`) blocking external access to `8000/tcp` and `6379/tcp`. Neither topology's upstream file works in the other, preventing accidental cross-topology breakage.

---

## 5. Redis CA Trust Design

1. **Strict Certificate Verification:** `build_redis_tls_kwargs(uri, ssl_ca_certs)` applies TLS parameters only when `uri` starts with `rediss://`, always setting `ssl_cert_reqs="required"` and adding `"ssl_ca_certs": ssl_ca_certs` when supplied. Certificate verification is never disabled.
2. **Fail-Fast & Fail-Closed Validation:**
   - `validate_redis_ca_cert_file()` verifies any non-empty `REDIS_SSL_CA_CERTS` is an existing, readable regular file containing `-----BEGIN CERTIFICATE-----`.
   - In `FLASK_ENV=production`, `create_app()` and `preflight_check.py` refuse startup (`RuntimeError` / exit `1`) if `REDIS_SSL_CA_CERTS` is missing, a directory (preventing silent Docker directory-mount mistakes), empty, or non-PEM.
   - `ThreatCache` degrades cleanly to `memory_fallback` (`is_shared=False`) on invalid CA without classifying unknown URLs as `Safe`.
   - `Flask-Limiter` receives `storage_options=build_redis_tls_kwargs(rate_limit_uri, redis_ca_certs)` when `RATE_LIMIT_STORAGE_URI` uses `rediss://`.
3. **Least-Privilege Container Mount & Private Provisioning:**
   - Operators create `./deployment/server/certs/redis/{ca.crt,redis.crt,redis.key}` and `./deployment/server/certs/nginx/{fullchain.pem,privkey.pem}` privately on the Linux host (`ca.crt` / `redis.crt` `0644`, private keys `0600`).
   - `redis-staging` mounts `./certs/redis:/certs:ro`; `phishguard-api` mounts **only the public CA file** `./certs/redis/ca.crt:/certs/redis-ca.crt:ro`, ensuring the API workers never access `redis.key`.

---

## 6. Automated Tests & Exact Fresh Execution Results *(Static & Unit Evidence)*

**Active Non-iOS Unit/Mocked/Static Total (zero double-counting):** **217 passed, 0 failed** (plus **1 skipped** real-Redis integration check marked `NOT VERIFIED`).

| Suite | Exact Command Executed | Result | Evidence Classification | Status |
|---|---|---|---|---|
| **Backend Complete Suite (`pytest`)** *(includes 11 new `test_phase10d1_staging_configs.py` tests)* | `Set-Location backend; python -m pytest --ignore=tests/integration -q --tb=short` | **182 passed**, `0 failed` (`22.37s`) | Unit / Mock / Static | **`PASS`** |
| **Real Redis Multi-Process Integration (`pytest`)** | `Set-Location backend; python -m pytest tests/integration/test_redis_multiprocess.py -v --tb=short` | **1 skipped** (`0.29s`) | Live Redis Required | **`NOT VERIFIED`** *(Env unavailable)* |
| **Windows Desktop Companion (`pytest`)** | `$env:QT_QPA_PLATFORM="offscreen"; python -m pytest desktop/tests/test_desktop_app.py -q --tb=short` | **12 passed**, `0 failed` (`3.61s`) | Offscreen Qt / Unit | **`PASS`** |
| **Chrome & Edge Extension (`jest`)** | `Set-Location browser-extension; npm test` | **10 passed**, `10 total` (`1.215s`) | Unit / Mock | **`PASS`** |
| **Android JVM Unit Tests (`gradle`)** | `$env:JAVA_HOME="C:\Program Files\Eclipse Adoptium\jdk-17.0.21.10002-hotspot"; Set-Location android; & "$env:LOCALAPPDATA\Gradle\gradle-8.7\bin\gradle.bat" :app:testDebugUnitTest --rerun --no-daemon --console=plain` | **13 passed**, `0 failures`, `0 skipped` (`PhishGuardRepositoryTest=4`, `UrlValidatorTest=5`, `MainViewModelTest=4`, `43s`) | JVM Unit / Mock | **`PASS`** |

---

## 7. Static Validation Evidence

- **Compose YAML Schema Parse (`yaml.safe_load`):** Confirmed `services == ['redis-staging', 'phishguard-api', 'nginx-proxy']`, zero `ports:` on internal services, and `nginx-proxy` publishing `['80:80', '443:443']`.
- **Active Alias Scan (`STALE_VAR_HITS: []`):** Verified zero remaining operational references to `THREAT_CACHE_TEST_REDIS_URL` across `.env.example`, `docker-compose.staging.yml`, `OPERATIONS.md`, `README.md`, and `test_redis_multiprocess.py`.
- **Standalone Preflight CLI (`python deployment/server/preflight_check.py`):** Exited **`1`** on local dev `.env` (expected because `FLASK_ENV=development`, `FLASK_DEBUG` enabled, and production `ADMIN_USERNAME`/`ADMIN_PASSWORD_HASH` missing), while reporting **`PASS`** for:
  - `TRUST_PROXY_COUNT=0 validated`
  - `phishing_rf_9_live.joblib present`
  - `docker-compose.staging.yml` uses `PHISHGUARD_REAL_REDIS_URL` contract
  - `docker-compose.staging.yml` mounts `nginx_phishguard.docker.conf`
  - `phishguard-api` mounts only public Redis CA cert and sets `REDIS_SSL_CA_CERTS`
  - Docker Nginx config static syntax & upstream (`phishguard-api:8000`)
  - Host VM Nginx config static syntax & upstream (`127.0.0.1:8000`)
  - Zero `.env` secrets or credentials printed.

---

## 8. Remaining Live Infrastructure Blockers

1. **No Linux Staging Host Available (`NOT VERIFIED`):** Live execution of `docker compose up -d`, `nginx -t`, Gunicorn multi-worker runtime, real `rediss://` TLS handshake with mounted CA, cross-process Redis sharing (`test_redis_multiprocess.py`), firewall external-port blocking checks, HTTPS TLS 1.2/1.3 cert chain, Admin Login behind Nginx, and SQLite backup/rollback drills remain `NOT VERIFIED` until executed on an authorized Linux host.
2. **Google Safe Browsing Live Probe (`FAIL` — unchanged since Phase 10D):** Live provider probe returns `http_403:PERMISSION_DENIED` until Safe Browsing API enablement/key restrictions are corrected in Google Cloud Console.
3. **URLhaus (`NOT VERIFIED` — optional):** `URLHAUS_AUTH_KEY` remains unconfigured.
4. **Deferred Client Release Phases (Out of 10D.1 Scope):** Windows EXE Authenticode signing (`NotSigned`), Android `assembleRelease` signing + physical phone QA, Chrome/Edge GUI verification, and future iOS/Safari implementation.

---

## 9. Updated Staging Deployment Instructions (When Linux Host Is Ready)

1. Provision private `.env` at repo root (`FLASK_ENV=production`, `FLASK_DEBUG=0`, `SECRET_KEY`, `API_AUTH_TOKEN`, `TRUST_PROXY_COUNT=1`, `CORS_ALLOWED_ORIGINS=https://<staging-host>`, `THREAT_CACHE_REDIS_URL=rediss://:<pw>@redis-staging:6379/1`, `RATE_LIMIT_STORAGE_URI=rediss://:<pw>@redis-staging:6379/0`, `REDIS_SSL_CA_CERTS=/certs/redis-ca.crt`, `REDIS_PASSWORD=<pw>`, `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`, TI keys).
2. Provision TLS certs under `deployment/server/certs/redis/{ca.crt,redis.crt,redis.key}` and `deployment/server/certs/nginx/{fullchain.pem,privkey.pem}` (`ca.crt` must be a regular `0644` file before container launch).
3. Run preflight: `python deployment/server/preflight_check.py --verify-tls-files` (must exit `0`).
4. Start Compose staging stack: `docker compose -f deployment/server/docker-compose.staging.yml up -d`.
5. Run live multi-process Redis verification + check health/Nginx:
   - `docker compose -f deployment/server/docker-compose.staging.yml exec -e PHISHGUARD_REAL_REDIS_URL="rediss://:${REDIS_PASSWORD}@redis-staging:6379/15" -e REDIS_SSL_CA_CERTS="/certs/redis-ca.crt" phishguard-api python -m pytest backend/tests/integration/test_redis_multiprocess.py -v`
   - `docker compose -f deployment/server/docker-compose.staging.yml exec nginx-proxy nginx -t`
   - `python deployment/server/preflight_check.py --verify-tls-files --check-redis`
   *(For bare-metal Ubuntu/Debian VM installs without Docker, follow `deployment/server/OPERATIONS.md` Section 2B with `nginx_phishguard.conf` targeting `127.0.0.1:8000`.)*

---

## 10. Explicit GO / HOLD Decision

### **`HOLD`** *(For Live Production & Live Staging Sign-Off)*

All three configuration mismatches from Phase 10D have been cleanly remediated in source, preflight checks, documentation, and static/unit tests (**217 passed, 0 failed**), making the staging configuration **ready for controlled execution on an authorized Linux host**. However, **public production deployment remains `HOLD`** because live Linux Docker/Nginx/Gunicorn/`rediss://` verification (`1 skipped` integration test) has not run on a real host and **Google Safe Browsing still returns `http_403:PERMISSION_DENIED`**.

**Stopped per approval gate.** No public deployment performed, no staging archive published, no client signing started, and no iOS/Safari files touched. Waiting for explicit approval before the next phase.
