# PhishGuard AI — Phase 10D.2 Authorized Linux Staging Deployment & Live Verification Report

**Report Date:** December 12, 2026  
**Repository:** `c:\Users\himan\Downloads\pd\Project\PhishGuard-AI\` (`https://github.com/himanshu161098/PhishGuard-AI.git`)  
**Phase Scope:** Isolated Controlled Staging Verification Only *(NOT Public Production Deployment)*  
**Excluded Components:**  
- **iOS Application (`ios/PhishGuard/`):** `NOT APPLICABLE` (`PENDING — FUTURE UPDATE`, untouched and excluded)  
- **Safari Web Extension (`ios/PhishGuard/PhishGuardSafariExtension/`):** `NOT APPLICABLE` (`PENDING — FUTURE UPDATE`, untouched and excluded)

---

## Executive Decision: **`STAGING HOLD`**

**Mandatory Pre-Deployment Gate Decision:** Live Linux staging deployment was **stopped cleanly at Gate Step 5/6** because **no authorized Linux staging host or Docker / Docker Compose container runtime exists on this machine**, and live **Google Safe Browsing still returns `http_403:PERMISSION_DENIED` (`FAIL`)**. No mocks or local Windows workarounds were substituted for live Linux/Docker/TLS verification.

All Phase 10D.1 staging artifacts (`phishguard-ai-staging.zip`, `docker-compose.staging.yml`, `nginx_phishguard.docker.conf`, `preflight_check.py`, `OPERATIONS.md`) and the full non-iOS unit/mocked/static test baseline (**217 passed, 0 failed**, **1 skipped** integration) were independently re-verified.

---

## 1. Host Availability and Deployment Environment — **`FAIL / ENVIRONMENT UNAVAILABLE`**

| Check Target | Exact Command / Check | Observed Output | Status |
|---|---|---|---|
| **Windows Container / Staging Tools** | `Get-Command docker, docker-compose, podman, redis-server, redis-cli, nginx, gunicorn, waitress-serve` | All `NOT FOUND` | **`FAIL`** |
| **Docker Desktop Executable** | `Test-Path "C:\Program Files\Docker\Docker\Docker Desktop.exe"` | `False` | **`FAIL`** |
| **Remote Staging SSH Targets** | `Get-Command ssh`; `Test-Path "$env:USERPROFILE\.ssh\config"` | `ssh.exe` present; `.ssh\config` = `False` (no staging host configured) | **`FAIL`** |
| **WSL2 `Ubuntu` Distro** | `wsl -d Ubuntu -- /bin/sh -c "uname -a; which python3 docker podman redis-server nginx gunicorn"` | Kernel `Linux MSI 6.18.58.1-microsoft-standard-WSL2`; only `/usr/bin/python3`; zero container/proxy/Redis tools (`wsl -d kali-linux` also zero tools) | **`FAIL`** |

**Conclusion:** Gate condition *"If no host is available, stop live deployment and produce a precise blocker report"* triggered cleanly. No cloud instances or external services were provisioned.

---

## 2. Archive SHA-256 and Integrity — **`PASS`** *(Preserved Unmodified)*

- **File Path:** `c:\Users\himan\Downloads\pd\Project\PhishGuard-AI\deployment\packaging\phishguard-ai-staging.zip`
- **File Size:** `10,442,838` bytes (`298` archived entries)
- **Recalculated SHA-256:** `eee334c6b9cc95dd572e382b301f66fc0943da3db76a9d671074e9961e59a2b7`
- **Matches Phase 10D.1 Reported Hash (`MATCHES_10D1_HASH`):** `True` (**`PASS`**)
- **CRC Integrity (`zipfile.testzip()`):** `None` (0 corrupted files — **`PASS`**)
- **Forbidden Exclusions (`ZIP_FORBIDDEN`):** `[]` — `.env`, `.env.*`, `*.db`, `*.sqlite*`, `*.log`, `*.pem`, `*.crt`, `*.key`, `*.jks`, `*.keystore`, `*.apk`, `*.exe`, `keystore.properties`, `local.properties`, and `desktop/config.json` all verified absent (**`PASS`**).
- **Required Staging Assets Present:** `.env.example`, `docker-compose.staging.yml`, `nginx_phishguard.docker.conf`, `nginx_phishguard.conf`, `preflight_check.py`, `OPERATIONS.md`, `wsgi.py`, `requirements-prod.txt`, and `backend/models/phishing_rf_9_live.joblib` (`ZIP_REQUIRED_FILES: PASS`).

---

## 3. Production Preflight Result — **`FAIL` (Local Dev Host) / `NOT VERIFIED` (Live Linux Host)**

- **Command Executed:** `python deployment/server/preflight_check.py --verify-tls-files --check-redis`
- **Exit Code:** **`1`**
- **Sanitized Output Observed (zero secret values logged):**
  - **`FAIL`:** `FLASK_ENV is 'development' (expected 'production').`
  - **`FAIL`:** `Production startup blocked: FLASK_DEBUG must be disabled (0/false) in production.`
  - **`FAIL`:** `ADMIN_USERNAME or valid scrypt/pbkdf2 ADMIN_PASSWORD_HASH missing.`
  - **`FAIL`:** 5 staging TLS files absent locally under `deployment/server/certs/` (`certs/redis/ca.crt`, `redis.crt`, `redis.key`, `certs/nginx/fullchain.pem`, `privkey.pem` — expected since private certs are provisioned only privately on the staging host and gitignored).
  - **`PASS`:** `TRUST_PROXY_COUNT=0 validated`, `phishing_rf_9_live.joblib present`, `docker-compose.staging.yml` uses `PHISHGUARD_REAL_REDIS_URL`, mounts `nginx_phishguard.docker.conf`, `phishguard-api` mounts only public Redis CA cert and sets `REDIS_SSL_CA_CERTS`, and both Docker & Host Nginx configs pass static syntax/upstream validation.
- **Live Staging `.env` + `--check-redis` PING:** **`NOT VERIFIED`** *(no staging host or live Redis server present)*.

---

## 4. Compose Container Health and Network Verification — **`NOT VERIFIED`**

| Check | Status | Evidence / Reason |
|---|---|---|
| `docker compose -f deployment/server/docker-compose.staging.yml up -d` | **`NOT VERIFIED`** | No Docker Engine / Compose host available (`STOP` at Pre-Deployment Gate) |
| Container health (`redis-staging`, `phishguard-api`, `nginx-proxy`) & restart behavior | **`NOT VERIFIED`** | Same host blocker |
| Live `phishguard_internal` bridge DNS & non-exposed internal ports (`8000`, `6379`) | **`NOT VERIFIED`** *(Live)* / **`PASS`** *(Static YAML audit — no host `ports:` on internal services)* | Compose runtime requires Linux Docker host |

---

## 5. Real Redis TLS and Multi-Process Evidence — **`NOT VERIFIED`**

- **Command Executed Separately:** `Set-Location backend; python -m pytest tests/integration/test_redis_multiprocess.py -v --tb=short`
- **Observed Result:** **`1 skipped in 0.04s`** (`NOT RUN / ENVIRONMENT UNAVAILABLE`)
- **Detailed Breakdown:**

| Check | Status | Notes |
|---|---|---|
| Real `rediss://` TLS connection & auth (`REDIS_PASSWORD`) | **`NOT VERIFIED`** | No live Redis TLS instance available |
| Redis CA chain & hostname SAN verification via `REDIS_SSL_CA_CERTS` | **`NOT VERIFIED`** | Source preserves `ssl_cert_reqs="required"` (static/unit checked in `test_phase10d1_staging_configs.py`), live handshake unverified |
| Readability of `/certs/redis-ca.crt` inside running `phishguard-api` container | **`NOT VERIFIED`** | Container runtime unavailable |
| Cross-process `ThreatCache` write/read, TTL expiry, and live `Limiter` Redis storage | **`NOT VERIFIED`** | Integration test skipped (`1 skipped`) — **NOT counted as passed** |

---

## 6. Nginx / Gunicorn Runtime Evidence — **`NOT VERIFIED`**

| Check | Status | Notes |
|---|---|---|
| Live `nginx -t` inside `nginx-proxy` container | **`NOT VERIFIED`** | `nginx` and Docker runtime unavailable |
| Live upstream resolution to `phishguard-api:8000` over `phishguard_internal` | **`NOT VERIFIED`** | Static directive verified (`PASS`); live DNS/proxy routing unverified |
| Gunicorn 4-worker live runtime, `/api/v1/health` & `/api/v1/auth/login` proxy routing, graceful restart | **`NOT VERIFIED`** | `gunicorn` Linux runtime unavailable |

---

## 7. HTTPS and Firewall Results — **`NOT VERIFIED`**

| Check | Status | Notes |
|---|---|---|
| Live TLS 1.2/1.3 cert chain, hostname/SAN & HTTP → HTTPS (`301`) redirect | **`NOT VERIFIED`** | No staging domain, cert chain, or Nginx listener running |
| Live HSTS & security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) | **`NOT VERIFIED`** | Directives verified in `nginx_phishguard.docker.conf` only; runtime headers unverified |
| External client port blockage check (TCP `8000` & `6379` unreachable; only `80`/`443` exposed) | **`NOT VERIFIED`** | No staging host/firewall provisioned |

---

## 8. Dashboard Authentication Evidence — **`NOT VERIFIED`** *(Live HTTPS)*

- **Live Browser/HTTPS End-to-End Test behind Nginx (`POST /api/v1/auth/login`, invalid login, CSRF rejection, `5/minute` login rate limiting, `HttpOnly`/`Secure`/`SameSite=Lax` cookies, logout):** **`NOT VERIFIED`** *(no live HTTPS staging server deployed)*.
- **Automated Flask TestClient Evidence (Mocked/Unit Reference Only):** **182** backend unit tests include `TestProductionDashboardAdminAuth` (`test_phase10b2_remediation.py`), verifying behavior under Flask `test_client()` rather than live Nginx/Gunicorn/Redis HTTPS.

---

## 9. Live Threat-Intelligence Results *(Freshly Executed, Sanitized)*

Executed read-only sanitized lookups against `https://example.com` (`domain="example.com"`) using `.env` keys without logging any keys or headers:

| Provider | Configured Status Label | Observed Runtime Status & Verdict | Policy Handling | Decision |
|---|---|---|---|---|
| **Google Safe Browsing** | `available` | `status=unavailable`, `verdict=unknown`, `reason=Google Safe Browsing permission denied (http_403:PERMISSION_DENIED — verify Safe Browsing API enablement and key restrictions).` | Never triggers `Safe` | **`FAIL`** |
| **URLhaus** | `unavailable` | `status=unavailable`, `verdict=unknown`, `reason=URLHAUS_AUTH_KEY not configured on backend.` | Never triggers `Safe` | **`NOT VERIFIED`** *(Optional key unset)* |
| **VirusTotal** | `available` | `status=available`, `verdict=clean`, `reason=No malicious detections in VirusTotal.` | Valid non-malicious result | **`PASS`** |

---

## 10. Recovery and Rollback Results — **`NOT VERIFIED`** *(Live Drills)*

| Drill | Status | Notes |
|---|---|---|
| Live Redis outage → degraded `/api/v1/health` → live recovery | **`NOT VERIFIED`** | Covered by FakeRedis unit tests (`test_threat_cache_redis.py`), not live container stop/start |
| Production `phishguard.log` secret redaction under live Gunicorn load | **`NOT VERIFIED`** | Covered by unit `test_phase10c_readiness.py` / `test_phase10d1_staging_configs.py`, not live runtime |
| Disposable SQLite `.backup` / restore, Nginx reload & staging commit rollback | **`NOT VERIFIED`** | Documented in `OPERATIONS.md`, unexecuted on live host |

---

## 11. Full Regression Test Table & Baseline Comparison

**Phase 10D.2 Fresh Total (zero double-counting):** **217 passed, 0 failed**, plus **1 skipped** real-Redis integration check (`NOT VERIFIED`).  
**Comparison vs. Phase 10D.1 Baseline (`217 passed, 0 failed, 1 skipped`):** **Exact 1:1 reproduction (Delta = 0 across every suite; zero tests removed, relaxed, or added).**

| Suite | Exact Command Executed | Executed | Passed | Failed | Skipped | 10D.1 Baseline | Delta | Status |
|---|---|---|---|---|---|---|---|---|
| **Backend Complete Unit, Security & Static Suite (`pytest`)** | `Set-Location backend; python -m pytest --ignore=tests/integration -q --tb=short` | 182 | **182** | 0 | 0 | 182 | 0 | **`PASS`** (`6.73s`) |
| **Real Redis Multi-Process Integration (`pytest`)** *(run separately)* | `Set-Location backend; python -m pytest tests/integration/test_redis_multiprocess.py -v --tb=short` | 1 | 0 | 0 | **1** | 1 skipped | 0 | **`NOT VERIFIED`** *(Env unavailable)* |
| **Windows Desktop Companion (`pytest`)** | `$env:QT_QPA_PLATFORM="offscreen"; python -m pytest desktop/tests/test_desktop_app.py -q --tb=short` | 12 | **12** | 0 | 0 | 12 | 0 | **`PASS`** (`0.97s`) |
| **Chrome & Edge Extension (`jest`)** | `Set-Location browser-extension; npm test` | 10 | **10** | 0 | 0 | 10 | 0 | **`PASS`** (`0.487s`) |
| **Android JVM Unit Tests (`gradle`)** | `$env:JAVA_HOME="C:\Program Files\Eclipse Adoptium\jdk-17.0.21.10002-hotspot"; Set-Location android; & "$env:LOCALAPPDATA\Gradle\gradle-8.7\bin\gradle.bat" :app:testDebugUnitTest --rerun --no-daemon --console=plain` | 13 | **13** | 0 | 0 | 13 | 0 | **`PASS`** (`PhishGuardRepositoryTest=4`, `UrlValidatorTest=5`, `MainViewModelTest=4`; `13s`) |
| **iOS Application & Safari Extension** | Excluded by project scope (`PENDING — FUTURE UPDATE`) | — | — | — | — | Excluded | — | **`NOT APPLICABLE`** |

---

## 12. Remaining Risks and Unresolved Blockers

1. **Staging Infrastructure Blocker (`Critical` for Staging Sign-Off):** No authorized Linux VM / Docker Compose host exists in this environment, leaving live Compose orchestration, `rediss://` TLS verification with mounted CA, cross-process Redis sharing, Nginx proxy routing, Gunicorn workers, firewall port isolation (`8000`/`6379`), HTTPS headers, Admin Login, and SQLite recovery drills **`NOT VERIFIED`**.
2. **Google Safe Browsing Live `http_403:PERMISSION_DENIED` (`High`):** Safe Browsing API still rejects requests in Google Cloud (`FAIL`); provider remains safely treated as `unavailable`/`unknown` (never `Safe`). Requires operator intervention in Google Cloud Console (`safebrowsing.googleapis.com` enablement & key restrictions).
3. **Optional URLhaus Key (`Low`):** `URLHAUS_AUTH_KEY` unconfigured (`NOT VERIFIED`).
4. **Deferred Client Release Phases (Out of Phase 10D.2 Scope):** Windows EXE Authenticode signing (`NotSigned`), Android `assembleRelease` keystore signing & physical device QA, Chrome/Edge GUI verification, and future iOS/Safari completion.

---

## 13. Explicit GO / HOLD Decision

### **`STAGING HOLD`** *(Do Not Advance to Production Release)*

**Justification:**
- Static staging configuration and local unit/mocked verification **PASS** (**217 passed, 0 failed**, archive SHA-256 `eee334c6b9cc95dd572e382b301f66fc0943da3db76a9d671074e9961e59a2b7` intact).
- Live Linux staging execution could **not** run because no authorized Linux staging host or Docker/Compose runtime is available on this machine (**Sections 4–8 & 10 `NOT VERIFIED`**, real-Redis integration **`1 skipped`**).
- **Google Safe Browsing live probe remains `FAIL` (`http_403:PERMISSION_DENIED`)**.

**Approval Gate Respected:** No public deployment performed, staging ZIP preserved unpublished/unmodified, no Windows/Android binaries signed, and no iOS/Safari files touched. Stopped and awaiting explicit user authorization (or connection/provisioning of an authorized Linux staging host) before proceeding.
