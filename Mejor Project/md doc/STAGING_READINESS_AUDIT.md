# PhishGuard AI — Staging Infrastructure Readiness Audit

**Audit Date:** December 12, 2026 (`20:07 IST`)  
**Repository:** `c:\Users\himan\Downloads\pd\Project\PhishGuard-AI\` (`https://github.com/himanshu161098/PhishGuard-AI.git`)  
**Audit Mode:** Read-only, non-destructive verification *(no deployment started, no code modified, no cloud resources provisioned)*  
**Excluded Components:** iOS Application & Safari Extension (`PENDING — FUTURE UPDATE`, untouched)

---

## 1. Executive Summary

### Final Recommendation: **`NOT READY`**

An independent, non-destructive infrastructure audit across all **nine staging prerequisites** confirms that **0 of 9 requirements pass** (**8 `FAIL`**, **1 `BLOCKED`**).

While repository-level static Compose/Nginx configurations ([docker-compose.staging.yml](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/docker-compose.staging.yml), [nginx_phishguard.docker.conf](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/nginx_phishguard.docker.conf), [preflight_check.py](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/preflight_check.py)) pass static syntax and topology validation, the **infrastructure itself is unprovisioned**: no authorized Ubuntu/Linux staging VM or Docker Engine/Compose runtime exists, staging DNS (`api.phishguard.example.com`), Nginx HTTPS certificates, Redis TLS/CA certificates, production-style `.env` parameters, and admin credentials (`ADMIN_USERNAME` / `ADMIN_PASSWORD_HASH`) are absent, Linux firewall rules cannot be verified (`BLOCKED`), and live **Google Safe Browsing still returns `http_403:PERMISSION_DENIED` (`FAIL`)**.

Deployment **must remain paused** until all nine requirements below return `PASS`.

---

## 2. Nine-Item Verification Table

| # | Requirement | Status | Verification Command / Test | Sanitized Observed Output | Identified Issue | Recommended Corrective Action |
|---|---|---|---|---|---|---|
| **1** | Authorized Ubuntu/Linux VM or Docker host | **`FAIL`** | `Test-Path "$env:USERPROFILE\.ssh"`, `wsl -l -v`, `wsl -d Ubuntu -- /bin/sh -c 'uname -a; grep -E "^PRETTY_NAME=" /etc/os-release'` | `SSH_DIR_EXISTS: False`; only stopped local WSL2 `Ubuntu 26.04.1 LTS` (`Linux MSI 6.18.58.1-microsoft-standard-WSL2`) and `kali-linux` with no container/server tools | No authorized Linux staging VM or SSH staging target is provisioned | Provision an authorized Ubuntu LTS VM/server (or authorize a Linux Docker host) and configure operator SSH access in `~/.ssh/config` |
| **2** | Docker Engine and Docker Compose | **`FAIL`** | `Get-Command docker, docker-compose, podman`; `Test-Path "C:\Program Files\Docker\Docker\Docker Desktop.exe"`; `wsl -d Ubuntu -- which docker docker-compose podman` | Windows binaries `NOT_FOUND`, `DOCKER_DESKTOP_EXE: False`; WSL `Ubuntu` & `kali-linux` returned `exit 1` (no `docker`/`docker-compose`/`podman`) | Docker Engine and Compose v2 are absent across Windows and both WSL distros | Install `docker-ce` and `docker-compose-plugin` on the authorized Ubuntu Linux host; verify `docker --version` & `docker compose version` |
| **3** | Private staging hostname and DNS | **`FAIL`** | `socket.getaddrinfo("api.phishguard.example.com", 443)`, `.env` `CORS_ALLOWED_ORIGINS` host check, Win & WSL `/etc/hosts` check | `DNS_api.phishguard.example.com: FAILED (gaierror: [Errno 11001] getaddrinfo failed)`; `ENV_CORS_SET: False HOSTS: []`; Win `HOSTS_PHISHGUARD_WIN: 0`; `WSL_HOSTS_NO_MATCH` | `nginx_phishguard.docker.conf` still uses placeholder `api.phishguard.example.com`; no private DNS record, hosts entry, or `CORS_ALLOWED_ORIGINS` exists | Assign a real private staging hostname (private DNS or staging `/etc/hosts`), update `server_name` / cert path, and configure `CORS_ALLOWED_ORIGINS=https://<staging-host>` |
| **4** | Valid Nginx HTTPS certificate | **`FAIL`** | `Test-Path "...\deployment\server\certs"`, `preflight_check.py --verify-tls-files --check-redis`, `wsl -d Ubuntu -- ls -la /etc/letsencrypt/live /etc/nginx` | `CERTS_DIR_EXISTS: False`; preflight reported `FAIL` missing `certs/nginx/fullchain.pem` & `privkey.pem`; WSL `/etc/letsencrypt/live` and `/etc/nginx` do not exist | No staging TLS certificate chain or private key exists on disk or on a Linux proxy host | Generate/install a valid TLS cert + chain matching the staging hostname SAN under `deployment/server/certs/nginx/` (`fullchain.pem` `0644`, `privkey.pem` `0600`) |
| **5** | Redis TLS certificate and trusted CA | **`FAIL`** | `preflight_check.py --verify-tls-files --check-redis`, sanitized `.env` check, `wsl -d Ubuntu -- which redis-server redis-cli`, `ls /etc/redis` | Preflight `FAIL` missing `certs/redis/ca.crt`, `redis.crt`, `redis.key`; `ENV_REDIS_SSL_CA_CERTS_SET: False`, `REDIS_PASSWORD_SET: False`, Redis URLs `EMPTY`; WSL `/etc/redis` missing | No Redis CA cert, server cert/key, `REDIS_SSL_CA_CERTS`, `THREAT_CACHE_REDIS_URL`, `RATE_LIMIT_STORAGE_URI`, or `REDIS_PASSWORD` configured; no Redis runtime to test TLS handshake | Privately provision CA (`ca.crt` `0644`) + SAN-matched Redis cert/key (`redis.crt` `0644`, `redis.key` `0600` for UID `999`), set `rediss://` URLs & `REDIS_SSL_CA_CERTS=/certs/redis-ca.crt` on staging host |
| **6** | Private production-style `.env` configuration | **`FAIL`** | `python deployment/server/preflight_check.py --verify-tls-files --check-redis` + sanitized `dotenv_values('.env')` validator | `PREFLIGHT_EXIT=1`; `FLASK_ENV: 'development'`, `FLASK_DEBUG: '1'`, `RATE_LIMIT_STORAGE_URI: EMPTY`, `THREAT_CACHE_REDIS_URL: EMPTY`, `TRUST_PROXY_COUNT: ''`, `CORS_SET: False` (`SECRET_KEY` & `API_AUTH_TOKEN` `len>=24` non-placeholder) | Local workstation `.env` uses development mode and lacks all production Redis, proxy, CORS, and admin variables; no staging host `.env` exists | Configure a private `.env` (`chmod 600`) on the Linux staging host with `FLASK_ENV=production`, `FLASK_DEBUG=0`, `TRUST_PROXY_COUNT=1`, `CORS_ALLOWED_ORIGINS`, `rediss://` URLs, `REDIS_PASSWORD`, and `REDIS_SSL_CA_CERTS` |
| **7** | Admin username and securely hashed password | **`FAIL`** | `preflight_check.py` + sanitized `ADMIN_USERNAME` / `ADMIN_PASSWORD_HASH` prefix check | Preflight `FAIL: ADMIN_USERNAME or valid scrypt/pbkdf2 ADMIN_PASSWORD_HASH missing.`; `ENV_ADMIN_USERNAME_SET: False`, `ENV_ADMIN_PASSWORD_HASH_SET: False`, `SCHEME: none` | Production dashboard login fails closed (`503`) because no admin username or hashed password is configured | Generate `ADMIN_PASSWORD_HASH` privately using `werkzeug.security.generate_password_hash` and set `ADMIN_USERNAME` + `ADMIN_PASSWORD_HASH` in staging `.env` |
| **8** | Firewall rules restricting internal ports | **`BLOCKED`** | `wsl -d Ubuntu -- which ufw; ls /etc/ufw`; `Get-NetTCPConnection -LocalPort 8000,6379 -State Listen`; `Get-NetFirewallProfile` | WSL `ufw` missing (`exit 1`), `/etc/ufw` missing; Windows firewall profiles active (`Domain/Private/Public=True`) with no local listeners on `8000`/`6379` | Target Linux staging host does not exist, blocking real firewall verification (`ufw`/`iptables`/`nft` blocking external ingress to `8000` & `6379` while allowing `80`/`443`) | Provision Ubuntu staging VM, enable UFW (`default deny incoming`, allow `80/tcp`, `443/tcp`, `OpenSSH`, explicitly `deny 8000/tcp` & `deny 6379/tcp`), and verify externally after deploy |
| **9** | Google Safe Browsing API permission issue resolved | **`FAIL`** | Live `GoogleSafeBrowsingProvider().lookup("https://example.com", "example.com")` (plus VT/URLhaus checks) | `TI_google_safe_browsing: label=available \| status=unavailable \| verdict=unknown \| reason=Google Safe Browsing permission denied (http_403:PERMISSION_DENIED — verify Safe Browsing API enablement and key restrictions).` | Live GSB key still returns HTTP `403 PERMISSION_DENIED` (API disabled or key restrictions block server lookup). VirusTotal passed (`clean`); URLhaus `URLHAUS_AUTH_KEY` unset | Enable **Safe Browsing API** (`safebrowsing.googleapis.com`) in Google Cloud Console, verify key restrictions permit server IP/API without HTTP-referrer lock, and re-run live probe until `status=available` |

---

## 3. Sanitized Command Outputs

```text
=== REQ 1 & 2: HOST & DOCKER CHECK ===
WIN_docker: NOT_FOUND
WIN_docker-compose: NOT_FOUND
WIN_podman: NOT_FOUND
WIN_ssh: C:\Windows\System32\OpenSSH\ssh.exe
DOCKER_DESKTOP_EXE: False
SSH_DIR_EXISTS: False
* Ubuntu        Stopped  2
  kali-linux    Stopped  2

=== WSL UBUNTU ===
Linux MSI 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64 GNU/Linux
PRETTY_NAME="Ubuntu 26.04.1 LTS"
/usr/bin/systemctl
WSL_WHICH_EXIT=1   (docker, docker-compose, podman, nginx, redis-server, redis-cli, gunicorn, ufw all absent)
ls: cannot access '/etc/letsencrypt/live': No such file or directory
ls: cannot access '/etc/nginx': No such file or directory
ls: cannot access '/etc/redis': No such file or directory
ls: cannot access '/etc/ufw': No such file or directory
WSL_HOSTS_NO_MATCH

=== WSL KALI ===
Linux MSI 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64 GNU/Linux
KALI_WHICH_EXIT=1  (no docker, docker-compose, podman, nginx, redis-server, redis-cli, gunicorn, ufw)

=== REQ 3, 4, 5, 8 (LOCALHOST CERTS & PORTS) ===
CERTS_DIR_EXISTS: False
HOSTS_PHISHGUARD_WIN: 0
(Get-NetTCPConnection -LocalPort 8000,6379 -State Listen: empty)
Get-NetFirewallProfile: Domain=True, Private=True, Public=True

=== PREFLIGHT CLI (python deployment/server/preflight_check.py --verify-tls-files --check-redis) ===
FAIL: FLASK_ENV is 'development' (expected 'production').
PASS: TRUST_PROXY_COUNT=0 validated.
FAIL: Production startup blocked: FLASK_DEBUG must be disabled (0/false) in production.
FAIL: ADMIN_USERNAME or valid scrypt/pbkdf2 ADMIN_PASSWORD_HASH missing.
PASS: Live ML model artifact phishing_rf_9_live.joblib present.
PASS: docker-compose.staging.yml uses PHISHGUARD_REAL_REDIS_URL contract.
PASS: docker-compose.staging.yml mounts Docker Compose Nginx config.
PASS: phishguard-api mounts only public Redis CA cert and sets REDIS_SSL_CA_CERTS.
PASS: Docker Nginx config static syntax and upstream (phishguard-api:8000) verified.
PASS: Host VM Nginx config static syntax and upstream (127.0.0.1:8000) verified.
FAIL: Required TLS file missing, directory, empty, or unreadable: certs/redis/ca.crt
FAIL: Required TLS file missing, directory, empty, or unreadable: certs/redis/redis.crt
FAIL: Required TLS file missing, directory, empty, or unreadable: certs/redis/redis.key
FAIL: Required TLS file missing, directory, empty, or unreadable: certs/nginx/fullchain.pem
FAIL: Required TLS file missing, directory, empty, or unreadable: certs/nginx/privkey.pem
PREFLIGHT_EXIT=1

=== SANITIZED .ENV SCHEMA, DNS & LIVE TI PROBES ===
ENV_FLASK_ENV: 'development'
ENV_FLASK_DEBUG: '1'
ENV_SECRET_KEY_OK: True len>=24: True
ENV_API_AUTH_TOKEN_OK: True len>=24: True
ENV_RATE_LIMIT_STORAGE_URI: EMPTY
ENV_RATE_LIMIT_ALLOW_MEMORY_FALLBACK: ''
ENV_THREAT_CACHE_REDIS_URL: EMPTY
ENV_THREAT_CACHE_ALLOW_MEMORY_FALLBACK: ''
ENV_REDIS_SSL_CA_CERTS_SET: False EXISTS: False
ENV_REDIS_PASSWORD_SET: False
ENV_TRUST_PROXY_COUNT: ''
ENV_CORS_SET: False HOSTS: []
ENV_ADMIN_USERNAME_SET: False
ENV_ADMIN_PASSWORD_HASH_SET: False VALID_PREFIX: False SCHEME: none
ENV_GSB_KEY_SET: True ENV_VT_KEY_SET: True ENV_URLHAUS_KEY_SET: False
DNS_api.phishguard.example.com: FAILED (gaierror: [Errno 11001] getaddrinfo failed)
TI_google_safe_browsing: label=available | status=unavailable | verdict=unknown | reason=Google Safe Browsing permission denied (http_403:PERMISSION_DENIED — verify Safe Browsing API enablement and key restrictions).
TI_urlhaus: label=unavailable | status=unavailable | verdict=unknown | reason=URLHAUS_AUTH_KEY not configured on backend.
TI_virustotal: label=available | status=available | verdict=clean | reason=No malicious detections in VirusTotal.
```

---

## 4. Failed and Blocked Checks Summary

- **Blocked Check (`1`):**
  - **Req 8 — Firewall rules restricting internal ports:** Cannot verify host ingress policy or port confinement (`8000`/`6379` blocked, `80`/`443` allowed) because no authorized Ubuntu/Linux staging host exists (`ufw` and `/etc/ufw` are absent in WSL2 `Ubuntu`).
- **Failed Checks (`8`):**
  - **Req 1 — Authorized Ubuntu/Linux VM or Docker host:** No dedicated staging host or SSH endpoint configured; WSL2 distros are unprovisioned local sandboxes.
  - **Req 2 — Docker Engine & Docker Compose:** Absent on Windows host and inside both WSL2 distros.
  - **Req 3 — Private staging hostname & DNS:** Placeholder `api.phishguard.example.com` fails DNS lookup (`gaierror 11001`); `CORS_ALLOWED_ORIGINS` is empty.
  - **Req 4 — Valid Nginx HTTPS certificate:** No `fullchain.pem`/`privkey.pem` under `deployment/server/certs/nginx/` or `/etc/letsencrypt/live/`.
  - **Req 5 — Redis TLS certificate & trusted CA:** No `ca.crt`/`redis.crt`/`redis.key` under `deployment/server/certs/redis/`, `REDIS_SSL_CA_CERTS` unset, Redis URLs unset, and no Redis runtime available.
  - **Req 6 — Private production-style `.env`:** Workstation `.env` remains configured for `development` (`FLASK_DEBUG=1`, empty Redis/CORS/proxy/admin production fields); `preflight_check.py` exited `1`.
  - **Req 7 — Admin username & securely hashed password:** `ADMIN_USERNAME` and `ADMIN_PASSWORD_HASH` (`scrypt:`/`pbkdf2:`) are empty.
  - **Req 9 — Google Safe Browsing API permission:** Live API check failed with `http_403:PERMISSION_DENIED`.

---

## 5. Security Observations

1. **Positive Controls Verified:**
   - **Fail-Closed Defaults Active:** `preflight_check.py` cleanly rejected development flags, missing admin credentials, and missing TLS certificate files without printing any secret, token, password, or `.env` key literal.
   - **Fail-Safe Threat Intelligence Handling:** Even with Google Safe Browsing returning `http_403:PERMISSION_DENIED` and URLhaus unconfigured, both returned `status=unavailable`, `verdict=unknown` — never misclassifying URLs as `Safe`.
   - **Strong Static Secrets Ready (Dev Only Note):** `.env` currently has `>=24`-character non-placeholder `SECRET_KEY` and `API_AUTH_TOKEN` (keep staging/production keys distinct from workstation dev keys).
   - **Static Compose Separation Verified:** Internal services (`redis-staging`, `phishguard-api`) declare no host `ports:` and `phishguard-api` receives only public `ca.crt` (`:ro`), never `redis.key`.
2. **Staging Security Gaps Requiring Remediation Before Launch:**
   - Dedicated staging secrets (`SECRET_KEY`, `API_AUTH_TOKEN`, `REDIS_PASSWORD`, `ADMIN_PASSWORD_HASH`) should be generated privately *on the staging host* rather than reusing local workstation `.env` tokens.
   - Redis server certificates must include the exact SAN (`DNS:redis-staging` for Compose internal hostname) and strict `0600` key permissions.
   - Deploying without UFW / host firewall rules could expose published container ports beyond intended Nginx `80`/`443` ingress if host configuration drifts.

---

## 6. Remaining Prerequisites (Ordered Checklist Before Next Deployment Phase)

1. Provision an authorized **Ubuntu Linux staging VM/server** (or dedicated Docker-capable Linux host) and verify SSH access.
2. Install **Docker Engine + Docker Compose v2** (and **UFW**) on the Linux staging host.
3. Configure a **private staging hostname + DNS / hosts entry** and update `server_name` / cert mounts in [nginx_phishguard.docker.conf](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/nginx_phishguard.docker.conf) & [docker-compose.staging.yml](file:///c:/Users/himan/Downloads/pd/Project/PhishGuard-AI/deployment/server/docker-compose.staging.yml).
4. Provision **Nginx HTTPS cert/key** (`deployment/server/certs/nginx/{fullchain.pem,privkey.pem}`) and **Redis CA + server cert/key** (`deployment/server/certs/redis/{ca.crt,redis.crt,redis.key}`, `ca.crt` `0644` regular file before Compose launch).
5. Create the private staging `.env` (`FLASK_ENV=production`, `FLASK_DEBUG=0`, `TRUST_PROXY_COUNT=1`, `CORS_ALLOWED_ORIGINS=https://<staging-host>`, `THREAT_CACHE_REDIS_URL=rediss://...`, `RATE_LIMIT_STORAGE_URI=rediss://...`, `REDIS_SSL_CA_CERTS=/certs/redis-ca.crt`, `REDIS_PASSWORD`, fresh `SECRET_KEY` & `API_AUTH_TOKEN`, and hashed `ADMIN_USERNAME` + `ADMIN_PASSWORD_HASH`).
6. Configure **UFW firewall rules** (`allow 80/tcp`, `allow 443/tcp`, `allow OpenSSH`, `deny 8000/tcp`, `deny 6379/tcp`) on the staging host.
7. Enable **Safe Browsing API** and fix key restrictions in Google Cloud Console; confirm live probe passes (`status=available`, non-403 verdict).
8. Re-run `python deployment/server/preflight_check.py --verify-tls-files` until exit code is **`0`** before starting `docker compose -f deployment/server/docker-compose.staging.yml up -d`.

---

## 7. Final Recommendation

### **`NOT READY`**

Do **not** begin live deployment or advance to the next deployment phase until all nine infrastructure readiness requirements pass genuine host-side verification. Existing codebase architecture and completed phases remain untouched.
