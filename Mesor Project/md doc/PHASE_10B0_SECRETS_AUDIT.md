# PhishGuard AI — Phase 10B.0 Secrets & Repository Hygiene Audit

**Phase:** 10B.0 — Security Cleanup & Secrets Protection  
**Date:** December 11, 2026  
**Notice:** Zero actual credential values are printed in this report.

---

## 1. Environment & Configuration Inspection

| Target | Finding | Evidence / Exact Location | Resolution |
|---|---|---|---|
| `.env` | Present locally with non-empty `SECRET_KEY`, `API_AUTH_TOKEN`, `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY` | Project root `.env` (untracked; `.git` not initialized locally) | Preserved untouched for user management; excluded in `.gitignore` and `create_safe_archive.py`. |
| `.env.example` | Clean template with empty placeholders for all secrets & TI keys | `.env.example` lines `15, 18, 27, 38, 39` (`SECRET_KEY=`, `API_AUTH_TOKEN=`, `THREAT_CACHE_REDIS_URL=`, `GOOGLE_SAFE_BROWSING_API_KEY=`, `VIRUSTOTAL_API_KEY=`) | Verified (`test_env_example_contains_placeholders_only`). |
| `.gitignore` (Pre-fix) | Missed `.env.*`, `*.db`, `*.sqlite*`, project-wide `*.pem`/`*.key`/`*.jks`/`keystore.properties`, `desktop/windows/build/`, `desktop/windows/dist/`, `*.zip` | `.gitignore` lines `33-72` | Updated `.gitignore` to cover all sensitive patterns while keeping `!.env.example`. |
| `browser-extension/tests/extension.test.mjs` | **CRITICAL LEAK FOUND:** Line 42 contained a literal `.env` `API_AUTH_TOKEN` inside `expect(popupJs).not.toContain(...)` | `browser-extension/tests/extension.test.mjs:42` | Removed literal token; replaced with `API_AUTH_TOKEN`-free structural & regex checks (`Bearer `, `GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`, `SECRET_KEY`, `AIza...`). |
| `backend/services/ti_providers.py` | **URL QUERY EXPOSURE RISK:** Google Safe Browsing key was appended to URL query string `?key=...` | `backend/services/ti_providers.py` `GoogleSafeBrowsingProvider.lookup()` | Switched to `X-Goog-Api-Key` HTTP header per Google Safe Browsing v4 security best practice. |
| `backend/config/settings.py` & `backend/app.py` | **ROTATION GAP:** `settings` cached env vars at module import; `create_app()` ignored env var updates after import | `backend/config/settings.py`, `backend/app.py` | Added `settings.reload_settings()` and updated `create_app()` to read runtime `os.environ` before `test_config`. |
| `deployment/packaging/` | Missing safe archive script; risk of raw `Compress-Archive` capturing `.env`, `backend/phishguard.db`, logs, or builds | `deployment/packaging/` contained only `.gitkeep` | Added `create_safe_archive.py` and `deployment/packaging/README.md`. |

---

## 2. Cross-Platform Component Secrets Audit

| Component | Audit Scope Checked | Hardcoded Secrets Found? | Storage / Handling Mechanism Verified |
|---|---|---|---|
| **Backend (`backend/`)** | `app.py`, `config/settings.py`, `api/routes.py`, `services/*.py`, `tests/*.py` | None (`change-me-*` only in explicit dev fallback & `PLACEHOLDER_SECRETS` rejection list) | `validate_production_config()` blocks weak/placeholder secrets (`< 24` chars) in production; `/api/v1/health` reports `cache_mode` & `is_shared` without leaking Redis URLs or API keys. |
| **Web Dashboard (`dashboard/`)** | `index.html`, `js/app.js`, `css/styles.css` | None | Zero frontend API keys or `API_AUTH_TOKEN` input/storage UI; uses `HttpOnly` `SameSite=Lax` Flask session cookie for local loopback dashboard access. |
| **Browser Extension (`browser-extension/`)** | `manifest.json`, `background/*.js`, `content/*.js`, `pages/*.js`, `tests/extension.test.mjs` | **Fixed** (line 42 of `tests/extension.test.mjs` scrubbed) | Token isolated to `chrome.storage.local` / service worker; zero exposure to `content-script.js` or webpage DOM. |
| **Windows Desktop (`desktop/`)** | `common/*.py`, `windows/*.py`, `tests/*.py` | None | `WindowsCredentialStore` (`CredWriteW` / `CredReadW` / `CredDeleteW`) with safe `OSError` error propagation and automatic scrubbing of legacy plaintext `config.json` tokens. |
| **Android (`android/`)** | `app/build.gradle.kts`, Kotlin sources, tests | None | `EncryptedTokenStorage` (`EncryptedSharedPreferences` + Android Keystore `AES256-GCM`); release signing omitted from source control (requires local `keystore.properties`). |
| **Deployment (`deployment/`)** | `server/wsgi.py`, `server/nginx_phishguard.conf`, `server/requirements-prod.txt`, `packaging/*` | None | `deployment/server/wsgi.py` enforces `FLASK_ENV=production` fail-fast validation; `create_safe_archive.py` enforces clean `.zip` exclusions. |
| **Docs & Reports (`docs/*.md`, `Mesor Project/Report File/*.pdf`)** | All active `docs/*.md` and 12 PDF completion/verification reports | None | Automated substring and Google API key regex scans confirmed 0 matches outside `.env`. |
| **iOS & Safari (`ios/PhishGuard/`)** | Excluded per standing rule | Not Inspected (`PENDING — FUTURE UPDATE`) | Untouched. |
