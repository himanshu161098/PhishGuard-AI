# PhishGuard AI — Phase 10B.0 Security Cleanup & Secrets Protection Report

**Phase:** 10B.0 — Security Cleanup & Secrets Protection  
**Date:** December 11, 2026  
**Scope:** Active Non-iOS Components (`backend/`, `dashboard/`, `browser-extension/`, `desktop/`, `android/`, `deployment/`, `docs/`, root config)  
**Excluded Components:**  
- **iOS Application (`ios/PhishGuard/`):** `PENDING — FUTURE UPDATE` (untouched)  
- **Safari Web Extension (`ios/PhishGuard/PhishGuardSafariExtension/`):** `PENDING — FUTURE UPDATE` (untouched)

---

## 1. Executive Summary

Phase 10B.0 inspected all environment files, Git ignore rules, packaging workflows, source directories, and documentation across active non-iOS platforms. All discovered credential hygiene gaps were remediated without weakening SSRF protection, DNS rebinding guards, PolicyEngine advisory-only ML rules, ML model artifacts, Chrome/Edge MV3 token boundaries, or desktop/Android secure storage.

### Key Remediations Completed
1. **Removed Hardcoded `API_AUTH_TOKEN` Literal from Test Suite:** Replaced the literal token assertion in `browser-extension/tests/extension.test.mjs` (`line 42`) with structural secret/pattern checks across `content-script.js`, `popup.js`, and `service-worker.js`.
2. **Hardened Google Safe Browsing API Key Transport:** Updated `GoogleSafeBrowsingProvider.lookup()` in `backend/services/ti_providers.py` to pass `X-Goog-Api-Key` via HTTP request header instead of embedding `?key=<API_KEY>` in the URL query string, preventing accidental leakage into URLs, traces, or proxy logs.
3. **Strengthened `.gitignore` Exclusions:** Added `.env.*` (with `!.env.example`), `*.db`, `*.sqlite`, `*.sqlite3`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `keystore.properties`, `android/keystore.properties`, `*.bak`, `*.cred`, `*credentials*.json`, `desktop/config.json`, `desktop/windows/build/`, `desktop/windows/dist/`, `desktop/windows/*.spec`, and `*.zip`.
4. **Implemented Runtime Credential Rotation Support:** Added `reload_settings()` in `backend/config/settings.py` and updated `create_app()` in `backend/app.py` to read `FLASK_ENV`, `SECRET_KEY`, `API_AUTH_TOKEN`, rate-limit, and Redis URL variables dynamically from `os.environ` at app initialization while preserving `test_config` overrides.
5. **Created Safe Project Archive Packager:** Added `deployment/packaging/create_safe_archive.py` and `deployment/packaging/README.md` to guarantee future project ZIP archives exclude `.env`, `.env.*`, private keys, keystores, credential backups, local databases, logs, and sensitive build artifacts while preserving `.env.example` and `docs/`.
6. **Added Security Regression Suite:** Added `backend/tests/test_secrets_protection.py` (7 tests) verifying exclusions, template placeholders, absence of secret leaks in source/docs/responses/logs, safe ZIP packaging, and rotation invalidation behavior.

---

## 2. Credential Rotation & Session Invalidation Analysis

| Credential | Reload / Rotation Mechanism | Prior Session / Token Behavior | Status |
|---|---|---|---|
| **`SECRET_KEY`** | Read in `create_app()` from `os.environ` / `settings.reload_settings()` | Flask `ItsDangerous` session cookies signed with the previous `SECRET_KEY` immediately fail verification (`HTTP 401`) on restart/recreation. | Verified (`test_api_token_and_secret_key_rotation_invalidates_prior_credentials`) |
| **`API_AUTH_TOKEN`** | Read in `create_app()` from `os.environ` / `settings.reload_settings()`; enforced via `hmac.compare_digest` | Requests carrying the old Bearer token immediately receive `HTTP 401 Unauthorized`; clients storing old tokens locally (`chrome.storage.local`, Windows Credential Manager, Android `EncryptedSharedPreferences`) must be updated manually. | Verified (`test_api_token_and_secret_key_rotation_invalidates_prior_credentials`) |
| **`GOOGLE_SAFE_BROWSING_API_KEY`** | Read from env on process restart or updated in-process via `settings.reload_settings()`; sent via `X-Goog-Api-Key` header | New key takes effect on subsequent lookups; blank/empty disables provider (`status="disabled"`). Cached `InvestigationService` instances should be recycled or restarted upon key rotation. | Verified (`test_ti_key_rotation_via_reload_settings_and_header_auth`) |
| **`VIRUSTOTAL_API_KEY`** | Read from env on process restart or updated in-process via `settings.reload_settings()`; sent via `x-apikey` header | New key takes effect on subsequent lookups; blank/empty disables provider (`status="disabled"`). | Verified (`test_ti_key_rotation_via_reload_settings_and_header_auth`) |

> **Operator Action Required:** Because the prior `API_AUTH_TOKEN` had been present in `browser-extension/tests/extension.test.mjs` before Phase 10B.0 cleanup, the operator must manually rotate `API_AUTH_TOKEN` (and should periodically rotate `SECRET_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, and `VIRUSTOTAL_API_KEY`) directly in `.env` and client settings without sharing credential values.

---

## 3. Invariants Preserved
- ML artifacts (`phishing_rf_9_live.joblib`, `phishing_rf_30_benchmark.joblib`), grouped-split metrics (`95.21%` / `70.14%`), and advisory-only live model restriction in `PolicyEngine` are untouched.
- SSRF, DNS rebinding, redirect validation, Bearer auth, and rate limiting remain intact.
- Browser extension Manifest V3 token boundaries, Windows Credential Manager storage, and Android Keystore `EncryptedSharedPreferences` remain intact.
- No production secrets were generated, committed, or printed.
