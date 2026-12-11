# PhishGuard AI — Security & Privacy Audit
**Audit Date:** December 10, 2026  

---

## 1. Security & Privacy Controls Verified

| Control | Implementation | Evidence / Test Result | Status |
|---|---|---|---|
| **Backend Secret Management** | `.env` loaded via `dotenv`; TI API keys never returned to clients | `backend/config/settings.py`, `test_dashboard.py` | **PASS** |
| **Bearer Auth** | Constant-time `hmac.compare_digest` check (`require_auth`) | `backend/api/routes.py`, `test_api.py` (401 tests) | **PASS** |
| **SSRF & DNS Rebinding** | Private/loopback/link-local/metadata IPv4 & IPv6 blocked; redirects validated | `test_settings.py`, `test_threat_intel.py`, `test_url_validator.py` | **PASS** |
| **HTTPS Enforcement (Clients)** | Remote `http://` rejected across Desktop, Android (`network_security_config.xml`), iOS (`Info.plist` ATS + `URLValidator`), and Extension | `test_desktop_app.py`, `UrlValidatorTest`, `extension.test.mjs` | **PASS** |
| **Client Token Storage** | Android: `EncryptedSharedPreferences` (AES256-GCM); iOS: Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`); Desktop: `%APPDATA%` JSON; Extension: `chrome.storage.local` (documented unencrypted); Safari JS: zero token access | Inspected `TokenStorage.kt`, `TokenStore.swift`, `safari_extension.test.js` | **PASS** |
| **Consent & Data Minimization** | First-run consent gate + revocation in Chrome/Edge, Android, iOS, Safari; no silent browsing uploads | `extension.test.mjs`, `MainViewModelTest`, `safari_extension.test.js` | **PASS** |

---

## 2. Findings

| ID | Severity | Evidence | Status | Recommended Action | Blocks Release? |
|---|---|---|---|---|---|
| SEC-01 | **High** | `desktop/windows/dist/PhishGuardAI-Desktop.exe` blocked on host (`An Application Control policy has blocked this file`) | Unsigned binary | Code-sign `PhishGuardAI-Desktop.exe` with an Authenticode certificate before Windows release | **Yes (Windows `.exe`)** |
| SEC-02 | **Medium** | `backend/config/settings.py` lines 56–57 (`change-me-to-a-random-secret` / `change-me-to-a-random-token` fallbacks) | Safe if `.env` overrides; risky if unset in prod | Fail-fast on startup when `FLASK_ENV=production` and default secrets are unchanged | **Yes (Prod Deployment)** |
| SEC-03 | **Low** | `browser-extension/` stores Bearer token in `chrome.storage.local` (Chrome MV3 browser limitation) | Documented in `docs/EXTENSION_SECURITY.md` | Keep documented; never expose token to content scripts/DOM | No |
