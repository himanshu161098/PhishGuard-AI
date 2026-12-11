# PhishGuard AI — Security Remediation Report
**Date:** December 10, 2026

---

## 1. Production Secret Fail-Fast Validation (`ISS-04`, `SEC-02`)
- **Root Cause:** `backend/config/settings.py` provided development placeholder defaults (`change-me-to-a-random-secret`, `change-me-to-a-random-token`) without blocking startup if `FLASK_ENV=production`.
- **Files Changed:** `backend/config/settings.py`, `backend/app.py`, `backend/tests/test_production_security.py`.
- **Fix Implemented:** `validate_production_config()` rejects missing, `< 24` char, or placeholder secrets, and requires non-memory rate-limit storage unless `RATE_LIMIT_ALLOW_MEMORY_FALLBACK=true`. `FLASK_ENV=development` remains functional for local testing.
- **Test Evidence:** `TestProductionConfigValidation` in `backend/tests/test_production_security.py` passes (part of `138 passed` in `backend/`).

## 2. Windows Desktop Credential Manager Protection (`desktop/`)
- **Root Cause:** `ConfigManager` persisted `api_auth_token` in plaintext inside `config.json`.
- **Files Changed:** `desktop/common/config_manager.py`, `desktop/tests/test_desktop_app.py`.
- **Fix Implemented:** Added `WindowsCredentialStore` (`CredWriteW`/`CredReadW`/`CredDeleteW` via `advapi32.dll`). `config.json` stores only non-secret settings; legacy `api_auth_token` fields in `config.json` are automatically migrated and scrubbed on `load()`.
- **Test Evidence:** `test_config_persistence_and_clear` and `test_legacy_plaintext_token_migrated_and_scrubbed` in `desktop/tests/test_desktop_app.py` → **10 passed in 0.62s**.

## 3. Extension, Android & iOS Token Hygiene
- **Chrome/Edge:** `browser-extension/tests/extension.test.mjs` (**10/10 passed**) verifies tokens are never embedded in source or exposed to `content-script.js`/DOM.
- **Android:** `EncryptedTokenStorage` (Android Keystore `AES256-GCM`) preserved untouched (`13/13` JVM tests passing).
- **iOS/Safari:** `KeychainTokenStore` + `SafariWebExtensionHandler.swift` bridge preserved untouched (`5/5` Safari JS tests passing).

## 4. Windows Desktop `.exe` Authenticode Inspection (`SEC-01`, `ISS-03`)
- **Command Executed:** `Get-AuthenticodeSignature "c:\Users\himan\Downloads\pd\Project\desktop\windows\dist\PhishGuardAI-Desktop.exe"`
- **Observed Result:** `Status: NotSigned`, `SignatureType: None`, `IsOSBinary: False`.
- **Conclusion:** Windows Application Control blocks the `.exe` because it is unsigned. Signing requires an Authenticode code-signing certificate (`signtool.exe sign /fd SHA256 ...`) which is not present on this host; signing is **not** claimed complete.
