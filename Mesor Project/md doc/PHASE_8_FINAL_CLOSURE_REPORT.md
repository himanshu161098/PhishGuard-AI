# PhishGuard AI — Phase 8 Final Runtime Verification & Closure Report
**Phase:** Phase 8 — Android Mobile Companion Application  
**Date:** December 9, 2026  
**Status:** **Verified & Closed (Awaiting Explicit Approval for Phase 9)**

---

## 1. Emulator Installation & Launch Results

- **Emulator:** `phishguard_api35` (`pixel_6`, `system-images;android-35;google_apis;x86_64`, Android 15 / API 35, `WHPX(10.0.26300)` accelerated)
- **APK Path:** `c:\Users\himan\Downloads\pd\Project\android\app\build\outputs\apk\debug\app-debug.apk`
- **APK File Size:** **18,339,844 bytes (~17.49 MB)**
- **Installation (`adb install -r`):** `Performing Streamed Install` → `Success`
- **Startup & Runtime Crash Check (`adb logcat -d`):** **`CRASH_COUNT=0`** (zero `FATAL EXCEPTION` or `AndroidRuntime` crashes across fresh install, onboarding, scanning, Share-to-Scan, and offline transitions)

---

## 2. Functional Runtime Test Results (Android 15 Emulator)

| # | Feature / Scenario | Action Performed | Observed Result | Status |
|---|---|---|---|---|
| 1 | **Onboarding & Privacy Consent** | Fresh launch (`pm clear`) | Displayed Privacy & Protection Disclosure; blocked scanning until `Accept & Continue` | **Passed** |
| 2 | **Dashboard & Backend Status** | Connected to Flask (`10.0.2.2:5000`) | Displayed `Protection Mode: Manual + Share`, `Backend: Connected` | **Passed** |
| 3 | **Settings & Keystore Storage** | Entered `API_AUTH_TOKEN`, tapped `Save Configuration` | Displayed `Settings saved securely.`; masked token persisted in `EncryptedSharedPreferences` | **Passed** |
| 4 | **Missing API-Key States (Threat Intel)** | Opened `Intel` tab | `Google Safe Browsing`: `Not Configured / Disabled`; `VirusTotal`: `Not Configured / Disabled`; `URLhaus`, `Passive DNS`, `RDAP Registration`, `TLS Certificate Inspection`: `Available` | **Passed** |
| 5 | **Invalid URL Validation** | Scanned `ftp://invalid-scheme.example` | Displayed `Only http:// and https:// URLs are supported.` locally without backend request or crash | **Passed** |
| 6 | **Safe URL Scan** | Scanned `https://www.google.com` | Displayed `SAFE`, `Policy Decision: allow`, `ML Status: Advisory (rf-9-live-v1)`, `Reason Codes: model_low_risk` | **Passed** |
| 7 | **Suspicious / Uncertain URL Scan** | Scanned `https://example.com` | Displayed `UNCERTAIN`, `Policy Decision: warn`, `Reason Codes: ti_suspicious, safe` | **Passed** |
| 8 | **Scan History** | Opened `History` tab | Loaded real SQLite records (`https://example.com/`, `https://www.google.com/`) from `GET /api/v1/history` | **Passed** |
| 9 | **Share-to-Scan** | Dispatched `ACTION_SEND` (`text/plain`) with `https://example.com/shared-check` | Displayed `Scan Shared URL?` confirmation dialog (`Cancel` / `Scan Now`) without auto-scanning or opening URL | **Passed** |
| 10 | **Backend Unavailable** | Changed Backend URL to closed port `http://127.0.0.1:5999` | Dashboard immediately displayed `Backend: Unavailable` in red without crashing | **Passed** |

### Untested Features (Clearly Marked)
- **Physical Android Hardware Device:** Not tested on a physical phone (verified on Android 15 emulator).
- **Live Confirmed-Phishing External TI Match (`GSB` / `VirusTotal`):** Not tested live because GSB and VirusTotal API keys are unconfigured on the backend (`Not Configured / Disabled`).
- **Release APK Signing (`assembleRelease`):** Not built/tested (requires production signing keystore).

---

## 3. Crashes & Unresolved Bugs

- **Crashes:** None (`CRASH_COUNT=0` in `logcat`).
- **Unresolved Bugs:** None observed in Phase 8 Android runtime flows.

---

## 4. Genuine Emulator Screenshot Paths

All 10 genuine screenshots captured from `emulator-5554` via `adb exec-out screencap -p`:

1. `android/screenshots/01_onboarding.png` — Onboarding & Privacy Consent
2. `android/screenshots/02_dashboard_connected.png` — Dashboard (`Backend: Connected`)
3. `android/screenshots/03_settings_saved.png` — Settings & Keystore Token Saved
4. `android/screenshots/04_threat_intel_providers.png` — Threat Intelligence Provider Status
5. `android/screenshots/05_invalid_url_error.png` — Invalid URL Validation Error
6. `android/screenshots/06_google_scan_result.png` — Safe Scan Result (`https://www.google.com/`)
7. `android/screenshots/07_example_scan_result.png` — Uncertain/Suspicious Scan Result (`https://example.com/`)
8. `android/screenshots/08_scan_history.png` — SQLite Scan History
9. `android/screenshots/09_share_to_scan_dialog.png` — Share-to-Scan Confirmation Dialog
10. `android/screenshots/10_backend_unavailable.png` — Backend Unavailable State

---

## 5. Automated Test Results Summary

- **Android JVM Unit Tests (`:app:testDebugUnitTest`):** **13 passed, 0 failed, 0 skipped**
  - `UrlValidatorTest`: 5 passed
  - `PhishGuardRepositoryTest`: 4 passed
  - `MainViewModelTest`: 4 passed
- **Backend Regression Suite (`pytest`):** **18 passed, 0 failed** (`tests/test_ml_fallback.py`, `tests/test_api.py`, `tests/test_dashboard.py`)
- **Desktop Regression Suite (`pytest`):** **9 passed, 0 failed** (`desktop/tests/test_desktop_app.py`)

---

## 6. Strict Stop

Phase 8 is verified and closed. All existing Phase 1–8 work is preserved. **Phase 9 has not been started**; waiting for your explicit approval.
