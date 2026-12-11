# PhishGuard AI — Phase 8 Pre-Implementation Analysis Report
**Phase:** Phase 8 — Android Mobile Companion Application  
**Date:** December 9, 2026  

---

## 1. Existing Architecture Inspection

PhishGuard AI currently consists of:
- **Backend (`backend/`):** Flask REST API (`backend/app.py`, `backend/api/routes.py`, `backend/api/schemas.py`) with:
  - `GET /api/v1/health` (unauthenticated health, `model_loaded`, `model_version`, `ti_providers` status)
  - `POST /api/v1/scan` (Bearer auth, SSRF guard, ThreatCache, InvestigationService, PolicyEngine, advisory 9-feature live ML model)
  - `GET /api/v1/history` & `DELETE /api/v1/history` (Bearer auth, SQLite-backed history)
  - `POST /api/v1/investigate` (Bearer auth, DNS/RDAP/TLS/IP-ASN/TI investigation)
- **Web Dashboard (`dashboard/`):** Phase 5 dark-navy web UI served by Flask.
- **Browser Extension (`browser-extension/`):** Phase 6 Chrome/Edge Manifest V3 extension with privacy consent, DNR rules, and manual/async scanning.
- **Windows Desktop Companion (`desktop/`):** Phase 7 PySide6 desktop companion integrating with the same Flask REST API.
- **Android Placeholder (`android/app/.gitkeep`):** Created in Phase 1 repository structure.

---

## 2. Path Alignment Note

- Phase 1 established `android/` (`android/app/`) as the canonical Android directory.
- The Phase 8 prompt references `android-app/README.md` alongside `docs/ANDROID_*.md`.
- **Decision:** Implement the Android Studio / Gradle Kotlin project inside `android/` (preserving Phase 1 structure) and also provide `android-app/README.md` pointing to `android/` so documentation references remain consistent.

---

## 3. Android Integration & Architecture Plan

- **Pattern:** MVVM + Clean Repository separation (`ui/` -> `viewmodel/` -> `data/` -> `network/` & `security/`).
- **UI Framework:** Kotlin, Jetpack Compose, Material 3 (Dark Navy `#0B1222` / `#111D35` with Blue `#3B82F6` & Cyan `#06B6D4` accents).
- **Networking:** Retrofit + OkHttp + Kotlin Serialization / Gson, with 5s health/history timeouts and 15s scan timeouts, Bearer token interceptor (no token logging), and strict URL validation (HTTPS required for remote backends; HTTP permitted for `10.0.2.2` / `localhost` / `127.0.0.1` development only).
- **Security & Storage:** Android Keystore (`AES256-GCM`) via `EncryptedSharedPreferences` / Keystore-backed cipher for storing the Bearer API token; standard `SharedPreferences` / DataStore for non-secret settings (consent flag, notification preference, backend URL).
- **Mobile Protection Model:**
  - Manual URL Scanner
  - Android Sharesheet (`ACTION_SEND`, `text/plain`) with explicit URL extraction, validation, and user confirmation before scanning
  - Security warning screens & optional `NotificationCompat` alerts (`POST_NOTIFICATIONS` on API 33+)
  - **Explicitly excluded:** No VPN filtering, no AccessibilityService monitoring, no custom CA/HTTPS interception, no background browsing capture.

---

## 4. Required Permissions (Least Privilege)

- `android.permission.INTERNET` — Required to communicate with the configured PhishGuard AI Flask backend.
- `android.permission.POST_NOTIFICATIONS` (Android 13+ / API 33+) — Optional runtime permission for confirmed-malicious or backend-alert notifications.
- No `SYSTEM_ALERT_WINDOW`, no `BIND_ACCESSIBILITY_SERVICE`, no `BIND_VPN_SERVICE`, no location/contacts/storage permissions.

---

## 5. Screens to Implement

1. **Splash Screen** — PhishGuard AI branding, loading indicator, initialization & health check.
2. **Onboarding & Privacy Consent** — Clear disclosure of URL transmission, external TI provider limitations, Android protection scope, and consent acceptance/revocation.
3. **Main Dashboard** — Protection/consent status, backend connectivity, recent scans, TI status summary, quick scanner, history & settings shortcuts (no fabricated stats).
4. **URL Scanner** — URL input, local format validation, scan trigger, loading/error/unavailable states, and result display.
5. **Scan Result Screen** — Scanned URL/domain, classification (`safe`, `phishing`, `uncertain`, `unavailable`), decision (`allow`, `block`, `warn`, `not_checked`), reason codes, ML/TI status, timestamp, and safe explanations.
6. **Share-to-Scan Flow** — Receives `ACTION_SEND` `text/plain` intent, extracts & validates URL, requires explicit user confirmation before calling `POST /api/v1/scan`, never auto-opens URLs.
7. **Scan History** — Fetches `GET /api/v1/history`, search & filter, empty/error states, no hardcoded demo records.
8. **Threat Intelligence** — Displays actual `ti_providers` status from `GET /api/v1/health` (`Not Configured / Unavailable` when keys are missing).
9. **Settings & Privacy** — Backend URL, masked Bearer token input, connection test, notification toggle, consent revocation, clear local settings, app/permission info.

---

## 6. Environment & Toolchain Inspection (Critical Finding)

Inspection of the current Windows host (`2026-12-09`) showed:
- `java` (JDK): **Not installed**
- `ANDROID_HOME` / `ANDROID_SDK_ROOT`: **Not set**
- `gradle` / `adb` / `sdkmanager` / `emulator`: **Not installed**
- Android Studio: **Not installed**

**Impact:**
- Complete Kotlin / Jetpack Compose / Material 3 source code, Gradle build files, unit tests (`src/test/`), and documentation can be implemented cleanly in `android/` and `docs/`.
- However, compiling the APK, running Gradle JVM/Robolectric tests, and capturing live Android emulator screenshots require **Java JDK 17+** and the **Android SDK** (or Android Studio). Without installing them, APK build and emulator verification must be honestly reported as **Not Executed / Blocked by missing Android toolchain**.
