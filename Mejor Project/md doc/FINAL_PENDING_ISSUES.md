# PhishGuard AI — Final Pending Issues & Action Items
**Audit Date:** December 10, 2026

| ID | Severity | Issue Description | Evidence / Location | Status | Recommended Action | Blocks Release? |
|---|---|---|---|---|---|---|
| ISS-01 | **Critical** | Native iOS & Safari Extension compilation, `XCTest`, Simulator, and `.ipa` verification not executed | `ios/PhishGuard/` on Windows 11 host (`swift`/`xcodebuild` absent) | Open (Host OS constraint) | Run `swift test` and `xcodebuild test` on macOS 14.5+ / Xcode 16+ | **Yes (iOS/Safari Release)** |
| ISS-02 | **High** | External TI API keys (`GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`) not configured | `backend/config/settings.py` | Open (Expected in dev) | Provision keys in production `.env` | **Yes (Prod TI)** |
| ISS-03 | **High** | Unsigned `PhishGuardAI-Desktop.exe` blocked by Windows Application Control on host | `desktop/windows/dist/PhishGuardAI-Desktop.exe` | Open | Sign `.exe` with Authenticode certificate or distribute Python launcher | **Yes (Windows `.exe` Release)** |
| ISS-04 | **Medium** | Production WSGI, TLS reverse proxy, Redis rate-limit store, and prod secret fail-fast check not configured | `deployment/`, `backend/app.py`, `backend/config/settings.py` | Open | Add Gunicorn/Waitress + Nginx/Caddy TLS + Redis + prod secret validation | **Yes (Prod Backend)** |
| ISS-05 | **Medium** | Android signed Release APK (`assembleRelease`) and physical phone verification not executed | `android/app/build.gradle.kts` | Open (Debug APK & Emulator verified) | Configure `keystore.properties` and test on physical Android device | **Yes (Play Store Release)** |
| ISS-06 | **Medium** | Chrome/Edge manual GUI Developer Mode check & store packaging pending | `browser-extension/` | Open (10/10 Jest passed) | Load unpacked in Chrome/Edge GUI and package `.zip` for store submission | **Yes (Store Release)** |
| ISS-07 | **Low** | 2 SQLite `ResourceWarning: unclosed database` warnings during `test_dashboard.py` | `backend/tests/test_dashboard.py`, `backend/services/history_store.py` | Open | Close SQLite connections cleanly after queries | No |
