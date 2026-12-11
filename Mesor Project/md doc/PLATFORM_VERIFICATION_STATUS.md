# PhishGuard AI — Platform Verification Status
**Date:** December 10, 2026

| Platform | Automated Tests (Executed) | Packaging / Runtime Status | Remaining Unverified / Manual Steps |
|---|---|---|---|
| **Backend (`backend/`)** | **138/138 `pytest` passed** (0 warnings) | Dev Flask verified; prod WSGI + Nginx TLS + Redis configs added | Live Redis/Nginx server deployment; live GSB/VT API keys |
| **Web Dashboard (`dashboard/`)** | Covered by `test_dashboard.py` (in 138/138) | Verified on local Flask server | Production HTTPS hosting |
| **Windows Desktop (`desktop/`)** | **10/10 `pytest` passed** (Credential Manager verified) | Python launch verified; `PhishGuardAI-Desktop.exe` built (51.19 MB, `Status: NotSigned`) | Authenticode code-signing (`signtool.exe`) to pass Windows Application Control |
| **Chrome / Edge Extension (`browser-extension/`)** | **10/10 Jest passed** | MV3 unpacked directory ready | Manual Chrome/Edge GUI Developer Mode verification; store `.zip` packaging (exclude `tests/` & `node_modules/`) |
| **Android (`android/`)** | **13/13 Gradle JVM tests passed** | `app-debug.apk` (18.34 MB) + 10/10 Android 15 emulator flows verified (`CRASH_COUNT=0`) | Configure local `keystore.properties` (never commit) for `assembleRelease`; physical phone test (`adb devices -l` empty) |
| **iOS & Safari (`ios/PhishGuard/`)** | **5/5 Safari Jest passed** | Source & entitlements complete; `swift`/`xcodebuild` unavailable on Windows 11 | On macOS 14.5+ / Xcode 16+: run `swift test`, `xcodebuild test` (iOS Simulator), enable Safari Extension in Simulator, verify Keychain/DNR/banner, archive `.ipa` |
