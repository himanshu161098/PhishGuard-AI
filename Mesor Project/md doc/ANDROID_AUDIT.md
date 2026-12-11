# PhishGuard AI — Android Companion Audit
**Audit Date:** December 10, 2026  
**Inspected:** `android/app/build.gradle.kts`, `android/app/src/main/AndroidManifest.xml`, `android/app/src/main/res/xml/network_security_config.xml`, `android/app/src/main/java/com/phishguard/ai/`, `android/app/src/test/java/com/phishguard/ai/`

---

## 1. Verified Controls
- **JVM Unit Tests (Executed Now):** `gradle testDebugUnitTest` → **13 passed, 0 failed, 0 skipped** (`BUILD SUCCESSFUL in 9s`).
- **Previously Verified (Debug/Emulator):** `app-debug.apk` (`18,339,844 bytes`) + 10/10 Android 15 emulator flows (`CRASH_COUNT=0`).
- **Security & Privacy:** Android Keystore `EncryptedSharedPreferences` (`AES256-GCM`), HTTPS enforcement via `network_security_config.xml`, Share-to-Scan confirmation dialog, least-privilege permissions (`INTERNET`, `POST_NOTIFICATIONS`).

## 2. Issue Details

### `AUD-AND-01`
- **Severity:** Medium
- **Exact File & Component:** `android/app/build.gradle.kts` (`buildTypes.release`) & hardware QA
- **Evidence:** `adb devices -l` shows no physical Android device attached; no `keystore.properties` release signing config on host.
- **Actual Impact:** Signed Play Store release `.aab`/`.apk` and physical-device verification are not complete.
- **Recommended Fix:** Configure local `keystore.properties` (excluded from Git), run `.\gradlew.bat assembleRelease`, and test on a physical Android 8.0+ device.
- **Blocks Release?** Yes (for Play Store release); No (for Debug/Emulator builds).
- **Verification Status:** Confirmed by Gradle config & `adb devices -l`.
