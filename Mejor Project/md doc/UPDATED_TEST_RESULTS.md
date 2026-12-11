# PhishGuard AI — Updated Test Results (Post-Remediation)
**Date:** December 10, 2026  
**Host:** Windows 11 (`Microsoft Windows NT 10.0.26300.0`)

---

## 1. Executed Test Suites (176 Passed, 0 Failed, 0 Warnings)

| Suite | Exact Command | Executed | Passed | Failed | Notes |
|---|---|---|---|---|---|
| **Backend (`pytest`)** | `Set-Location backend; python -m pytest -v --tb=short` | 138 | **138** | 0 | `4.41s`; SQLite `ResourceWarning`s resolved (0 warnings) |
| **Windows Desktop (`pytest`)** | `$env:QT_QPA_PLATFORM="offscreen"; python -m pytest desktop/tests/test_desktop_app.py -v --tb=short` | 10 | **10** | 0 | `0.62s`; includes Credential Manager & legacy migration tests |
| **Chrome/Edge Extension (`jest`)** | `Set-Location browser-extension; npm test` | 10 | **10** | 0 | `0.292s` |
| **Safari Extension (`jest`)** | `Set-Location ios/PhishGuard/PhishGuardSafariExtension; npm test` | 5 | **5** | 0 | `0.281s` |
| **Android JVM Unit Tests (`gradle`)** | `Set-Location android; & "$env:LOCALAPPDATA\Gradle\gradle-8.7\bin\gradle.bat" testDebugUnitTest --no-daemon --console=plain` | 13 | **13** | 0 | `BUILD SUCCESSFUL in 9s` (`UrlValidatorTest`: 5, `PhishGuardRepositoryTest`: 4, `MainViewModelTest`: 4) |
| **Total Executed on Host** | — | **176** | **176** | **0** | All host-supported suites passing |

---

## 2. Previously Verified (Not Re-Run During Remediation)
- **Android 15 Emulator Runtime Verification:** 10/10 flows passing (`CRASH_COUNT=0`, `app-debug.apk` 18.34 MB).

## 3. Not Executed on Host (External Hardware / OS Required)
- **iOS `XCTest` (`PhishGuardCoreTests`) & Xcode Simulator / Safari macOS runtime** (requires macOS + Xcode 16+).
- **Android `assembleRelease` & physical device** (requires signing keystore & physical Android phone).
- **Chrome/Edge GUI unpacked installation & store packaging**.
