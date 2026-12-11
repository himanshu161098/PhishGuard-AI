# PhishGuard AI — Phase 10A.1 Test Results
**Date:** December 10, 2026  
**Excluded:** iOS Application (`PENDING — FUTURE UPDATE`), Safari Web Extension (`PENDING — FUTURE UPDATE`)

---

## 1. Unit & Mock-Based Tests Executed on Host (**179 Passed, 0 Failed**)

| Suite | Type | Exact Command | Executed | Passed | Failed | Skipped |
|---|---|---|---|---|---|---|
| **Backend (`pytest --ignore=tests/integration`)** | Unit + Mocked Redis (`FakeRedis`) + Flask | `Set-Location backend; python -m pytest --ignore=tests/integration -v --tb=short` | 144 | **144** | 0 | 0 |
| **Windows Desktop (`pytest`)** | Unit + Real `WindowsCredentialStore` + Mocked HTTP | `$env:QT_QPA_PLATFORM="offscreen"; python -m pytest desktop/tests/test_desktop_app.py -v --tb=short` | 12 | **12** | 0 | 0 |
| **Chrome/Edge Extension (`jest`)** | Mocked MV3 Unit Tests | `Set-Location browser-extension; npm test` | 10 | **10** | 0 | 0 |
| **Android JVM Unit Tests (`gradle`)** | Unit + `MockWebServer` | `Set-Location android; & "$env:LOCALAPPDATA\Gradle\gradle-8.7\bin\gradle.bat" testDebugUnitTest --no-daemon --console=plain` | 13 | **13** | 0 | 0 |

## 2. Real Redis Integration Tests (Separate Suite)
- **Command:** `Set-Location backend; python -m pytest tests/integration/test_redis_multiprocess.py -v --tb=short`
- **Result:** **1 skipped** (`NOT RUN / ENVIRONMENT UNAVAILABLE: Live Redis server not configured or unreachable.`)
- **Reason:** Neither `redis-server` nor `docker` is installed on this Windows 11 host.

## 3. Tests Not Executed
- Live Redis multi-process staging test (awaits Redis host).
- Signed Windows `.exe`, signed Android `assembleRelease`, physical Android device, Chrome/Edge store packaging.
