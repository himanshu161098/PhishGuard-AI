# PhishGuard AI — Phase 10B.0 Test Results

**Date:** December 11, 2026  
**Execution Status:** All active non-iOS suites freshly executed after the final Phase 10B.0 edit.  
**Excluded Components:** iOS Application & Safari Web Extension (`PENDING — FUTURE UPDATE` — excluded from active test totals).

---

## 1. Freshly Executed Test Summary (**188 Passed, 0 Failed, 1 Skipped Integration**)

| Suite | Exact Command Executed | Executed | Passed | Failed | Skipped | Notes |
|---|---|---|---|---|---|---|
| **Phase 10B.0 Secrets Protection (`pytest`)** | `Set-Location backend; python -m pytest tests/test_secrets_protection.py -v --tb=short` | 7 | **7** | 0 | 0 | Subset of backend suite below; verifies `.gitignore`, `.env.example`, zero leaks, safe ZIP, rotation, header auth, and clean logs/responses. |
| **Full Backend Unit & Mocked-Redis Suite (`pytest`)** | `Set-Location backend; python -m pytest --ignore=tests/integration -v --tb=short` | 153 | **153** | 0 | 0 | Includes all 7 `test_secrets_protection.py` tests + API, ML, TI, Policy, Redis-mock, and Dashboard tests (`4.96s`). |
| **Real Redis Multi-Process Integration (`pytest`)** | `Set-Location backend; python -m pytest tests/integration/test_redis_multiprocess.py -v --tb=short` | 1 | 0 | 0 | **1** | **`NOT RUN — ENVIRONMENT UNAVAILABLE`** (no live Redis server / Docker on host). |
| **Windows Desktop Companion (`pytest`)** | `$env:QT_QPA_PLATFORM="offscreen"; python -m pytest desktop/tests/test_desktop_app.py -v --tb=short` | 12 | **12** | 0 | 0 | Covers `WindowsCredentialStore`, `OSError` safe handling, UI/backend states (`0.70s`). |
| **Chrome & Edge Extension (`jest`)** | `Set-Location browser-extension; npm test` | 10 | **10** | 0 | 0 | Includes updated secret-free MV3 source scan check in `extension.test.mjs` (`0.367s`). |
| **Android JVM Unit Tests (`gradle`)** | `$env:JAVA_HOME="C:\Program Files\Eclipse Adoptium\jdk-17.0.21.10002-hotspot"; $env:ANDROID_HOME="$env:LOCALAPPDATA\Android\Sdk"; Set-Location android; & "$env:LOCALAPPDATA\Gradle\gradle-8.7\bin\gradle.bat" :app:testDebugUnitTest --rerun --no-daemon --console=plain` | 13 | **13** | 0 | 0 | Executed fresh (`--rerun`); XML breakdown: `PhishGuardRepositoryTest=4`, `UrlValidatorTest=5`, `MainViewModelTest=4`. |

---

## 2. Phase 10B.0 Test Cases Verified in `backend/tests/test_secrets_protection.py`

1. `test_gitignore_excludes_sensitive_artifacts_and_preserves_example` — **PASS**
2. `test_env_example_contains_placeholders_only` — **PASS**
3. `test_no_hardcoded_secrets_in_active_non_ios_source_or_docs` — **PASS**
4. `test_safe_archive_excludes_secrets_and_preserves_env_example` — **PASS**
5. `test_api_token_and_secret_key_rotation_invalidates_prior_credentials` — **PASS**
6. `test_ti_key_rotation_via_reload_settings_and_header_auth` — **PASS**
7. `test_no_secrets_leaked_in_health_scan_investigate_or_logs` — **PASS**
