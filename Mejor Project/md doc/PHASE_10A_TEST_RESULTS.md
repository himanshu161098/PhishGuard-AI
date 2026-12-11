# PhishGuard AI — Phase 10A Test Results
**Date:** December 10, 2026  
**Active Non-iOS Executed Totals:** **175 Passed, 0 Failed, 0 Skipped, 0 Warnings**  
*(iOS Application & Safari Web Extension: `PENDING — FUTURE UPDATE`, excluded from active test totals.)*

| Suite | Exact Command | Executed | Passed | Failed | Skipped | Warnings |
|---|---|---|---|---|---|---|
| **Backend (`pytest`)** | `Set-Location backend; python -m pytest -v --tb=short` | 142 | **142** | 0 | 0 | 0 |
| **Windows Desktop (`pytest`)** | `$env:QT_QPA_PLATFORM="offscreen"; python -m pytest desktop/tests/test_desktop_app.py -v --tb=short` | 10 | **10** | 0 | 0 | 0 |
| **Chrome/Edge Extension (`jest`)** | `Set-Location browser-extension; npm test` | 10 | **10** | 0 | 0 | 0 |
| **Android JVM Unit Tests (`gradle`)** | `Set-Location android; & "$env:LOCALAPPDATA\Gradle\gradle-8.7\bin\gradle.bat" testDebugUnitTest --no-daemon --console=plain` | 13 | **13** | 0 | 0 | 0 |
| **Total Active Non-iOS Executed** | — | **175** | **175** | **0** | **0** | **0** |
