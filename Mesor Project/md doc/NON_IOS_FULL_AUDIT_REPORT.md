# PhishGuard AI — Non-iOS Full Source Code Audit Report
**Audit Date:** December 10, 2026  
**Scope:** Audit-Only Source Code Inspection of Active Non-iOS Platforms (`backend/`, `dashboard/`, `browser-extension/`, `desktop/`, `android/`, `deployment/`, `docs/`, `README.md`)  
**Excluded Components:**
- **iOS Application (`ios/PhishGuard/`):** `PENDING — FUTURE UPDATE`
- **Safari Web Extension (`ios/PhishGuard/PhishGuardSafariExtension/`):** `PENDING — FUTURE UPDATE`

---

## 1. Executive Health Summary

All active non-iOS components were audited against actual source code without modifying any source files or starting Phase 10.

### Non-iOS Tests Executed Now (**171 Passed, 0 Failed, 0 Skipped, 0 Warnings**)
| Suite | Exact Command | Executed | Passed | Failed | Skipped | Warnings |
|---|---|---|---|---|---|---|
| **Backend (`pytest`)** | `Set-Location backend; python -m pytest -v --tb=short` | 138 | **138** | 0 | 0 | 0 |
| **Windows Desktop (`pytest`)** | `$env:QT_QPA_PLATFORM="offscreen"; python -m pytest desktop/tests/test_desktop_app.py -v --tb=short` | 10 | **10** | 0 | 0 | 0 |
| **Chrome/Edge Extension (`jest`)** | `Set-Location browser-extension; npm test` | 10 | **10** | 0 | 0 | 0 |
| **Android JVM Unit Tests (`gradle`)** | `Set-Location android; & "$env:LOCALAPPDATA\Gradle\gradle-8.7\bin\gradle.bat" testDebugUnitTest --no-daemon --console=plain` | 13 | **13** | 0 | 0 | 0 |

*(Previously reported, not re-executed in this turn: Android 15 emulator 10/10 flows with `CRASH_COUNT=0`; PyInstaller `.exe` build `51.19 MB` blocked by Windows Application Control because `NotSigned`.)*

---

## 2. Active Component Status

| Component | Status |
|---|---|
| Backend & REST API (`backend/`) | **PARTIAL** (138/138 pass; `ThreatCache` single-process in-memory) |
| ML Model & Detection Policy (`backend/ml/`, `backend/policy/`) | **PASS** (advisory 9-feature restriction + fallback verified) |
| Threat Intelligence (`backend/services/`) | **PARTIAL** (SSRF/DNS/RDAP/TLS/URLhaus pass; GSB & VT keys unconfigured) |
| Web Dashboard (`dashboard/`) | **PASS** |
| Chrome & Edge Extension (`browser-extension/`) | **PARTIAL** (10/10 Jest pass; manual GUI & store `.zip` pending) |
| Windows Desktop Companion (`desktop/`) | **PARTIAL** (10/10 pytest + Credential Manager pass; `.exe` `NotSigned`) |
| Android Application (`android/`) | **PARTIAL** (13/13 JVM + Debug/Emulator pass; Release APK signing & physical phone pending) |
| Production Deployment (`deployment/server/`) | **PARTIAL** (WSGI/Nginx/Redis docs exist; `requirements-prod.txt` missing & not live-deployed) |
| Documentation (`README.md`, `docs/`) | **PASS** (minor Desktop Credential Manager doc update needed) |
| iOS Application (`ios/PhishGuard/`) | **`PENDING — FUTURE UPDATE`** |
| Safari Web Extension (`ios/PhishGuard/PhishGuardSafariExtension/`) | **`PENDING — FUTURE UPDATE`** |
