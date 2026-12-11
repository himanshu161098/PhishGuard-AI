# PhishGuard AI — Updated Non-iOS Pending Issues
**Audit Date:** December 10, 2026  
**Excluded Components:** iOS Application (`PENDING — FUTURE UPDATE`), Safari Web Extension (`PENDING — FUTURE UPDATE`)

| Issue ID | Severity | File / Component | Evidence | Actual Impact | Recommended Fix | Blocks Release? | Verification Status |
|---|---|---|---|---|---|---|---|
| **AUD-TI-01** | **High** | `backend/config/settings.py` (`GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`) | Empty defaults; `/api/v1/health` shows `disabled` | No live GSB/VT verdicts | Provision production API keys in `.env` | **Yes (Prod TI)** | Confirmed |
| **AUD-WIN-01** | **High** | `desktop/windows/dist/PhishGuardAI-Desktop.exe` | `Get-AuthenticodeSignature` → `NotSigned`; blocked by Windows Application Control | `.exe` blocked on restricted Windows hosts | Sign with Authenticode certificate (`signtool.exe`) | **Yes (Windows `.exe`)** | Confirmed |
| **AUD-ML-01** | **High (Mitigated)** | `backend/models/phishing_rf_9_live.joblib` | Grouped-split FPR `44.16%` | Mitigated via `PolicyEngine` advisory-only rule | Keep advisory; expand live features later | No | Confirmed |
| **AUD-API-01** | **Medium** | `backend/services/threat_cache.py` (`ThreatCache`) | In-memory `dict` cache | Not shared across multi-worker WSGI processes | Back `ThreatCache` with Redis or SQLite | **Yes (Multi-Worker Prod)** | Confirmed |
| **AUD-DEP-01** | **Medium** | `backend/requirements.txt`, `deployment/server/` | Missing `waitress`, `gunicorn`, `redis` in requirements | Automated prod install misses WSGI/Redis pkgs | Add `deployment/server/requirements-prod.txt` | **Yes (Auto Prod Deploy)** | Confirmed |
| **AUD-AND-01** | **Medium** | `android/app/build.gradle.kts` (`buildTypes.release`) | No `keystore.properties` or physical device (`adb devices -l` empty) | Play Store release unsigned & physical phone untested | Configure keystore & test on physical device | **Yes (Play Store)** | Confirmed |
| **AUD-EXT-01** | **Medium** | `browser-extension/` | 10/10 Jest pass; manual Chrome/Edge GUI & store zip pending | Browser store readiness incomplete | Load unpacked in Chrome/Edge GUI & package `.zip` | **Yes (Browser Store)** | Confirmed |
| **AUD-DEP-02** | **Low** | `deployment/server/` | No live server or SQLite backup cron running | Prod ops setup pending | Configure server + `sqlite3 .backup` cron | Prod Ops | Confirmed |
| **AUD-DASH-01** | **Low** | `dashboard/js/app.js` (`sessionStorage`) | Tab-scoped token storage | New tab requires token re-entry | Document UX note; keep `sessionStorage` | No | Confirmed |
| **AUD-EXT-02** | **Low** | `browser-extension/background/service-worker.js` | `chrome.storage.local` unencrypted (MV3 limit) | Readable by local OS profile | Keep documented; never expose to DOM | No | Confirmed |
| **AUD-DOC-01** | **Low** | `desktop/README.md`, `docs/DESKTOP_SECURITY.md` | References JSON token storage instead of Credential Manager | Minor doc drift | Update Desktop security docs | No | Confirmed |
