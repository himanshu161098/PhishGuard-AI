# PhishGuard AI — Phase 10A Security Report
**Date:** December 10, 2026

## Security & ML Invariants Preserved
- **ML Models & Advisory Policy:** `phishing_rf_9_live.joblib`, `phishing_rf_30_benchmark.joblib`, grouped-split audit metrics, and `PolicyEngine.advisory_only_models` were **not modified**.
- **SSRF, DNS Rebinding, Auth & HTTPS:** All existing controls preserved and verified (`142/142` backend tests).
- **Secret Hygiene:** No real API keys or tokens were committed; `.env.example` keeps `GOOGLE_SAFE_BROWSING_API_KEY` and `VIRUSTOTAL_API_KEY` blank.
- **ThreatCache Degraded State:** Unavailable Redis sets `is_shared=False` and `cache_mode="memory_fallback"`, never returning `Safe`.
- **MV3 Extension Token Boundary:** `docs/EXTENSION_SECURITY.md` documents `chrome.storage.local` limitations honestly without insecure custom JS encryption; `10/10` Jest tests confirm tokens never reach `content-script.js`, DOM, logs, or URLs.
- **iOS & Safari Extension:** `PENDING — FUTURE UPDATE` (untouched).
