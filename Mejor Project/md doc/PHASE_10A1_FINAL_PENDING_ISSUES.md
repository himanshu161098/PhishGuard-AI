# PhishGuard AI — Phase 10A.1 Final Pending Issues
**Review Date:** December 10, 2026  
**Excluded Components:** iOS Application (`PENDING — FUTURE UPDATE`), Safari Web Extension (`PENDING — FUTURE UPDATE`)

| Issue ID | Severity | Exact File / Component | Status | Blocks Production / Store Release? |
|---|---|---|---|---|
| **REV-10A1-01** | **Medium** | `backend/config/settings.py` (`validate_production_config`) | Open — unencrypted `redis://` allowed for remote prod Redis | **Yes (Remote Redis Prod)** |
| **REV-10A-02** | **Medium** | `backend/tests/integration/test_redis_multiprocess.py` | **`NOT RUN — ENVIRONMENT UNAVAILABLE`** | **Yes (Live Redis Sign-Off)** |
| **AUD-TI-01** | **High** | `backend/config/settings.py` (`GOOGLE_SAFE_BROWSING_API_KEY`, `VIRUSTOTAL_API_KEY`) | Open — keys unconfigured | **Yes (Prod External TI)** |
| **AUD-WIN-01** | **High** | `desktop/windows/dist/PhishGuardAI-Desktop.exe` | Open — `Status: NotSigned` | **Yes (Windows `.exe` Release)** |
| **AUD-AND-01** | **Medium** | `android/app/build.gradle.kts` (`buildTypes.release`) | Open — release keystore & physical phone QA pending | **Yes (Play Store Release)** |
| **AUD-EXT-01** | **Medium** | `browser-extension/` | Open — Chrome/Edge GUI load & store `.zip` pending | **Yes (Browser Store Release)** |
| **REV-10A1-02** | **Low** | `backend/api/routes.py` (`health`) | Open — `status="healthy"` when `ALLOW_MEMORY_FALLBACK=true` (`is_shared=False`) | No |
| **REV-10A1-03** | **Low** | `backend/tests/integration/test_redis_multiprocess.py` | Open — add live Redis restart/recovery step in staging | No (Staging QA) |
