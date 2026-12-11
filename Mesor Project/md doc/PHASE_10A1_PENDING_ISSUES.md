# PhishGuard AI — Phase 10A.1 Pending Issues
**Date:** December 10, 2026  
**Excluded Components:** iOS Application (`PENDING — FUTURE UPDATE`), Safari Web Extension (`PENDING — FUTURE UPDATE`)

| Issue ID | Severity | Status After Phase 10A.1 | Remaining Action |
|---|---|---|---|
| **REV-10A-01** | Medium | **Resolved** | — |
| **REV-10A-03** | Low | **Resolved** | — |
| **REV-10A-02** | Medium | **Integration Suite Ready; `NOT RUN / ENVIRONMENT UNAVAILABLE`** | Run `tests/integration/test_redis_multiprocess.py` against a live Redis server |
| **AUD-TI-01** | High | **Open** | Provision `GOOGLE_SAFE_BROWSING_API_KEY` & `VIRUSTOTAL_API_KEY` in prod `.env` |
| **AUD-WIN-01** | High | **Open** | Authenticode-sign `PhishGuardAI-Desktop.exe` |
| **AUD-AND-01** | Medium | **Open** | Android `assembleRelease` keystore + physical device QA |
| **AUD-EXT-01** | Medium | **Open** | Chrome/Edge GUI load + store `.zip` packaging |
