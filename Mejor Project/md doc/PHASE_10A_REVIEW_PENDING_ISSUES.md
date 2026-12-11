# PhishGuard AI — Phase 10A Review Pending Issues
**Review Date:** December 10, 2026  
**Excluded Components:** iOS Application (`PENDING — FUTURE UPDATE`), Safari Web Extension (`PENDING — FUTURE UPDATE`)

| Issue ID | Severity | Status | Blocks Release? | Notes |
|---|---|---|---|---|
| **REV-10A-01** | Medium | Open (New Review Finding) | **Yes (Multi-Worker Prod)** | Enforce `THREAT_CACHE_REDIS_URL` in `validate_production_config()` and report `cache_mode`/`is_shared` in `/api/v1/health` |
| **REV-10A-02** | Medium | Open (New Review Finding) | **Yes (Live Redis Sign-Off)** | Run real Redis + multi-worker WSGI integration test in staging |
| **REV-10A-03** | Low | Open (New Review Finding) | No | Catch `OSError` from `CredWriteW` in `ConfigManager.save()` |
| **AUD-TI-01** | High | Open | **Yes (Prod TI)** | Provision GSB & VirusTotal API keys in prod `.env` |
| **AUD-WIN-01** | High | Open | **Yes (Windows `.exe`)** | Authenticode-sign `PhishGuardAI-Desktop.exe` |
| **AUD-AND-01** | Medium | Open | **Yes (Play Store)** | Android `assembleRelease` keystore + physical device QA |
| **AUD-EXT-01** | Medium | Open | **Yes (Browser Store)** | Chrome/Edge GUI load + store `.zip` packaging |
