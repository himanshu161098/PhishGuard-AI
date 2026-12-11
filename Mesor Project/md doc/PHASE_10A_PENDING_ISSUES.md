# PhishGuard AI — Phase 10A Pending Issues
**Date:** December 10, 2026  
**Excluded Components:** iOS Application (`PENDING — FUTURE UPDATE`), Safari Web Extension (`PENDING — FUTURE UPDATE`)

| Issue ID | Severity | Status After Phase 10A | Remaining Action (External / Future Phase) |
|---|---|---|---|
| **AUD-API-01** | Medium | **Resolved in Code & Unit Tests** | Configure `THREAT_CACHE_REDIS_URL` on target Redis server |
| **AUD-DEP-01** | Medium | **Resolved (`requirements-prod.txt`)** | Run `pip install -r deployment/server/requirements-prod.txt` on prod host |
| **AUD-DOC-01** | Low | **Resolved** | — |
| **AUD-EXT-02** | Low | **Documented (`docs/EXTENSION_SECURITY.md`)** | Inherent Chromium MV3 platform limit |
| **AUD-TI-01** | High | **Config/Docs Improved; Keys Still Unprovisioned** | Provision `GOOGLE_SAFE_BROWSING_API_KEY` & `VIRUSTOTAL_API_KEY` in prod `.env` |
| **AUD-WIN-01** | High | **Open (Out of Phase 10A Scope)** | Sign `PhishGuardAI-Desktop.exe` with Authenticode cert |
| **AUD-AND-01** | Medium | **Open (Out of Phase 10A Scope)** | Configure Android release keystore & test physical device |
| **AUD-EXT-01** | Medium | **Open (Out of Phase 10A Scope)** | Manual Chrome/Edge GUI verification & store `.zip` packaging |
| **AUD-DEP-02** | Low | **Open (Out of Phase 10A Scope)** | Live server deployment & scheduled SQLite backup |
