# PhishGuard AI — Phase 10B.0 Pending Issues

**Phase:** 10B.0 — Security Cleanup & Secrets Protection  
**Date:** December 11, 2026  
**Excluded Components:**  
- **iOS Application (`ios/PhishGuard/`):** `PENDING — FUTURE UPDATE`  
- **Safari Web Extension (`ios/PhishGuard/PhishGuardSafariExtension/`):** `PENDING — FUTURE UPDATE`

---

## 1. Remaining Operator / Security Actions from Phase 10B.0

| ID | Severity | Component / Scope | Issue / Pending Action | Blocking Status |
|---|---|---|---|---|
| **SEC-10B0-01** | **High** | `.env` & All Clients (Backend, Extension, Desktop, Android) | **Manual Credential Rotation Required:** Because the prior `API_AUTH_TOKEN` literal existed in `browser-extension/tests/extension.test.mjs` before cleanup, the operator must manually generate and update a fresh `API_AUTH_TOKEN` in `.env` and client stores (and verify/rotate `SECRET_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`, and `VIRUSTOTAL_API_KEY` as appropriate; never share values with the assistant). Also note live checks earlier showed Google Safe Browsing returning `http_403` and URLhaus returning `http_401` for the current `.env` configuration/provider permissions. | Blocks Production Deployment |
| **SEC-10B0-02** | **Medium** | Project Root (`.git` not initialized) | Local workspace currently has no `.git` repository (`NO_GIT_REPO_INITIALIZED`). Before any future `git init` / remote push, review `git status` to verify updated `.gitignore` keeps `.env`, `backend/phishguard.db`, and build artifacts untracked. | Blocks Public Git Push |

---

## 2. Carried-Forward Non-iOS Release Blockers (From Phase 10A.2 Audit — Out of 10B.0 Scope)

These items remain pending for subsequent phases (`10B.1+`) and were intentionally not executed in Phase 10B.0 per strict phase boundaries:
1. **`AUD-WIN-01` (High):** Authenticode code-signing of `PhishGuardAI-Desktop.exe` (`desktop/windows/dist/PhishGuardAI-Desktop.exe` remains `NotSigned`).
2. **`REV-10A-02` (Medium):** Execute `backend/tests/integration/test_redis_multiprocess.py` against a live Redis server (`currently 1 skipped — NOT RUN / ENVIRONMENT UNAVAILABLE`).
3. **`REV-10A1-01` (Medium):** Enforce `rediss://` TLS for non-loopback Redis URLs in `validate_production_config()`.
4. **`AUD-AND-01` (Medium):** Configure local `keystore.properties` (never committed), build signed `assembleRelease`, and run physical Android device QA.
5. **`AUD-EXT-01` (Medium):** Perform Chrome/Edge GUI Developer Mode verification and prepare store `.zip` package.
6. **`IOS-FUTURE` (Postponed):** iOS Application and Safari Web Extension remain `PENDING — FUTURE UPDATE`.
