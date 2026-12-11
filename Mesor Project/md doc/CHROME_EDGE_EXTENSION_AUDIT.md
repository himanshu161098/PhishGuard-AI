# PhishGuard AI — Chrome & Edge Extension Audit
**Audit Date:** December 10, 2026  
**Inspected:** `browser-extension/manifest.json`, `browser-extension/background/service-worker.js`, `browser-extension/content/content-script.js`, `browser-extension/tests/extension.test.mjs`

---

## 1. Verified Controls
- **Manifest V3:** Least-privilege permissions (`activeTab`, `tabs`, `storage`, `declarativeNetRequest`, `notifications`), no `<all_urls>`.
- **Automated Tests:** `Set-Location browser-extension; npm test` → **10 passed, 0 failed** (`0.342s`).
- **Consent & DNR:** Consent gating, pause/resume, DNR rule validation, and post-navigation warning overlay verified in Jest.

## 2. Issue Details

### `AUD-EXT-01`
- **Severity:** Medium
- **Exact File & Component:** `browser-extension/` (Chromium MV3 package)
- **Evidence:** 10/10 Jest tests pass, but interactive Chrome/Edge Developer Mode GUI verification and store `.zip` packaging have not been performed.
- **Actual Impact:** Store readiness and final browser GUI check remain incomplete.
- **Recommended Fix:** Load unpacked `browser-extension/` in Chrome and Edge GUI, verify live flows, and package store `.zip` excluding `node_modules/` and `tests/`.
- **Blocks Release?** Yes (for Browser Store Release).
- **Verification Status:** Pending manual GUI & store packaging.

### `AUD-EXT-02`
- **Severity:** Low
- **Exact File & Component:** `browser-extension/background/service-worker.js` (`chrome.storage.local`)
- **Evidence:** Stores Bearer token in `chrome.storage.local` (unencrypted Chrome extension storage).
- **Actual Impact:** Local profile storage is readable by OS user/browser; never exposed to webpage DOM or content scripts.
- **Recommended Fix:** Keep documented in `docs/EXTENSION_SECURITY.md`.
- **Blocks Release?** No.
- **Verification Status:** Documented MV3 platform limitation.
