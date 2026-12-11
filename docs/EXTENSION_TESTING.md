# PhishGuard AI — Browser Extension Testing Guide

## Automated Unit & Integration Tests
1. **Extension Core Tests (Node.js):**
   ```bash
   node --test browser-extension/tests/extension.test.mjs
   ```
   Covers: Manifest V3 permissions, URL validation, `/api/v1/health` available/unavailable, `/api/v1/scan` (`safe`, `malicious`, `uncertain`, `401` auth error, network unavailable), DNR rule validation, and expired rule removal.

2. **Backend Threat-Rules & CORS Tests (Pytest):**
   ```bash
   cd backend
   python -m pytest tests/test_api.py -v
   ```
   Covers: `GET /api/v1/threat-rules` authentication, active malicious rule export, and exclusion of safe/expired entries.

## Manual Verification Checklist (Chrome & Edge)
- [ ] Load unpacked `browser-extension/` in `chrome://extensions/` and `edge://extensions/` with zero manifest errors.
- [ ] Verify Popup shows current domain and backend status.
- [ ] Scan a safe test URL (`https://example.com`) and verify non-green unavailable state when backend is stopped.
- [ ] Add a controlled test domain to `ThreatCache` and verify DNR redirects to `pages/blocked.html` and **Return to Safety** works.
- [ ] Verify **Clear Extension Scan Data** in Settings removes local scan state.
