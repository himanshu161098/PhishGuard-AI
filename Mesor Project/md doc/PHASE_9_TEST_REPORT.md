# PhishGuard AI — Phase 9 Test Report
**Date:** December 10, 2026  

---

## 1. Executed Tests (Windows 11 Host)

### A. Safari Web Extension Jest Suite (`ios/PhishGuard/PhishGuardSafariExtension/tests/safari_extension.test.js`)
```text
Set-Location ios/PhishGuard/PhishGuardSafariExtension; npm test
PASS tests/safari_extension.test.js
Test Suites: 1 passed, 1 total
Tests:       5 passed, 5 total
```
Verified cases:
1. `content.js never calls sendNativeMessage directly`
2. `extension JS files contain no hardcoded API_AUTH_TOKEN or secret keys`
3. `isScannableUrl accepts public http/https and rejects internal/private URLs`
4. `handleRuntimeMessage bridges SCAN_URL to SafariWebExtensionHandler via sendNativeMessage`
5. `syncDnrRules installs valid malicious domains and clears rules when paused or consent revoked`

### B. Regression Suites (Phases 1–8)
- **Backend (`pytest`):** `tests/test_ml_fallback.py`, `tests/test_api.py`, `tests/test_dashboard.py` → **18 passed in 3.67s**
- **Desktop (`pytest`):** `desktop/tests/test_desktop_app.py` → **9 passed in 0.59s**

---

## 2. Not Executed on Windows 11 Host (Requires macOS + Xcode)

The following `XCTest` suites are implemented in `ios/PhishGuard/Tests/PhishGuardCoreTests/` and await execution on macOS (`swift test` / `xcodebuild test`):
- `URLValidatorTests.swift`
- `PhishGuardAPIClientTests.swift` (with `MockURLProtocol`)
- `ConsentAndKeychainTests.swift`
- iOS Simulator UI & Safari Extension manual verification
