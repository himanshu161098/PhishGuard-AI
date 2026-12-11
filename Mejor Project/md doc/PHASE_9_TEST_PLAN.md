# PhishGuard AI — Phase 9 Test Plan
**Phase:** Phase 9 (Stage 1 — Testing Strategy)  
**Date:** December 10, 2026  

---

## 1. Automated Unit Tests (`XCTest`, Host-Automated on macOS/Xcode)

| Area | Test Cases | Mocking Strategy |
|---|---|---|
| **URL Validation** | Valid `http`/`https`, reject `javascript:`/`ftp:`/`file:`, max length 2048, HTTPS required for remote backend, `localhost`/`127.0.0.1` dev exception | Pure Swift unit tests |
| **API Networking** | `GET /health`, `POST /scan`, `GET /history`, `DELETE /history`, `GET /threat-rules` | `URLProtocol` stub (`MockURLProtocol`) |
| **Auth & Error States** | `401` invalid token, `400` SSRF/validation error, `429` rate limit, network timeout, malformed JSON, missing fields | `MockURLProtocol` |
| **Classification Handling** | `safe`, `phishing`, `uncertain`, `unavailable`; verify `unavailable`/`uncertain` never map to `safe`; missing TI keys shown as `Not Configured / Disabled` | `MockURLProtocol` + ViewModel tests |
| **Consent & Pause Gating** | Scan blocked before consent; consent revocation stops app & extension scans; pause toggle respected | In-memory `UserDefaults` & `TokenStore` mock |
| **Keychain & Preferences** | Token save/read/delete; clear local settings resets consent & token | Keychain wrapper tests (macOS/Simulator) |

---

## 2. Safari Web Extension & UI Tests (Requires macOS + Xcode + iOS Simulator / Device)

- **Safari Permission & Popup Tests:** Enable extension in iOS Settings > Safari > Extensions; verify popup displays current tab URL, manual scan result, pause toggle, and "Open App" link.
- **DNR Rule Sync:** Verify `/api/v1/threat-rules` syncs only confirmed malicious domains and respects Safari DNR rule limits.
- **Warning / Interstitial Behavior:** Test against controlled local HTML fixture (`127.0.0.1`); verify warning banner and "Return to Safety" action without opening live phishing sites.
- **App-Extension Communication:** Verify `browser.runtime.sendNativeMessage` -> `SafariWebExtensionHandler` -> `PhishGuardCore` respects consent revocation immediately.
- **Responsive UI (`XCUITest`):** Verify Dark/Light Mode and layouts on iPhone and iPad simulators.

---

## 3. Environment Execution Boundary

- **Windows Host (Current):** Cannot run `swift test` for Apple `Security`/`SafariServices` frameworks, `xcodebuild`, or iOS Simulator.
- **macOS Host (Required):** Runs all `XCTest` / `XCUITest` suites and Safari extension verification in iOS Simulator or on a physical iPhone/iPad.
