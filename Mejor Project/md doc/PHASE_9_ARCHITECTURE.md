# PhishGuard AI — Phase 9 Architecture
**Phase:** Phase 9 (Stage 1 — Architecture Design)  
**Date:** December 10, 2026  

---

## 1. High-Level System Architecture

```text
+-------------------------------------------------------------------+
|                     iOS Device (iOS 16.0+)                        |
|                                                                   |
|  +---------------------------+    +----------------------------+  |
|  |   PhishGuard iOS App      |    |  Safari Web Extension      |  |
|  |   (SwiftUI + MVVM)        |    |  (MV3 + Native Handler)    |  |
|  |                           |    |                            |  |
|  | - Splash / Onboarding     |    | - Popup UI                 |  |
|  | - Privacy Consent Gate    |    | - DNR Rules (cached block) |  |
|  | - Dashboard & Scanner     |    | - Content Script Warning   |  |
|  | - Result / History / TI   |    | - Background Worker        |  |
|  | - Settings & About        |    +-------------+--------------+  |
|  +------------+--------------+                  |                 |
|               |                                 |                 |
|               v                                 v                 |
|  +-------------------------------------------------------------+  |
|  |        Shared PhishGuardCore (Swift Package / Group)        |  |
|  |  - KeychainTokenStore (Keychain Access Group)               |  |
|  |  - AppGroupPreferences (UserDefaults suite)                 |  |
|  |  - URLValidator (http/https, ATS/HTTPS remote enforcement)  |  |
|  |  - PhishGuardAPIClient (URLSession async/await + Codable)   |  |
|  +------------------------------+------------------------------+  |
+---------------------------------|---------------------------------+
                                  | HTTPS (ATS) / Localhost Dev
                                  v
+-------------------------------------------------------------------+
|              Existing PhishGuard AI Flask Backend                 |
|  GET /health | POST /scan | GET /history | GET /threat-rules      |
|  POST /investigate | PolicyEngine | ThreatCache | 9-Feature ML    |
+-------------------------------------------------------------------+
```

---

## 2. iOS Application Screens (10 Required Screens)

1. **Splash Screen:** Branding, initialization, Keychain/UserDefaults load, non-blocking `/api/v1/health` probe.
2. **Onboarding Screen:** Explains manual scanning, Safari Web Extension scope, and iOS platform boundaries.
3. **Privacy Consent Screen:** Explicit disclosure of URL transmission to backend and external TI providers; consent gate before any scan or extension auto-scan runs.
4. **Main Dashboard:** Protection status, backend connectivity badge, Safari extension status instructions, recent scan summary, quick scanner shortcut.
5. **URL Scanner:** URL input field, local syntax/scheme validation, scan trigger, loading/error/offline states.
6. **Scan Result Screen:** URL/domain, `classification` (`safe`, `phishing`, `uncertain`, `unavailable`), `decision` (`allow`, `block`, `warn`, `not_checked`), `reason_codes`, `model_version` (advisory), `user_message`, timestamp, optional Investigation drill-down.
7. **Scan History:** `GET /api/v1/history` paginated list, search/filter, `DELETE /api/v1/history` clear control, empty & error states.
8. **Threat Intelligence Status:** Live `ti_providers` map from `/api/v1/health` (`Available` vs `Not Configured / Disabled` / `Unavailable`).
9. **Settings and Privacy:** Backend URL, masked Bearer token (Keychain), notification toggle, Safari extension pause toggle, consent revocation, reset local data.
10. **About PhishGuard AI:** Version, academic attribution, platform limitations summary, privacy policy summary.

*(Optional Post-MVP / Stage 2 Extension: **iOS Share Extension** for Share-to-Scan from non-Safari apps, sharing `PhishGuardCore` and requiring explicit user confirmation before scanning.)*

---

## 3. Safari Web Extension Architecture

1. **Manifest (`manifest.json`, MV3):**
   - `permissions`: `activeTab`, `declarativeNetRequest`, `storage`, `nativeMessaging` (least privilege; no broad `<all_urls>` unless user grants per-site or explicit Safari permission).
   - `action`: Popup HTML/JS showing current tab status, manual scan button, pause toggle, and "Open PhishGuard App" link.
2. **Native Bridge (`SafariWebExtensionHandler.swift`):**
   - Receives `scan_url`, `get_status`, and `sync_rules` messages from extension JS via `browser.runtime.sendNativeMessage`.
   - Reads `consentAccepted` & `extensionPaused` from App Group `UserDefaults` and `API_AUTH_TOKEN` from shared Keychain.
   - Executes `URLSession` calls to the Flask backend on behalf of the extension, keeping the Bearer token completely out of JavaScript/extension storage.
3. **DNR Layer (`declarativeNetRequest`):**
   - Synchronizes confirmed-malicious domains from `GET /api/v1/threat-rules` into dynamic DNR rules (strictly bounded, never adding `uncertain`/`suspicious` or 9-feature ML-only domains).
4. **Content Script:**
   - Displays a non-destructive warning banner/overlay when the backend returns `classification == "phishing"` (`decision == "block"`) or an advisory notice for `uncertain`/`warn`, with a "Return to Safety" action.
