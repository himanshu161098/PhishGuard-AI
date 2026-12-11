# PhishGuard AI — Phase 9 Analysis Report
**Phase:** Phase 9 (Stage 1 — Analysis, Architecture & Implementation Planning)  
**Target Platform:** iOS Application (Swift/SwiftUI) & Safari Web Extension  
**Date:** December 10, 2026  

---

## 1. Existing Project Audit (Verified Findings)

Inspection of the existing repository confirms the following implemented components:
- **Phase 1 (Foundation):** Canonical directory `ios/PhishGuard/.gitkeep` exists alongside `backend/`, `dashboard/`, `browser-extension/`, `desktop/`, `android/`, and `docs/`.
- **Phase 2 (ML Engine):** `backend/ml/` provides the 30-feature benchmark model and 9-feature live Random Forest model (`rf-9-live-v1`, `backend/models/phishing_rf_9_live.joblib`) with graceful degradation when `sklearn` fails to load. Under grouped-split evaluation, the 9-feature live model has a high false-positive rate and is strictly **advisory** (never triggers automatic blocking alone).
- **Phase 3 (Backend REST API & Policy Engine):** `backend/app.py`, `backend/api/routes.py`, `backend/api/schemas.py`, `backend/policy/policy_engine.py`. Uses `hmac.compare_digest` Bearer token auth (`API_AUTH_TOKEN`), Flask-Limiter rate limiting, SSRF blocking, SQLite `HistoryStore`, and `ThreatCache`.
- **Phase 4 (Threat Intelligence):** `backend/services/investigation.py` supports DNS, RDAP, TLS inspection, and IP/ASN, while `Google Safe Browsing`, `VirusTotal`, and `URLhaus` API keys are currently unconfigured (`disabled` / `not_configured` when absent).
- **Phase 5 (Web Dashboard):** `dashboard/` served by Flask at `/`.
- **Phase 6 (Chrome/Edge MV3 Extension):** `browser-extension/` uses 3-layer MV3 architecture (`declarativeNetRequest` via `GET /api/v1/threat-rules`, background service worker, content-script warning overlay, privacy consent gate).
- **Phase 7 (Windows Desktop Companion):** `desktop/` (PySide6) shares the same Flask API.
- **Phase 8 (Android Mobile Companion):** `android/` (Kotlin + Jetpack Compose + Material 3 + Keystore + Share-to-Scan) verified via unit tests and Android 15 emulator.

---

## 2. Reusable Backend Capabilities vs. Gaps for iOS

### Reusable Without Changes
- `GET /api/v1/health` (unauthenticated readiness, `model_loaded`, `model_version`, `ti_providers`)
- `POST /api/v1/scan` (Bearer auth, canonical `DetectionResponse` schema)
- `GET /api/v1/history` & `DELETE /api/v1/history`
- `POST /api/v1/investigate`, `GET /api/v1/investigate/<request_id>`, `GET /api/v1/investigate/<request_id>/export`
- `GET /api/v1/threat-rules` (already returns active known-malicious domains for DNR rule sync)

### Identified Gap / Stage 2 Consideration
- **CORS Origin for Safari Web Extension (`backend/app.py` lines 53–56):** Currently allows `^http://(127\.0\.0\.1|localhost)(:\d+)?$` and `^(chrome|edge)-extension://.*$`. It does **not** include `^safari-web-extension://.*$`.
  - **Recommended Mitigation:** Route Safari Web Extension network requests through the native Swift `SafariWebExtensionHandler` (`URLSession`) via `browser.runtime.sendNativeMessage`. This avoids browser CORS entirely AND keeps the Bearer token inside the iOS Keychain (never exposed to extension JS).

---

## 3. Technology Stack & Minimum iOS Version

| Layer | Selection | Justification |
|---|---|---|
| **Language** | **Swift 5.10+** | Native memory safety, strict typing, first-class Swift Concurrency |
| **UI Framework** | **SwiftUI** | Modern declarative UI, adaptive iPhone/iPad layouts, native Dark/Light Mode, Dynamic Type |
| **Architecture** | **MVVM** | Clean separation of Views, `@Observable`/`ObservableObject` ViewModels, Repositories, and Security/Network services |
| **Networking** | **URLSession + `Codable`** | Zero third-party dependency footprint; native ATS (HTTPS) enforcement and async/await support |
| **Concurrency** | **Swift Concurrency (`async/await`)** | Structured cancellation, main-actor UI updates (`@MainActor`), timeout handling |
| **Secure Storage** | **iOS Keychain (`Security.framework`)** | Hardware-backed storage for `API_AUTH_TOKEN` via `SecItemAdd`/`SecItemCopyMatching` (shared via Keychain Access Group if needed) |
| **Preferences** | **UserDefaults (App Group suite)** | Non-secret settings (`backendURL`, `consentAccepted`, `extensionPaused`, `notificationsEnabled`) shared safely between app and Safari extension |
| **Safari Integration** | **Safari Web Extension (`SafariServices`)** | Official Apple MV3-compatible extension API with `declarativeNetRequest` and `NSExtensionRequestHandling` |
| **Testing** | **XCTest / XCUITest** | Native unit tests (`URLProtocol` mocking) and UI tests |

**Recommended Minimum iOS Version:** **iOS 16.0** (or **iOS 15.0** minimum for Safari Web Extensions on iOS, which Apple introduced in iOS 15; **iOS 16.0** is recommended for `NavigationStack`, SwiftUI `Charts`/grid polish, and modern `declarativeNetRequest` support while covering >95% of active iOS devices).

---

## 4. Known Technical Limitations & Risks

1. **Safari Web Extension Blocking Limits:** Like Chrome MV3, Safari Web Extensions cannot synchronously cancel an arbitrary navigation while waiting for an asynchronous `POST /api/v1/scan` HTTP request. `declarativeNetRequest` handles pre-synchronized known-malicious domains from `/api/v1/threat-rules`; newly visited URLs are scanned asynchronously with post-navigation warning banners/interstitials.
2. **No Device-Wide / Cross-App Interception:** An iOS app + Safari extension cannot inspect URLs opened in third-party browsers (Chrome on iOS, Firefox, in-app SFSafariViewController) or other apps unless the user shares the link via **iOS Share Sheet (Share Extension)** or pastes it into PhishGuard AI.
3. **Host Build Constraint:** The current development workspace runs on **Windows 11**, which cannot run Xcode, `xcodebuild`, iOS Simulator, or Apple code signing (requires macOS + Xcode).
4. **Unavailable External TI Keys:** `Google Safe Browsing`, `VirusTotal`, and `URLhaus` credentials remain unconfigured; the iOS app must start cleanly and display `Not Configured / Unavailable` without fabricating results.
