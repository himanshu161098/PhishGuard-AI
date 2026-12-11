# PhishGuard AI — Phase 9 Implementation Plan
**Phase:** Phase 9 (Stage 1 — Implementation Roadmap)  
**Date:** December 10, 2026  

---

## Milestone 1: Shared Core & Project Skeleton (`ios/PhishGuard/`)
- Create Xcode project structure (`PhishGuard.xcodeproj` or Swift Package + App target).
- Implement `PhishGuardCore`:
  - `ApiModels.swift` (`Codable` DTOs matching `backend/api/schemas.py`)
  - `URLValidator.swift` (scheme validation, length <= 2048, HTTPS enforcement for remote backends)
  - `KeychainTokenStore.swift` (Keychain CRUD with Access Group support)
  - `AppGroupPreferences.swift` (`UserDefaults` suite for consent, backend URL, pause state)
  - `PhishGuardAPIClient.swift` (`URLSession` async/await client for `/health`, `/scan`, `/history`, `/threat-rules`, `/investigate`)

## Milestone 2: MVVM ViewModels & SwiftUI Screens
- Implement `AppStateViewModel.swift`, `ScannerViewModel.swift`, `HistoryViewModel.swift`, `SettingsViewModel.swift`.
- Build all 10 SwiftUI screens with adaptive iPhone/iPad layouts, Dark/Light Mode support, and explicit Safe / Phishing / Uncertain / Unavailable visual states:
  - `SplashView`, `OnboardingView`, `PrivacyConsentView`
  - `DashboardView`, `ScannerView`, `ScanResultView`
  - `HistoryView`, `ThreatIntelView`, `SettingsView`, `AboutView`

## Milestone 3: Safari Web Extension Target
- Create `PhishGuardSafariExtension` target (`SafariServices` + MV3 web resources).
- Implement `SafariWebExtensionHandler.swift` to bridge JS messages to `PhishGuardCore` (`URLSession` + Keychain + App Group consent check).
- Implement popup (`popup.html/js/css`), background script (`declarativeNetRequest` sync + manual/async scan), and content script warning overlay.

## Milestone 4: Testing & Verification (Requires macOS + Xcode)
- Write `XCTest` suites for `URLValidator`, `PhishGuardAPIClient` (`MockURLProtocol`), `KeychainTokenStore` (mocked/host), consent gating, and ViewModels.
- Verify on iOS Simulator (iPhone & iPad) and Safari on iOS Simulator.
- Capture genuine simulator screenshots and produce `PHASE_9_COMPLETION_REPORT.md`.

*(Note: Execution of Milestones 1–4 awaits explicit user approval after Stage 1 review, and Xcode build/Simulator verification requires a macOS host.)*
