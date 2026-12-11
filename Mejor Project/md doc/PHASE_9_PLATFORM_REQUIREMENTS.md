# PhishGuard AI — Phase 9 Platform, Build & Distribution Requirements
**Phase:** Phase 9 (Stage 1 — Build & Distribution Plan)  
**Date:** December 10, 2026  

---

## 1. Hardware & Software Requirements (Apple Ecosystem)

| Requirement | Specification | Notes |
|---|---|---|
| **Build Host OS** | **macOS 14.5+ (Sonoma / Sequoia)** | Required — **Windows alone cannot compile, sign, or simulate native iOS apps or `.ipa` packages** |
| **IDE & Toolchain** | **Xcode 16+** (with Swift 5.10+ & iOS 16–18 SDK) | Includes `xcodebuild`, `simctl`, Interface Builder/SwiftUI Previews |
| **Minimum Deployment Target** | **iOS 16.0** (iPhone & iPad) | Supports `NavigationStack`, modern SwiftUI, and iOS Safari Web Extensions |
| **Apple Developer Account** | Free Apple ID (local device testing, 7-day provisioning) or **Paid Apple Developer Program (\$99/yr)** | Paid account required for App Groups provisioning on physical devices, TestFlight, and App Store distribution |

---

## 2. Xcode Project & Target Structure

```text
ios/PhishGuard/
├── PhishGuard.xcodeproj
├── PhishGuardCore/                 # Shared Swift package/framework (API, Keychain, Validator, Models)
├── PhishGuardApp/                  # Main SwiftUI iOS App target (Bundle ID: com.phishguard.ai)
│   └── PhishGuardApp.entitlements  # Keychain Sharing + App Group (group.com.phishguard.ai)
├── PhishGuardSafariExtension/      # Safari Web Extension target (Bundle ID: com.phishguard.ai.safari)
│   ├── SafariWebExtensionHandler.swift
│   ├── Resources/                  # manifest.json, popup, background.js, content.js
│   └── PhishGuardSafariExtension.entitlements
└── PhishGuardTests/                # XCTest unit & MockURLProtocol tests
```

---

## 3. Signing, Simulator, TestFlight & App Store Workflow

1. **iOS Simulator Testing:** No paid Apple Developer certificate needed; run `xcodebuild test -scheme PhishGuardApp -destination 'platform=iOS Simulator,name=iPhone 16'` on macOS.
2. **Physical Device Testing:** Requires provisioning profiles with matching **App Group (`group.com.phishguard.ai`)** and **Keychain Access Group** entitlements on both App and Safari Extension targets.
3. **TestFlight & App Store:**
   - Archive via Xcode (`Product > Archive` or `xcodebuild archive`).
   - Upload to App Store Connect for TestFlight beta testing.
   - Complete App Store Privacy Nutrition Labels, Safari Web Extension permission justification notes, and demo instructions (noting that external TI keys are optional and backend URL is user-configurable).
