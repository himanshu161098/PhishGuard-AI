# PhishGuard AI — Phase 9 Security & Privacy Review
**Phase:** Phase 9 (Stage 1 — Security & Privacy)  
**Date:** December 10, 2026  

---

## 1. Security Controls

1. **Keychain Token Storage:** `API_AUTH_TOKEN` is stored exclusively in iOS Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) with a shared Keychain Access Group between the iOS app and `PhishGuardSafariExtension` native handler. Never stored in `UserDefaults`, `Info.plist`, or extension JS `localStorage`/`browser.storage.local`.
2. **App Transport Security (ATS):** Remote backend URLs must use `https://`. `URLValidator` rejects `http://` for non-local hosts; `NSAllowsLocalNetworking` (or Simulator `localhost`) is scoped strictly to development builds.
3. **No Embedded Secrets:** Neither the iOS binary nor the Safari Web Extension bundle contains backend tokens, Google Safe Browsing keys, VirusTotal keys, or URLhaus keys.
4. **Input & URL Validation:** Only `http://` and `https://` URLs (`<= 2,048` characters) are accepted; internal schemes (`javascript:`, `file:`, `about:`, `safari-extension:`) and private/reserved IPs are rejected before network calls.
5. **Safe Error Handling & Logging:** `os.Logger` / error banners redact query parameters and never log `Authorization` headers or Bearer tokens.
6. **No Unauthorized Interception:** No custom root CA certificates, no MITM HTTPS proxy, no private APIs, and no hidden network extensions.

---

## 2. Privacy Controls

1. **First-Run Consent Gate:** Both manual scanning and Safari extension scanning are disabled until the user explicitly accepts `PrivacyConsentView`.
2. **Pause & Revocation:** Users can pause Safari extension scanning or revoke privacy consent from **Settings & Privacy** at any time; revocation immediately blocks outgoing extension/app scan requests via shared App Group `UserDefaults`.
3. **Data Minimization:** No IDFA, contacts, location, or silent browsing-history uploads. Only user-submitted or consented active-tab URLs are sent to the configured backend.
4. **App Store Privacy Nutrition Label Readiness:** Disclose only URLs sent for security scanning (linked to user-initiated/consented protection, not tracking or advertising).
