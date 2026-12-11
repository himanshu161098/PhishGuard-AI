# PhishGuard AI — Cross-Platform Compatibility Report
**Audit Date:** December 10, 2026

| Capability | Web Dashboard | Chrome / Edge MV3 | Windows Desktop | Android (API 26–35) | iOS (16+) & Safari |
|---|---|---|---|---|---|
| **Backend Endpoint Contract** | `/health`, `/scan`, `/history`, `/investigate` | `/health`, `/scan`, `/threat-rules` | `/health`, `/scan`, `/history` | `/health`, `/scan`, `/history` | `/health`, `/scan`, `/history`, `/threat-rules` |
| **Status Mapping (`safe`/`phishing`/`uncertain`/`unavailable`)** | Consistent | Consistent | Consistent | Consistent | Consistent (Source) |
| **Unavailable TI != Safe** | Enforced | Enforced | Enforced | Enforced | Enforced (Source) |
| **9-Feature ML Advisory-Only** | Enforced | Enforced | Enforced | Enforced | Enforced (Source) |
| **Auth Header (`Bearer`)** | Session/Local token input | `chrome.storage.local` -> `background` | `%APPDATA%` config | Android Keystore (`EncryptedSharedPreferences`) | iOS Keychain -> `SafariWebExtensionHandler` |
| **Privacy Consent Gate** | N/A (manual) | First-run consent + pause | Protection toggle + confirm | Onboarding consent + revoke + Share confirm | Onboarding consent + revoke + pause |

### Platform-Specific Differences
- **Browser Extensions (Chrome/Edge/Safari):** Subject to MV3 limits (`declarativeNetRequest` blocks pre-synced known malicious domains; unknown URLs scan asynchronously with post-navigation warning).
- **Mobile (Android/iOS):** Cannot intercept arbitrary third-party app traffic; Android provides **Share-to-Scan** (`ACTION_SEND`), iOS provides **Safari Web Extension** + manual scanner.
- **Desktop (Windows):** Does not intercept OS-wide network traffic; integrates with shared backend and checks Chrome/Edge installation paths honestly.
