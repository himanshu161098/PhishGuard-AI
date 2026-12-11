# PhishGuard AI — Cross-Platform Integration Audit
**Audit Date:** December 10, 2026  
**Inspected:** `backend/api/schemas.py`, `dashboard/js/app.js`, `browser-extension/background/service-worker.js`, `desktop/common/api_client.py`, `android/app/src/main/java/com/phishguard/ai/data/`

---

## 1. Active Non-iOS Integration Matrix

| Contract Item | Backend | Web Dashboard | Chrome/Edge Extension | Windows Desktop | Android App |
|---|---|---|---|---|---|
| **Auth Header** | `Authorization: Bearer <token>` | `sessionStorage` → `fetch` | `chrome.storage.local` → `service-worker` | `WindowsCredentialStore` → `requests` | Keystore `EncryptedSharedPreferences` → `OkHttp` |
| **Classification Enum** | `safe`, `phishing`, `uncertain`, `unavailable` | Consistent | Consistent | Consistent | Consistent |
| **Decision Enum** | `allow`, `block`, `warn`, `not_checked` | Consistent | Consistent | Consistent | Consistent |
| **Unavailable TI != Safe** | Enforced | Enforced | Enforced | Enforced | Enforced |
| **9-Feature ML Advisory** | Enforced | Enforced | Enforced | Enforced | Enforced |

## 2. Excluded Components
- **iOS Application (`ios/PhishGuard/`):** `PENDING — FUTURE UPDATE`
- **Safari Web Extension (`ios/PhishGuard/PhishGuardSafariExtension/`):** `PENDING — FUTURE UPDATE`

## 3. Observations
- **Zero schema mismatches** found across all active non-iOS clients.
- Android uses `http://10.0.2.2:5000` for emulator-to-host loopback, while Desktop, Dashboard, and Chrome/Edge use `http://127.0.0.1:5000`.
