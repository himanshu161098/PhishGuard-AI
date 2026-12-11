# PhishGuard AI — Browser Extension Privacy Policy

## First-Run Privacy Consent
Before any automatic or manual URL transmission occurs:
- The extension displays a **First-Run Privacy Consent** screen inside the popup (and Settings).
- Neither manual nor automatic URL scanning transmits URLs to the backend until the user explicitly clicks **Accept & Enable Scanning**.
- Consent can be revoked at any time via **Settings → Revoke Consent**, which immediately halts automatic scanning and URL transmission.

## Data Processed & Transmitted
- **Transmitted:** Only the URL of the active tab being scanned (excluding `chrome://`, `edge://`, `about:`, `localhost`, and private/reserved IPv4/IPv6 destinations).
- **External Providers:** When enabled on the backend, the backend may forward the URL or domain to configured Threat Intelligence providers (URLhaus, Google Safe Browsing, VirusTotal, RDAP).
- **Never Collected:** Passwords, form inputs, keystrokes, cookies, screenshots, or unrelated browsing history.

## Local Storage Disclosure
- Extension settings, consent state, and the user's `API_AUTH_TOKEN` are stored in `chrome.storage.local`.
- **Important:** `chrome.storage.local` is browser-local storage and is **not** encrypted hardware/OS keychain storage.
- Users can delete all stored settings, tokens, and scan state via **Settings → Clear All Settings & Data**.
