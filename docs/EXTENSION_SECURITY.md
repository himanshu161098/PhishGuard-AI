# PhishGuard AI — Browser Extension Security & Privacy

## Security Controls
1. **Least-Privilege Permissions:** Requests only `activeTab`, `tabs` (used for automatic scan on tab completion when consent is active), `storage`, `declarativeNetRequest`, and `notifications`. Does NOT request `<all_urls>` or broad `webRequestBlocking`.
2. **Scoped Host Permissions:** `host_permissions` is restricted to `http://127.0.0.1:5000/*` and `http://localhost:5000/*`.
3. **Backend URL Transport Security:** Remote backend URLs require `https://`. Plain `http://` is permitted only for `localhost` / `127.0.0.1` local development.
4. **Token Storage & MV3 Threat Model (`chrome.storage.local`):**
   - `API_AUTH_TOKEN` and external Threat Intelligence API keys are **never** hardcoded in extension source files, **never** exposed to Layer C content scripts (`content/content-script.js`) or webpage DOM, and **never** printed in console logs or URLs.
   - Because Chrome/Edge Manifest V3 does not provide an OS-hardware Keychain API to extension JavaScript, user-configured tokens are stored in `chrome.storage.local`, which is **unencrypted browser-profile storage** readable by the local OS user/browser profile.
   - Custom JavaScript encryption in extension storage is intentionally avoided because any encryption key stored alongside the bundle provides no real security boundary.
5. **Local URL Validation:** Rejects `chrome://`, `edge://`, `file://`, `about:`, empty strings, and URLs > 2,048 characters before any API call.
6. **DNR Rule Validation:** Rejects wildcard domains (`*.com`), single-label TLDs, `localhost`, `127.0.0.1`, and expired rules (`expires_at <= now`).
7. **No Content Injection or Script Execution:** Does not inject unnecessary scripts into visited webpages or execute website-provided code.
8. **Privacy:** Only URLs explicitly scanned by the user (or active HTTP/HTTPS tabs after explicit consent) are sent to the configured PhishGuard backend. No passwords, form inputs, keystrokes, or browsing history are collected.
