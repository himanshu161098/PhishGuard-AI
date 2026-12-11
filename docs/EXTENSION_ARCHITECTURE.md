# PhishGuard AI — Browser Extension Architecture (Manifest V3)

## Overview
The extension follows Chromium **Manifest V3** and connects to the shared PhishGuard AI Flask backend (`/api/v1/health`, `/api/v1/scan`, `/api/v1/threat-rules`).

## Components
- `manifest.json`: MV3 configuration with minimal permissions (`activeTab`, `storage`, `declarativeNetRequest`, `notifications`).
- `background/extension-core.js`: Pure ES module handling URL validation, backend API calls, DNR rule validation/construction, and rule synchronization.
- `background/service-worker.js`: MV3 service worker handling `onInstalled`/`onStartup` DNR rule sync, popup messages (`SCAN_TAB`, `GET_HEALTH`, `SYNC_RULES`), tab redirection on `decision === "block"`, and notifications.
- `pages/popup.html` & `popup.js`: User-initiated URL scanning and status display.
- `pages/blocked.html` & `blocked.js`: Warning interstitial for blocked phishing/malicious destinations.
- `pages/settings.html` & `settings.js`: User preferences, local `API_AUTH_TOKEN`, and privacy controls.

## Protection Strategy
1. **Pre-navigation DNR Blocking:** Known-malicious domains synced from `/api/v1/threat-rules` are applied as `declarativeNetRequest` `main_frame` redirect rules pointing to `pages/blocked.html`.
2. **User-Initiated Scanning:** Clicking **Scan Current Website** sends the active tab URL to `POST /api/v1/scan`. If `decision === "block"`, the service worker redirects the tab to `pages/blocked.html`.
3. **Honest Fallback:** If the backend is offline or unauthenticated, the extension displays **Backend Unavailable** / **Auth Required** and never reports a green Safe status.
