# PhishGuard AI — Browser Extension (Chrome & Microsoft Edge MV3)

Manifest V3 browser extension for Google Chrome and Microsoft Edge, integrated with the PhishGuard AI Flask backend.

## Features
- **Extension Popup (`pages/popup.html`):** Displays current website domain, **Scan Current Website** button, distinct status states (`Safe`, `Malicious`, `Suspicious`, `Uncertain`, `Backend Unavailable`, `Scanning`, `Failed`), TI/backend status, last scan time, Settings shortcut, and Dashboard link.
- **Threat Warning Interstitial (`pages/blocked.html`):** Blocks confirmed malicious destinations with domain name, detection source/reason, safety advice, and **Return to Safety** button.
- **DNR Threat Rule Sync:** Synchronizes active known-malicious domains from `GET /api/v1/threat-rules` into Chrome/Edge `declarativeNetRequest` dynamic rules.
- **Extension Settings (`pages/settings.html`):** Protection ON/OFF toggle, notification toggle, backend URL, `API_AUTH_TOKEN` (`chrome.storage.local` only), connection test, manual rule sync, and clear-data control.

## Documentation
- [Architecture](../docs/EXTENSION_ARCHITECTURE.md)
- [Security](../docs/EXTENSION_SECURITY.md)
- [Installation](../docs/EXTENSION_INSTALLATION.md)
- [Testing](../docs/EXTENSION_TESTING.md)
- [Limitations](../docs/EXTENSION_LIMITATIONS.md)
