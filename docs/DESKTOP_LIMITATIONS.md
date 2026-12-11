# PhishGuard AI — Desktop Companion Known Limitations

1. **No System-Wide Traffic Interception:** The desktop companion does not intercept network packets across arbitrary Windows applications. Browser protection operates through the Chrome/Edge extension and backend API.
2. **Browser Extension Heartbeat:** Chrome and Edge MV3 extensions do not expose live status to desktop apps without a registered Native Messaging host; the desktop app reports browser installation honestly and directs users to `chrome://extensions/` or `edge://extensions/`.
3. **API Keys Unavailable:** Google Safe Browsing and VirusTotal keys are not configured in `.env`; those providers display as `Not Configured / Disabled`.
4. **Advisory Live ML:** The 9-feature live model remains advisory-only and never auto-blocks without confirmed Threat Intelligence.
