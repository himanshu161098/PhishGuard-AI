# PhishGuard AI — Browser Extension Known Limitations

1. **Manifest V3 `onBeforeNavigate` Cannot Cancel Requests:** `webNavigation.onBeforeNavigate` is observational only in MV3. Pre-navigation blocking is only possible for known malicious domains already synchronized into `declarativeNetRequest` rules.
2. **Async Backend Scans Are Post-Navigation / Manual:** When a user scans an uncached URL via the popup, the page has already loaded in the tab; if `decision === "block"`, the extension redirects the tab to `pages/blocked.html`.
3. **Rule Limits:** Chrome/Edge enforce dynamic DNR rule caps; `syncThreatRules` caps synced rules at `MAX_DNR_RULES` (100) and skips broad/wildcard patterns.
4. **Uncovered Navigation Paths:** Internal browser pages (`chrome://`, `edge://`, `about:`), local `file://` URLs, and links opened inside external native applications before reaching the browser cannot be inspected.
5. **Local Backend Dependency:** If the local Flask backend is not running, the extension reports **Backend Unavailable** and cannot perform ML or Threat Intelligence checks.
6. **Live 9-Feature ML Model Advisory Only:** Unconfirmed lexical ML high-risk predictions return `uncertain` (`warn`) rather than auto-blocking.
