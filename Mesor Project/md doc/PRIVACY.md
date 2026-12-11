# PhishGuard AI — Privacy Policy

> This document describes how PhishGuard AI handles user data across all platforms.

---

## Core Privacy Principles

1. **Minimal data collection** — Only the URL/hostname required for a scan is processed. No passwords, form contents, keystrokes, screenshots, or unrelated browsing activity is collected.

2. **User consent** — Protection features (VPN/DNS filtering, notifications, external TI lookups) require explicit user opt-in before activation.

3. **User control** — Scan history is optional and user-deletable. Users can disable history, clear all stored data, and uninstall any component at any time.

4. **Backend-only secrets** — API keys for external Threat Intelligence services are stored exclusively on the backend server. No secrets are embedded in frontend code, browser extensions, or mobile applications.

5. **Local-first operation** — The backend can run locally (bound to `127.0.0.1`), keeping all scan data on the user's own machine.

---

## What We Collect

| Data Type | Collected? | Purpose | Retention |
|---|---|---|---|
| Submitted URL | Yes (for scan) | Phishing detection | Scan duration + optional history |
| Scan result | Yes | Display to user | Optional history (user-configurable, default 30 days) |
| TI evidence | Yes (for investigation) | Threat investigation report | Deleted with scan history |
| IP addresses | Server IP of scanned URL only | Threat intelligence | Deleted with scan history |
| Passwords / form data | **Never** | — | — |
| Keystrokes | **Never** | — | — |
| Screenshots | **Never** | — | — |
| Browsing history | **Never** (beyond scanned URLs) | — | — |
| Device fingerprints | **Never** | — | — |

---

## What We Never Do

- ❌ Collect passwords, payment information, or form contents.
- ❌ Log keystrokes or capture screenshots.
- ❌ Track browsing activity beyond URLs submitted for scanning.
- ❌ Install hidden root certificates or decrypt HTTPS traffic.
- ❌ Implement covert IP tracking, IP grabbers, or hidden monitoring.
- ❌ Fingerprint devices without consent.
- ❌ Share or sell user data to third parties.
- ❌ Send URLs to external services without user disclosure.

---

## External Service Disclosure

When external Threat Intelligence providers are enabled (optional), the **domain or URL** may be sent to:

- Google Safe Browsing API (if configured)
- VirusTotal API (if configured)
- URLhaus (if enabled)

Users are informed which providers are active via the Settings/Privacy Controls UI. External providers can be disabled individually.

---

## Data Deletion

Users can:

- Clear all scan history via the Dashboard, Desktop app, or API (`DELETE /api/v1/history`).
- Disable scan history recording entirely.
- Uninstall any client component, which removes local caches and stored data.

---

## Scan History

- **Default:** Enabled with 30-day retention.
- **Configurable:** Users can change retention period or disable history entirely.
- **Stored data:** Request ID, URL, classification, decision, reason codes, model version, and timestamp.
- **Deletable:** One-click clear via any client UI or API endpoint.

---

## Children's Privacy

PhishGuard AI is designed as an academic project and does not knowingly collect data from children under 13 years of age.

---

## Contact

For privacy-related questions about this academic project, contact the project team at IIMT College of Engineering, Greater Noida.
