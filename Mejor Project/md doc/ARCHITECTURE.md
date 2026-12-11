# PhishGuard AI — System Architecture

> Reference: Build Kit Parts 2–3 (Architecture Decisions & Target Architecture)

---

## High-Level Architecture

PhishGuard AI uses a **hybrid local + cloud layered architecture** with one shared detection engine and separate platform-specific clients.

```text
┌─────────────────────────────────────────────────────────────────────┐
│                     PLATFORM CLIENTS (User-Facing)                  │
│  Chrome/Edge MV3 Extension │ Web Dashboard │ PySide6 Desktop        │
│  Android (Kotlin)          │ iOS (SwiftUI + Safari Extension)       │
│                                                                     │
│  Responsibilities: URL/navigation capture, warning interstitials,   │
│  local known-threat cache, OS notifications, privacy/consent UI     │
└───────────────────────────────┬─────────────────────────────────────┘
                                │
                    HTTPS / Loopback REST API
                    (Common JSON Detection Schema)
                    (Bearer Token Authentication)
                                │
┌───────────────────────────────▼─────────────────────────────────────┐
│                 SHARED BACKEND API (Flask)                           │
│                                                                     │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │ Security Gateway                                             │    │
│  │ • Request validation & URL normalisation                     │    │
│  │ • SSRF protection (block private/reserved IPs)               │    │
│  │ • Rate limiting (per-IP)                                     │    │
│  │ • API authentication (Bearer token)                          │    │
│  └───────────────────────────┬─────────────────────────────────┘    │
│                              │                                      │
│  ┌───────────────────────────▼─────────────────────────────────┐    │
│  │ Layered Detection Pipeline (Decision 5)                      │    │
│  │                                                              │    │
│  │  1. URL Syntax & Normalisation                               │    │
│  │  2. Local Known-Threat Cache                                 │    │
│  │  3. Threat Intelligence Adapters                             │    │
│  │     (DNS, RDAP, TLS, ASN/Geo, External APIs)                 │    │
│  │  4. ML Feature Extraction & Random Forest Inference          │    │
│  │                                                              │    │
│  │  RULE: Confirmed TI malicious match CANNOT be overridden     │    │
│  │        by an ML "safe" prediction.                           │    │
│  └───────────────────────────┬─────────────────────────────────┘    │
│                              │                                      │
│  ┌───────────────────────────▼─────────────────────────────────┐    │
│  │ Policy Engine                                                │    │
│  │ • Combines all signals into final classification & decision  │    │
│  │ • Classifications: safe | phishing | uncertain | unavailable │    │
│  │ • Decisions: allow | block | warn | not_checked              │    │
│  └───────────────────────────┬─────────────────────────────────┘    │
│                              │                                      │
│  ┌───────────────────────────▼─────────────────────────────────┐    │
│  │ Persistence (SQLite MVP)                                     │    │
│  │ • Optional scan history (user-deletable)                     │    │
│  │ • TI evidence & investigation reports                        │    │
│  │ • Known-threat cache with TTL                                │    │
│  └─────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Common Detection Response Schema

All clients receive a uniform JSON response (Build Kit Decision 4):

```json
{
  "request_id": "uuid4",
  "url": "https://example.com",
  "classification": "safe | phishing | uncertain | unavailable",
  "decision": "allow | block | warn | not_checked",
  "reason_codes": ["model_low_risk"],
  "model_version": "rf-v1",
  "checked_at": "2026-11-28T12:00:00Z",
  "user_message": "Human-readable explanation",
  "confidence_note": "Optional caveat about reliability",
  "evidence_summary": {}
}
```

The schema is defined in `backend/api/schemas.py`.

---

## Browser Extension Architecture (Clarification)

### Manifest V3 Capabilities & Limitations

Chrome Manifest V3 does **not** provide a synchronous `onBeforeRequest`-style blocking mechanism for extensions. The key technical facts:

1. **`declarativeNetRequest` (DNR):** The primary MV3 blocking mechanism. Operates on pre-defined static or session-dynamic rulesets. Can block, redirect, or modify headers based on URL patterns. **Limitation:** Rules must be defined ahead of time — cannot perform async backend queries per-request within DNR itself.

2. **`webNavigation.onBeforeNavigate`:** Fires before navigation but **cannot cancel it**. Can only observe.

3. **`webRequest.onBeforeRequest`:** Available in MV3 but only for observation (not blocking) for standard extensions. Blocking capability requires `declarativeNetRequestWithHostAccess` or is reserved for enterprise policy extensions.

### Proposed Technically Valid Approach

PhishGuard AI will use a **multi-layer extension architecture**:

- **Layer A — Static DNR Rules:** A pre-loaded ruleset of known malicious domains/URL patterns from the threat cache. These block navigation instantly, before the page loads. Updated periodically from the backend.

- **Layer B — Async Navigation Interception:** The service worker listens to `webNavigation.onCommitted` or `tabs.onUpdated` events. When a navigation to a not-yet-cached URL is detected, it immediately queries the backend API. If the backend returns `block` or `warn`, the extension uses `chrome.tabs.update()` to redirect the tab to the local `pages/blocked.html` interstitial **before the page fully renders or the user interacts with it**.

- **Layer C — Content Script Overlay (Fallback):** For cases where tab redirection timing is tight, a lightweight content script can inject a full-page warning overlay that blocks interaction until the backend responds.

### Documented Limitations

- DNR static rules cannot cover every possible phishing URL in advance — only known patterns.
- Async backend check introduces a brief window where the target page may begin loading before the interstitial replaces it. This is an inherent MV3 limitation.
- Address-bar direct navigation, bookmarks, and external-app-launched URLs are covered by the tab monitoring, but response time depends on backend latency.
- Browser internal pages (`chrome://`, `edge://`) cannot be intercepted.
- Other Chromium-based browsers may work but are not officially tested.

---

## Threat Intelligence Architecture

Modular adapter pattern with graceful degradation:

```text
ThreatIntelProvider (Interface)
├── PassiveDNSProvider      — DNS A/AAAA/NS/MX/TXT lookups
├── RDAPProvider            — Domain registration & age
├── TLSCertProvider         — Passive certificate inspection
├── IPGeoASNProvider        — IP → ASN, ISP, region-level geo
├── URLhausProvider         — Free abuse feed (optional)
├── GoogleSafeBrowsingProvider — GSB API v4 (optional, key required)
└── VirusTotalProvider      — VT API (optional, key required)
```

Each provider returns a standardised result or `provider_unavailable`. The system degrades gracefully when optional providers are disabled or offline.

---

## Platform Capability Matrix

| Platform | Primary Integration | Additional Protection | Key Limitation |
|---|---|---|---|
| Windows | Chrome/Edge MV3 extension | PySide6 desktop agent, DNS filtering | Extension covers browser navigation only |
| macOS | Browser extension | Native app, Apple networking APIs | Requires entitlements |
| Linux | Browser extension | Background service, DNS filtering | Distro/desktop differences |
| Android | Native Kotlin app | VpnService DNS filtering | User consent, battery limits |
| iOS | Safari extension | DNS/content filtering APIs | Apple entitlement requirements |

---

## Design Decisions Reference

All architecture decisions are documented in Build Kit Part 2 (Decisions 1–12). Key ones:

- **Decision 1:** One shared engine, separate platform clients.
- **Decision 4:** Common detection response schema.
- **Decision 5:** Layered detection, not ML alone.
- **Decision 6:** Honest dataset-to-live-URL feature mapping.
- **Decision 9:** Conservative but usable policy defaults.
- **Decision 10:** Privacy by design.
