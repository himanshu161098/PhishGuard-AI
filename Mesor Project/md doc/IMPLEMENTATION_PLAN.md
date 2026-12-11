# PhishGuard AI — Implementation Plan

> Phase-wise development roadmap with clarifications from approval review.

---

## Approved Clarifications

### 1. Chrome/Edge Extension — Corrected Architecture

The original report mentioned `webNavigation.onBeforeNavigate` for pre-navigation blocking. This event **cannot directly cancel navigation** in Manifest V3.

**Corrected approach (3-layer architecture):**

- **Layer A — `declarativeNetRequest` (DNR) Static/Dynamic Rules:** Pre-loaded rulesets of known malicious domains from the backend threat cache. These block or redirect navigation instantly before the page loads. Rules are updated periodically via the backend API.

- **Layer B — Async Tab Monitoring:** The service worker monitors `tabs.onUpdated` and `webNavigation.onCommitted` events. When navigation to an uncached URL is detected, it queries the backend `/api/v1/scan` endpoint asynchronously. If the result is `block` or `warn`, the extension uses `chrome.tabs.update()` to redirect the tab to `pages/blocked.html` before the user interacts with the destination page.

- **Layer C — Content Script Overlay (Fallback):** A lightweight content script can inject a full-page warning overlay that blocks user interaction until the async backend check completes, providing an additional safety layer.

**Documented limitations:**
- DNR static rules cannot cover every possible phishing URL in advance.
- The async backend check introduces a brief window where the target page may begin loading before interception.
- Browser internal pages (`chrome://`, `edge://`, `about:`) cannot be intercepted.
- Extensions cannot intercept URLs opened by other native applications before they reach the browser.

### 2. Dataset Availability

Phase 1 is not blocked by the missing dataset. The ARFF loader, schema validator, and feature schema are prepared as structural definitions. Before Phase 2 model training begins, the user will be asked to provide the official UCI dataset or grant permission to retrieve it from the official source.

### 3. MVP Scope

The following are MVP requirements (Phases 1–7):
- AI/ML detection foundation
- Shared Flask backend & Policy Engine
- Threat Intelligence core
- Web Dashboard
- Chrome/Edge browser extension
- Windows desktop companion

Android and iOS are strictly post-MVP phases.

### 4. Security Controls

SSRF protection, URL validation, API authentication, secret management, safe DNS/TLS checks, and privacy controls are integral to every phase — not bolt-on afterthoughts.

### 5. Verification

Every module must have passing tests before being marked complete. No feature is "done" without verification.

---

## Phase Plan

### Phase 1 — Project Foundation ✅
**Objective:** Establish repository structure, configuration, schemas, and documentation.

**Deliverables:**
- Directory structure for all components
- `.gitignore`, `.env.example`
- Common detection API response schema (`backend/api/schemas.py`)
- Feature schema definition (`backend/ml/feature_schema.py`)
- Configuration module (`backend/config/settings.py`)
- Backend `requirements.txt`
- README.md, ARCHITECTURE.md, SECURITY.md, PRIVACY.md
- docs/API.md, DATASET_FEATURE_MAPPING.md, PLATFORM_SUPPORT.md, INSTALLATION.md, TEST_PLAN.md
- Initial test structure with schema validation tests
- This implementation plan

### Phase 2 — AI/ML Detection Engine
**Objective:** Build the complete ML pipeline with honest feature handling.

**Deliverables:**
- ARFF dataset loader and parser
- Schema validator (validates actual ARFF header against expected schema)
- Data preprocessing pipeline
- Stratified train/test split (fixed seed for reproducibility)
- Random Forest Classifier training
- Evaluation metrics: Accuracy, Precision, Recall, F1-score, Confusion Matrix
- Joblib model serialization with metadata
- Honest live-URL feature extractor (lexical + DNS + TLS + RDAP features only)
- `DATASET_FEATURE_MAPPING.md` updated with actual ARFF inspection results
- Unit tests for schema validation, preprocessing, and feature extraction

**Prerequisites:** Official UCI Phishing Websites dataset placed in `backend/data/`.

### Phase 3 — Backend API & Policy Engine
**Objective:** Build the Flask REST API with security controls and layered detection.

**Deliverables:**
- Flask application with blueprint structure
- URL validator with SSRF protection
- Layered Policy Engine (cache → TI → ML → decision)
- API endpoints: `/health`, `/scan`, `/history`
- API authentication (Bearer token)
- Rate limiting
- SQLite scan history storage
- Error handling with safe error responses
- Pytest integration tests

### Phase 4 — Threat Intelligence Module
**Objective:** Build modular TI adapters with graceful degradation.

**Deliverables:**
- `ThreatIntelProvider` base interface
- Passive DNS adapter (dnspython)
- RDAP/WHOIS adapter (domain registration, age)
- TLS certificate inspector (passive handshake)
- IP-to-ASN / region-level geolocation adapter
- Optional external adapters (URLhaus, GSB, VirusTotal) with backend-only keys
- Evidence builder and investigation report generator
- Exportable JSON/Markdown reports
- Caching with TTL and rate limiting
- Tests with mocked providers and timeout simulation

### Phase 5 — Web Dashboard
**Objective:** Build a responsive, professional cybersecurity web dashboard.

**Deliverables:**
- Responsive HTML/CSS/JS dashboard
- URL Scanner view
- Detection Results display (with caveats and reason codes)
- Threat Intelligence investigation view
- Investigation report export
- Scan History view (with clear/delete)
- Platform Coverage & Devices status
- Settings & Privacy Controls
- API integration with backend
- No decorative non-functional buttons

### Phase 6 — Browser Extension (Chrome/Edge MV3)
**Objective:** Build a working Manifest V3 extension with the corrected 3-layer architecture.

**Deliverables:**
- `manifest.json` with minimal required permissions
- Layer A: DNR rules for known threat patterns
- Layer B: Service worker with async backend scan + tab redirection
- Layer C: Content script warning overlay
- Blocking interstitial page (`pages/blocked.html`)
- "Return to Safety" action
- Popup with protection status, manual scan, ON/OFF toggle
- Timeout and backend-unavailable handling
- Documentation of supported and unsupported navigation paths

### Phase 7 — Windows Desktop Companion
**Objective:** Build a PySide6 desktop app for Windows.

**Deliverables:**
- PySide6 GUI application
- Protection ON/OFF toggle
- Backend connection status
- Browser extension integration status
- Native Windows notifications on threat detection
- Local cache/policy settings
- Scan history viewer and clear controls
- Loopback-only communication with local auth token
- Windows setup documentation

### Phase 8 — Android Application (Post-MVP)
**Objective:** Build a native Kotlin Android app.

**Note:** Will not begin until Phases 1–7 are complete and approved.

### Phase 9 — iOS Application & Safari Extension (Post-MVP)
**Objective:** Build a SwiftUI iOS app with Safari Web Extension.

**Note:** Requires macOS + Xcode. Cannot be compiled/tested on Windows.

### Phase 10 — Integration Testing & Release Hardening
**Objective:** End-to-end verification, security audit, and final documentation.

---

## Development Rules

1. Each phase requires explicit approval before the next phase begins.
2. No feature is marked complete without passing tests.
3. Existing working code is preserved; no unnecessary deletions.
4. No fabricated data, features, or metrics.
5. Security controls are verified in every phase.
6. Known limitations are documented honestly.
