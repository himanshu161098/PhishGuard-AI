# PhishGuard AI

**Cross-Platform Intelligent Phishing Protection System**

> Academic Basis: *AI-Based Phishing Website & Classification* (Synopsis PPT)
> Institution: IIMT College of Engineering, Greater Noida — IT Department, Session 2026–27
> Submitted by: Aarti Kumari (2302160130001) & Himanshu Kumar (2302160130020)
> Project In-charge: Mr. Prince, Assistant Professor

---

## Overview

PhishGuard AI extends the original academic phishing-detection project into a **privacy-conscious, cross-platform phishing protection ecosystem**. It combines a shared AI/ML detection engine with platform-specific clients to protect users across Web, Browser, Desktop, Android, and iOS.

### Core Principles

- **One shared detection engine** — Random Forest classifier trained on the UCI Phishing Websites dataset (11,055 records, 30 features), served via a common REST API.
- **Layered detection** — URL validation → local threat cache → Threat Intelligence → ML inference → Policy Engine.
- **Honest results** — Supports `safe`, `phishing`, `uncertain`, and `unavailable` outcomes. Never fabricates features, scores, or threat matches.
- **Privacy by design** — No password/keystroke/screenshot collection. Scan history is optional and user-deletable. API keys stay on the backend only.
- **Cross-platform clients** — Chrome/Edge MV3 extension, Web Dashboard, PySide6 Desktop companion, Android (Kotlin), iOS (SwiftUI + Safari extension).

---

## Project Structure

```text
Project/
├── backend/           # Flask REST API, ML engine, Threat Intelligence, Policy Engine
├── dashboard/         # Responsive Web Dashboard (HTML/CSS/JS)
├── browser-extension/ # Chrome/Edge Manifest V3 Extension
├── desktop/           # PySide6 Desktop Companion (Windows/macOS/Linux)
├── android/           # Kotlin Android App (Post-MVP)
├── ios/               # SwiftUI + Safari Extension (Post-MVP)
├── docs/              # API docs, feature mapping, platform support, test plan
└── deployment/        # Server & packaging configs
```

---

## MVP Scope

| Component | Status |
|---|---|
| AI/ML Detection Engine (Random Forest) | ✅ Phase 2 Complete |
| Flask Backend REST API & Policy Engine | ✅ Phase 3 Complete |
| Threat Intelligence Module (DNS/RDAP/TLS/ASN) | ✅ Phase 4 Complete |
| Web Security Dashboard | ✅ Phase 5 Complete |
| Chrome/Edge Browser Extension (MV3) | ✅ Phase 6 Complete |
| Windows Desktop Companion (PySide6) | ✅ Phase 7 Complete |
| Android Application | ✅ Phase 8 Verified (13/13 Unit Tests, Debug APK & Android 15 Emulator) |
| iOS Application & Safari Extension | ✅ Phase 9 Source Implemented (Requires macOS/Xcode Build) |

---

## Quick Start

> **Note:** Full installation guide is at [docs/INSTALLATION.md](docs/INSTALLATION.md).

### Prerequisites

- Python 3.10+ (tested on 3.13)
- Git
- Node.js 18+ (for extension development)

### Backend Setup

```bash
cd backend
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS/Linux
pip install -r requirements.txt
cp ../.env.example ../.env   # Edit .env with your settings
python app.py
```

### Dataset

The UCI Phishing Websites dataset (`Training Dataset.arff`) must be placed in `backend/data/` before model training. The dataset is not included in the repository. See [docs/DATASET_FEATURE_MAPPING.md](docs/DATASET_FEATURE_MAPPING.md) for details.

---

## Documentation

| Document | Description |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | System architecture & design decisions |
| [SECURITY.md](SECURITY.md) | Security controls & SSRF protection |
| [PRIVACY.md](PRIVACY.md) | Privacy policy & data handling |
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | Phase-wise development plan |
| [docs/API.md](docs/API.md) | REST API specification |
| [docs/DATASET_FEATURE_MAPPING.md](docs/DATASET_FEATURE_MAPPING.md) | UCI feature mapping & live-extraction feasibility |
| [docs/PLATFORM_SUPPORT.md](docs/PLATFORM_SUPPORT.md) | Platform capability matrix |
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Installation & setup guide |
| [docs/TEST_PLAN.md](docs/TEST_PLAN.md) | Testing strategy & plan |

---

## Security

- All Threat Intelligence API keys are stored in backend `.env` only — never in frontend, extension, or mobile code.
- SSRF protection blocks all private/reserved IP ranges before outbound connections.
- API endpoints require authentication tokens for non-local access.
- See [SECURITY.md](SECURITY.md) for the full security policy.

---

## License

This project is developed as an academic project for IIMT College of Engineering.

---

## Development Status

**Current Phase:** Phase 9 — iOS Application & Safari Extension (Source & JS Tests Complete; Xcode/macOS Build Pending)
**Next Phase:** Phase 10 / Final Integration (Awaiting approval)

### Running the Windows Desktop Companion

```powershell
cd desktop
pip install -r requirements.txt
python windows/main.py
```
See [desktop/README.md](desktop/README.md) and [docs/DESKTOP_INSTALLATION.md](docs/DESKTOP_INSTALLATION.md) for details.

### Running the Web Dashboard

1. Ensure `.env` exists in the project root with `SECRET_KEY` and `API_AUTH_TOKEN` set.
2. Start the backend server:
   ```bash
   cd backend
   python app.py
   ```
3. Open `http://127.0.0.1:5000/` in your browser and click **Set API Token** in the top-right to enter your `API_AUTH_TOKEN`.
