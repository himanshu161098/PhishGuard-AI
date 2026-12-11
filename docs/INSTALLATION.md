# PhishGuard AI — Installation Guide

> Phase 1 — Structural definition. Will be updated as each component is implemented.

---

## Prerequisites

| Requirement | Version | Purpose |
|---|---|---|
| Python | 3.10+ (tested on 3.13) | Backend, ML engine, desktop app |
| Git | 2.40+ | Version control |
| Node.js | 18+ (tested on v24) | Extension development tools (optional) |
| Chrome or Edge | Latest stable | Browser extension testing |

---

## 1. Clone the Repository

```bash
git clone <repository-url>
cd Project
```

---

## 2. Backend Setup

```bash
cd backend

# Create virtual environment
python -m venv venv

# Activate (Windows)
venv\Scripts\activate

# Activate (macOS/Linux)
# source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure environment
cp ../.env.example ../.env
# Edit .env with your settings (change SECRET_KEY and API_AUTH_TOKEN!)

# Run the backend & Web Dashboard
python app.py
```

Once running, open the Web Dashboard at `http://127.0.0.1:5000/` and configure your `API_AUTH_TOKEN` via the **Set API Token** button in the top bar (or in Settings & Privacy).

---

## 3. Dataset Setup (Phase 2)

Place the official UCI Phishing Websites dataset in:
```
backend/data/Training Dataset.arff
```

The dataset is not included in the repository. It must be obtained from the [official UCI Machine Learning Repository](https://archive.ics.uci.edu/dataset/327/phishing+websites).

---

## 4. Browser Extension (Phase 6)

```
1. Open Chrome or Edge
2. Navigate to chrome://extensions/ or edge://extensions/
3. Enable "Developer mode"
4. Click "Load unpacked"
5. Select the browser-extension/ directory
6. The PhishGuard AI extension icon should appear in the toolbar
```

---

## 5. Desktop Companion (Phase 7)

```bash
cd desktop
pip install PySide6
python common/main.py
```

---

## 6. Environment Variables

See `.env.example` for all configurable settings. Critical settings:

| Variable | Required | Description |
|---|---|---|
| `SECRET_KEY` | Yes | Flask session signing key (change from default!) |
| `API_AUTH_TOKEN` | Yes | API authentication token (change from default!) |
| `FLASK_HOST` | No | Backend bind address (default: `127.0.0.1`) |
| `FLASK_PORT` | No | Backend port (default: `5000`) |
| `GOOGLE_SAFE_BROWSING_API_KEY` | No | Optional TI provider key |
| `VIRUSTOTAL_API_KEY` | No | Optional TI provider key |

---

## Troubleshooting

| Issue | Solution |
|---|---|
| `ModuleNotFoundError` | Ensure virtual environment is activated and `pip install -r requirements.txt` completed |
| Backend refuses connections | Check `FLASK_HOST` in `.env`; for local use it should be `127.0.0.1` |
| Extension not loading | Ensure Developer mode is enabled; check for manifest.json errors in extension console |
| Model not found | Ensure the ML model has been trained (Phase 2) and saved to `backend/models/` |

---

> **Note:** This guide will be expanded as each component is implemented in subsequent phases.
