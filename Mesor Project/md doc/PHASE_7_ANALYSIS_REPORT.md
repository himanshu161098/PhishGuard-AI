# PhishGuard AI — Phase 7 Analysis Report
## Windows Desktop Companion (Python & PySide6)

---

### 1. Existing Project Inspection Summary
- **Backend (`backend/`):** Flask REST API running on `http://127.0.0.1:5000` with endpoints:
  - `GET /api/v1/health` (no auth; returns `status`, `model_loaded`, `model_version`, `ti_providers`)
  - `POST /api/v1/scan` (Bearer auth; returns `DetectionResponse`: `safe` / `phishing` / `uncertain` / `unavailable`, `allow` / `block` / `warn` / `not_checked`)
  - `GET /api/v1/history` & `DELETE /api/v1/history` (Bearer auth; SQLite-backed scan history)
  - `GET /api/v1/threat-rules` (Bearer auth; active malicious cache rules)
- **Browser Extension (`browser-extension/`):** Manifest V3 extension using `chrome.storage.local`, `declarativeNetRequest`, and `POST /api/v1/scan`.
- **Desktop Directory (`desktop/`):** Empty scaffold created in Phase 1 (`desktop/common/`, `desktop/windows/`, `desktop/macos/`, `desktop/linux/`).

---

### 2. Architectural Conflicts & Resolutions
1. **Folder Naming (`desktop/` vs `desktop-app/`):** The existing repository structure uses `desktop/` (`desktop/common/`, `desktop/windows/`). We will preserve `desktop/` to avoid duplicating folders and place `desktop/README.md` there.
2. **Browser Extension Heartbeat Limitation:** Chrome/Edge MV3 extensions store state inside browser profile storage (`chrome.storage.local`) and do not expose a live IPC heartbeat to desktop apps without registering a Native Messaging host. Therefore, the desktop app will **honestly** detect Chrome/Edge browser installation on Windows and report extension heartbeat as *"Not directly detectable without Native Messaging"* rather than falsely claiming the extension is connected.
3. **API Keys Unavailable:** `GOOGLE_SAFE_BROWSING_API_KEY` and `VIRUSTOTAL_API_KEY` are currently empty in `.env`. The desktop app will display them as `Not Configured / Disabled` and continue operating normally.
4. **Live 9-Feature ML Model Advisory Rule:** Consistent with Phase 3–6, `rf-9-live-v1` high-risk results remain advisory (`uncertain` / `warn`) and never auto-block without confirmed Threat Intelligence.
5. **No Universal Windows Network Interception:** The desktop companion will NOT install hidden drivers, root CAs, or claim to intercept all Windows OS network traffic.

---

### 3. Missing Dependencies & Integration Plan
- **Missing:** `PySide6` (required for GUI & `QSystemTrayIcon` native Windows notifications) and `pyinstaller` (optional for `.exe` packaging).
- **Reusable Backend:** No ML or TI logic will be duplicated; `desktop/common/api_client.py` will consume the existing Flask REST API.
