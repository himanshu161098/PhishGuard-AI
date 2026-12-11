# PhishGuard AI — Desktop Companion Architecture

- `desktop/common/config_manager.py`: Loads/saves user config (`%LOCALAPPDATA%\PhishGuardAI\config.json`), enforces HTTPS for remote backends (HTTP for localhost only).
- `desktop/common/api_client.py`: Consumes `/api/v1/health`, `/api/v1/scan`, `/api/v1/history` (`GET`/`DELETE`) with timeouts and TTL cache.
- `desktop/common/browser_detector.py`: Detects installed Chrome/Edge executables on Windows without falsifying extension heartbeat status.
- `desktop/windows/main_window.py` & `styles.py`: Dark-navy PySide6 UI with 7 modules, system tray (`QSystemTrayIcon`), and deduplicated Windows native notifications.
