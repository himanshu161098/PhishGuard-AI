"""
PhishGuard AI — Windows Desktop Companion Entry Point
"""

from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

# Ensure desktop/ is importable when launched directly or packaged
DESKTOP_DIR = Path(__file__).resolve().parent.parent
if str(DESKTOP_DIR) not in sys.path:
    sys.path.insert(0, str(DESKTOP_DIR))

from windows.main_window import PhishGuardMainWindow


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("PhishGuard AI")
    win = PhishGuardMainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
