"""
PhishGuard AI — Production WSGI Entry Point
============================================

Linux (Gunicorn):
    gunicorn --workers 4 --bind 127.0.0.1:8000 deployment.server.wsgi:application

Windows (Waitress):
    waitress-serve --host=127.0.0.1 --port=8000 deployment.server.wsgi:application
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app  # noqa: E402

os.environ.setdefault("FLASK_ENV", "production")
os.environ.setdefault("FLASK_DEBUG", "0")
application = create_app()
app = application
