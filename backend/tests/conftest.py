"""
PhishGuard AI — Test Configuration
===================================

Shared pytest fixtures and configuration for backend tests.
"""

import sys
from pathlib import Path

import pytest

# Ensure backend package is importable
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
