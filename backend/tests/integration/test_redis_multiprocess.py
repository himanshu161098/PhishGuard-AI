"""
Optional Real Redis Multi-Process Integration Test (REV-10A-02)
================================================================

Requires a live Redis server. Set ``PHISHGUARD_REAL_REDIS_URL`` (e.g.
``redis://127.0.0.1:6379/15``) or run Redis on ``127.0.0.1:6379``.
If no live Redis server is reachable, this suite skips honestly as
ENVIRONMENT UNAVAILABLE (never faked with FakeRedis).

Run manually when Redis is available:
    cd backend
    $env:PHISHGUARD_REAL_REDIS_URL = "redis://127.0.0.1:6379/15"
    python -m pytest tests/integration/test_redis_multiprocess.py -v
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent.parent


def _resolve_live_redis_url() -> str | None:
    candidate = os.environ.get("PHISHGUARD_REAL_REDIS_URL", "").strip()
    if not candidate:
        return None
    try:
        import redis  # type: ignore

        client = redis.Redis.from_url(candidate, decode_responses=True, socket_connect_timeout=1)
        client.ping()
        return candidate
    except Exception:
        return None


@pytest.mark.integration
def test_real_redis_multiprocess_sharing_and_ttl():
    redis_url = _resolve_live_redis_url()
    if not redis_url:
        pytest.skip("NOT RUN / ENVIRONMENT UNAVAILABLE: Live Redis server not configured or unreachable.")

    writer_code = (
        "import sys; sys.path.insert(0, r'" + str(BACKEND_DIR) + "'); "
        "from services.threat_cache import ThreatCache; "
        f"c = ThreatCache(redis_url={redis_url!r}); "
        "assert c.is_shared; "
        "c.set('multiproc-phish.invalid', verdict='malicious', source='int_test', reason='cross_proc', ttl_seconds=3)"
    )
    reader_code = (
        "import sys; sys.path.insert(0, r'" + str(BACKEND_DIR) + "'); "
        "from services.threat_cache import ThreatCache; "
        f"c = ThreatCache(redis_url={redis_url!r}); "
        "assert c.is_shared; "
        "hit = c.lookup('https://multiproc-phish.invalid/login'); "
        "assert hit is not None and hit.verdict == 'malicious'"
    )

    subprocess.run([sys.executable, "-c", writer_code], check=True)
    subprocess.run([sys.executable, "-c", reader_code], check=True)

    # Verify TTL expiration across processes
    time.sleep(3.5)
    expired_code = (
        "import sys; sys.path.insert(0, r'" + str(BACKEND_DIR) + "'); "
        "from services.threat_cache import ThreatCache; "
        f"c = ThreatCache(redis_url={redis_url!r}); "
        "assert c.lookup('https://multiproc-phish.invalid/login') is None"
    )
    subprocess.run([sys.executable, "-c", expired_code], check=True)
