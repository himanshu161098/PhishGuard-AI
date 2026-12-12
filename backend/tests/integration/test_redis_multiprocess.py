"""
Optional Real Redis Multi-Process Integration Test (REV-10A-02)
================================================================

Requires a live Redis server. Set ``PHISHGUARD_REAL_REDIS_URL`` (for example,
``rediss://:<password>@127.0.0.1:6379/15`` or ``redis://127.0.0.1:6379/15``).
For ``rediss://`` endpoints using a private/custom CA, also set
``REDIS_SSL_CA_CERTS`` (for example, ``/certs/redis-ca.crt``).

``PHISHGUARD_REAL_REDIS_URL`` is dedicated strictly to integration tests so tests
can run against an isolated database (e.g. ``/15``) without altering runtime
``THREAT_CACHE_REDIS_URL`` or ``RATE_LIMIT_STORAGE_URI`` values.

If no live Redis server is reachable, this suite skips honestly as
ENVIRONMENT UNAVAILABLE (never faked with FakeRedis).

Run manually when Redis is available:
    cd backend
    $env:PHISHGUARD_REAL_REDIS_URL = "rediss://:<password>@127.0.0.1:6379/15"
    $env:REDIS_SSL_CA_CERTS = "/certs/redis-ca.crt"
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
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config.settings import build_redis_tls_kwargs, validate_redis_ca_cert_file  # noqa: E402


def _resolve_live_redis_config() -> tuple[str, str] | None:
    candidate = os.environ.get("PHISHGUARD_REAL_REDIS_URL", "").strip()
    if not candidate:
        return None
    ca_certs = os.environ.get("REDIS_SSL_CA_CERTS", "").strip()
    if candidate.lower().startswith("rediss://") and ca_certs:
        validate_redis_ca_cert_file(ca_certs)
    tls_kwargs = build_redis_tls_kwargs(candidate, ca_certs)
    try:
        import redis  # type: ignore

        client = redis.Redis.from_url(
            candidate,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
            **tls_kwargs,
        )
        client.ping()
        return candidate, ca_certs
    except Exception:
        return None


@pytest.mark.integration
def test_real_redis_multiprocess_sharing_and_ttl():
    resolved = _resolve_live_redis_config()
    if not resolved:
        pytest.skip("NOT RUN / ENVIRONMENT UNAVAILABLE: Live Redis server not configured or unreachable.")

    redis_url, ca_certs = resolved

    writer_code = (
        "import sys; sys.path.insert(0, r'" + str(BACKEND_DIR) + "'); "
        "from services.threat_cache import ThreatCache; "
        f"c = ThreatCache(redis_url={redis_url!r}, ssl_ca_certs={ca_certs!r}); "
        "assert c.is_shared; "
        "c.set('multiproc-phish.invalid', verdict='malicious', source='int_test', reason='cross_proc', ttl_seconds=3)"
    )
    reader_code = (
        "import sys; sys.path.insert(0, r'" + str(BACKEND_DIR) + "'); "
        "from services.threat_cache import ThreatCache; "
        f"c = ThreatCache(redis_url={redis_url!r}, ssl_ca_certs={ca_certs!r}); "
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
        f"c = ThreatCache(redis_url={redis_url!r}, ssl_ca_certs={ca_certs!r}); "
        "assert c.lookup('https://multiproc-phish.invalid/login') is None"
    )
    subprocess.run([sys.executable, "-c", expired_code], check=True)
