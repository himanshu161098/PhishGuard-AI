"""
Tests for Phase 10A AUD-API-01:
- ThreatCache local development mode
- Multi-worker shared Redis cache behavior
- Safe fallback and honest is_shared=False when Redis is unavailable or fails
"""

from __future__ import annotations

import time
import pytest

from services.threat_cache import ThreatCache


class FakeRedis:
    """Minimal in-memory Redis stand-in shared across multiple ThreatCache instances."""

    def __init__(self, fail_ping: bool = False, fail_ops: bool = False) -> None:
        self._store: dict[str, tuple[str, float | None]] = {}
        self.fail_ping = fail_ping
        self.fail_ops = fail_ops

    def ping(self) -> bool:
        if self.fail_ping:
            raise ConnectionError("Simulated Redis ping failure")
        return True

    def set(self, key: str, value: str, ex: int | None = None) -> bool:
        if self.fail_ops:
            raise ConnectionError("Simulated Redis write failure")
        exp = time.time() + ex if ex is not None else None
        self._store[key] = (value, exp)
        return True

    def get(self, key: str) -> str | None:
        if self.fail_ops:
            raise ConnectionError("Simulated Redis read failure")
        item = self._store.get(key)
        if item is None:
            return None
        val, exp = item
        if exp is not None and exp <= time.time():
            del self._store[key]
            return None
        return val

    def scan_iter(self, match: str = "*"):
        if self.fail_ops:
            raise ConnectionError("Simulated Redis scan failure")
        prefix = match.rstrip("*")
        return [k for k in list(self._store.keys()) if k.startswith(prefix)]

    def delete(self, *keys: str) -> int:
        if self.fail_ops:
            raise ConnectionError("Simulated Redis delete failure")
        removed = 0
        for k in keys:
            if k in self._store:
                del self._store[k]
                removed += 1
        return removed


class TestThreatCacheModes:
    def test_local_memory_mode_preserves_dev_behavior(self):
        cache = ThreatCache()
        assert cache.cache_mode == "memory"
        assert cache.is_shared is False

        cache.set("evil-local.invalid", verdict="malicious", source="test", reason="blocked")
        hit = cache.lookup("https://evil-local.invalid/login")
        assert hit is not None
        assert hit.verdict == "malicious"

    def test_multi_worker_shared_redis_cache_and_dnr_sync(self):
        shared_redis = FakeRedis()
        worker1 = ThreatCache(redis_client=shared_redis)
        worker2 = ThreatCache(redis_client=shared_redis)

        assert worker1.cache_mode == "redis"
        assert worker1.is_shared is True
        assert worker2.is_shared is True

        worker1.set("shared-phish.invalid", verdict="malicious", source="ti_feed", reason="Confirmed phishing")
        hit = worker2.lookup("https://shared-phish.invalid/signin")
        assert hit is not None
        assert hit.verdict == "malicious"
        assert hit.source == "ti_feed"

        rules = worker2.list_malicious_entries()
        assert len(rules) == 1
        assert rules[0].key == "shared-phish.invalid"

        assert worker2.clear() == 1
        assert worker1.lookup("https://shared-phish.invalid/signin") is None

    def test_redis_unavailable_at_startup_never_claims_shared_or_safe(self):
        down_redis = FakeRedis(fail_ping=True)
        cache = ThreatCache(redis_client=down_redis)

        assert cache.cache_mode == "memory_fallback"
        assert cache.is_shared is False
        assert cache.lookup("https://unknown-site.invalid") is None

    def test_redis_runtime_failure_degrades_safely_to_local_fallback(self):
        flaky_redis = FakeRedis()
        cache = ThreatCache(redis_client=flaky_redis)
        assert cache.is_shared is True

        flaky_redis.fail_ops = True
        cache.set("fallback-phish.invalid", verdict="malicious", source="local", reason="Degraded write")

        assert cache.is_shared is False
        assert cache.cache_mode == "memory_fallback"
        hit = cache.lookup("https://fallback-phish.invalid/auth")
        assert hit is not None
        assert hit.verdict == "malicious"

    def test_health_endpoint_reports_accurate_cache_mode_and_no_credentials(self, tmp_path):
        from app import create_app

        app = create_app(
            {
                "TESTING": True,
                "THREAT_CACHE_REDIS_URL": "redis://:super-secret-redis-pass@127.0.0.1:6399/0",
                "HISTORY_DB_PATH": str(tmp_path / "health_cache.db"),
            }
        )
        # Force unreachable Redis fallback for deterministic health check
        app.extensions["threat_cache"] = ThreatCache(
            redis_url="redis://:super-secret-redis-pass@127.0.0.1:6399/0"
        )
        client = app.test_client()
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["cache_mode"] == "memory_fallback"
        assert data["is_shared"] is False
        assert data["status"] == "degraded"
        assert data["ti_providers"]["local_threat_cache"] == "memory_fallback"
        assert "super-secret-redis-pass" not in resp.get_data(as_text=True)
