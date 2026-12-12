"""
PhishGuard AI — Local & Shared Known-Threat Cache
==================================================

Thread-safe TTL cache for known malicious or allowlisted domains/URLs,
checked before Threat Intelligence and ML inference.

- Local development: uses an in-memory dictionary (`cache_mode="memory"`, `is_shared=False`).
- Production multi-worker: supports Redis (`cache_mode="redis"`, `is_shared=True`)
  when configured via ``THREAT_CACHE_REDIS_URL``.
- Safe degradation: if Redis is unreachable or errors at runtime, logs a warning
  and falls back to local in-memory caching (`cache_mode="memory_fallback"`,
  `is_shared=False`) without silently claiming shared cache state or returning Safe.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import logging
import threading
import time
from typing import Any, Optional
from urllib.parse import urlparse

from config.settings import build_redis_tls_kwargs, validate_redis_ca_cert_file


KEY_PREFIX = "pg:tc:"


@dataclass
class ThreatCacheEntry:
    """Cached verdict for a domain or exact URL."""

    key: str
    verdict: str          # "malicious" | "safe"
    source: str           # e.g. "local_blocklist", "user_allowlist"
    reason: str
    expires_at: float


class ThreatCache:
    """Thread-safe TTL cache supporting in-memory and optional Redis storage."""

    def __init__(
        self,
        default_ttl_seconds: int = 3600,
        redis_url: Optional[str] = None,
        redis_client: Any = None,
        explicit_memory_fallback: bool = False,
        ssl_ca_certs: Optional[str] = None,
    ) -> None:
        self._default_ttl = default_ttl_seconds
        self._entries: dict[str, ThreatCacheEntry] = {}
        self._lock = threading.Lock()
        self._redis: Any = None
        self._redis_configured = bool(redis_client is not None or (redis_url and redis_url.strip()))
        self._redis_degraded = False
        self._explicit_memory_fallback = bool(explicit_memory_fallback)
        self._ssl_ca_certs = (ssl_ca_certs or "").strip()
        self._redis_connect_kwargs: dict[str, Any] = {}

        if redis_client is not None:
            try:
                redis_client.ping()
                self._redis = redis_client
            except Exception as exc:
                logging.warning("ThreatCache Redis client unavailable (%s); using local fallback.", type(exc).__name__)
                self._redis_degraded = True
        elif redis_url and redis_url.strip().startswith(("redis://", "rediss://")):
            cleaned_url = redis_url.strip()
            try:
                validated_ca = (
                    validate_redis_ca_cert_file(self._ssl_ca_certs)
                    if cleaned_url.lower().startswith("rediss://") and self._ssl_ca_certs
                    else ""
                )
                tls_kwargs = build_redis_tls_kwargs(cleaned_url, validated_ca)
                connect_kwargs: dict[str, Any] = {
                    "decode_responses": True,
                    "socket_connect_timeout": 2,
                    "socket_timeout": 2,
                    **tls_kwargs,
                }
                self._redis_connect_kwargs = dict(connect_kwargs)

                import redis  # type: ignore

                client = redis.Redis.from_url(cleaned_url, **connect_kwargs)
                client.ping()
                self._redis = client
            except Exception as exc:
                logging.warning("ThreatCache Redis unavailable (%s); using local fallback.", type(exc).__name__)
                self._redis_degraded = True

    @property
    def is_shared(self) -> bool:
        """True only when a live Redis backend is actively connected."""
        return self._redis is not None and not self._redis_degraded

    @property
    def cache_mode(self) -> str:
        """Return 'redis', 'memory_fallback', or 'memory'."""
        if self.is_shared:
            return "redis"
        if self._redis_configured or self._redis_degraded or self._explicit_memory_fallback:
            return "memory_fallback"
        return "memory"

    @staticmethod
    def _extract_host(url_or_host: str) -> str:
        if "://" in url_or_host:
            return (urlparse(url_or_host).hostname or "").lower()
        return url_or_host.strip().lower()

    def _mark_redis_degraded(self, exc: Exception) -> None:
        if not self._redis_degraded:
            logging.warning("ThreatCache Redis operation failed (%s); degrading to local memory.", type(exc).__name__)
        self._redis_degraded = True

    def set(
        self,
        url_or_host: str,
        verdict: str,
        source: str = "local_cache",
        reason: str = "",
        ttl_seconds: Optional[int] = None,
    ) -> None:
        """Store a cache entry keyed by normalised URL and/or hostname."""
        raw_ttl = ttl_seconds if ttl_seconds is not None else self._default_ttl
        expires = time.time() + raw_ttl
        key = url_or_host.strip().lower()
        entry = ThreatCacheEntry(
            key=key,
            verdict=verdict,
            source=source,
            reason=reason,
            expires_at=expires,
        )

        if self._redis is not None:
            try:
                if raw_ttl > 0:
                    self._redis.set(f"{KEY_PREFIX}{key}", json.dumps(asdict(entry)), ex=max(1, int(raw_ttl)))
                else:
                    self._redis.delete(f"{KEY_PREFIX}{key}")
                self._redis_degraded = False
            except Exception as exc:
                self._mark_redis_degraded(exc)

        with self._lock:
            self._entries[key] = entry

    def lookup(self, normalized_url: str) -> Optional[ThreatCacheEntry]:
        """Look up exact URL first, then hostname in the cache."""
        now = time.time()
        url_key = normalized_url.strip().lower()
        host_key = self._extract_host(url_key)

        if self._redis is not None:
            try:
                for k in (url_key, host_key):
                    if not k:
                        continue
                    raw = self._redis.get(f"{KEY_PREFIX}{k}")
                    if raw:
                        data = json.loads(raw)
                        entry = ThreatCacheEntry(**data)
                        if entry.expires_at > now:
                            self._redis_degraded = False
                            return entry
                self._redis_degraded = False
                return None
            except Exception as exc:
                self._mark_redis_degraded(exc)

        with self._lock:
            for k in (url_key, host_key):
                if not k:
                    continue
                entry = self._entries.get(k)
                if entry is not None:
                    if entry.expires_at > now:
                        return entry
                    del self._entries[k]
        return None

    def clear(self) -> int:
        """Remove all cached entries and return count cleared."""
        cleared = 0
        if self._redis is not None:
            try:
                keys = list(self._redis.scan_iter(match=f"{KEY_PREFIX}*"))
                if keys:
                    cleared = int(self._redis.delete(*keys))
                self._redis_degraded = False
            except Exception as exc:
                self._mark_redis_degraded(exc)

        with self._lock:
            local_count = len(self._entries)
            self._entries.clear()
            return cleared if cleared else local_count

    def size(self) -> int:
        """Return number of active (non-expired) entries."""
        now = time.time()
        if self._redis is not None:
            try:
                count = 0
                for full_key in self._redis.scan_iter(match=f"{KEY_PREFIX}*"):
                    raw = self._redis.get(full_key)
                    if not raw:
                        continue
                    entry = ThreatCacheEntry(**json.loads(raw))
                    if entry.expires_at > now:
                        count += 1
                self._redis_degraded = False
                return count
            except Exception as exc:
                self._mark_redis_degraded(exc)

        with self._lock:
            expired = [k for k, v in self._entries.items() if v.expires_at <= now]
            for k in expired:
                del self._entries[k]
            return len(self._entries)

    def list_malicious_entries(self, limit: int = 100) -> list[ThreatCacheEntry]:
        """Return active (non-expired) malicious entries for DNR rule sync."""
        now = time.time()
        cap = max(1, min(limit, 500))

        if self._redis is not None:
            try:
                malicious: list[ThreatCacheEntry] = []
                for full_key in self._redis.scan_iter(match=f"{KEY_PREFIX}*"):
                    raw = self._redis.get(full_key)
                    if not raw:
                        continue
                    entry = ThreatCacheEntry(**json.loads(raw))
                    if entry.expires_at > now and entry.verdict == "malicious":
                        malicious.append(entry)
                        if len(malicious) >= cap:
                            break
                self._redis_degraded = False
                return malicious
            except Exception as exc:
                self._mark_redis_degraded(exc)

        with self._lock:
            expired = [k for k, v in self._entries.items() if v.expires_at <= now]
            for k in expired:
                del self._entries[k]
            malicious = [e for e in self._entries.values() if e.verdict == "malicious"]
            return malicious[:cap]
