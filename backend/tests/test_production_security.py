"""
Tests for Phase 1–9 Post-Audit Security & Reliability Remediations:
- Production secret and rate-limit fail-fast validation
- SQLite HistoryStore deterministic connection cleanup (zero ResourceWarnings)
"""

from __future__ import annotations

import warnings
import pytest

from api.schemas import ScanHistoryEntry
from app import create_app
from services.history_store import HistoryStore


class TestProductionConfigValidation:
    def test_production_rejects_placeholder_or_weak_secrets(self, tmp_path):
        with pytest.raises(RuntimeError, match="SECRET_KEY"):
            create_app(
                {
                    "TESTING": True,
                    "FLASK_ENV": "production",
                    "SECRET_KEY": "change-me-to-a-random-secret",
                    "API_AUTH_TOKEN": "a" * 32,
                    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                    "HISTORY_DB_PATH": str(tmp_path / "prod1.db"),
                }
            )

        with pytest.raises(RuntimeError, match="API_AUTH_TOKEN"):
            create_app(
                {
                    "TESTING": True,
                    "FLASK_ENV": "production",
                    "SECRET_KEY": "b" * 32,
                    "API_AUTH_TOKEN": "short",
                    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                    "HISTORY_DB_PATH": str(tmp_path / "prod2.db"),
                }
            )

    def test_production_requires_redis_unless_fallback_explicit(self, tmp_path):
        with pytest.raises(RuntimeError, match="RATE_LIMIT_STORAGE_URI"):
            create_app(
                {
                    "TESTING": True,
                    "FLASK_ENV": "production",
                    "SECRET_KEY": "strong-secret-key-at-least-32-chars",
                    "API_AUTH_TOKEN": "strong-api-token-at-least-32-chars",
                    "RATE_LIMIT_STORAGE_URI": "memory://",
                    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": False,
                    "HISTORY_DB_PATH": str(tmp_path / "prod3.db"),
                }
            )

    def test_production_requires_threat_cache_redis_unless_fallback_explicit(self, tmp_path):
        with pytest.raises(RuntimeError, match="THREAT_CACHE_REDIS_URL"):
            create_app(
                {
                    "TESTING": True,
                    "FLASK_ENV": "production",
                    "SECRET_KEY": "strong-secret-key-at-least-32-chars",
                    "API_AUTH_TOKEN": "strong-api-token-at-least-32-chars",
                    "RATE_LIMIT_STORAGE_URI": "memory://",
                    "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                    "THREAT_CACHE_REDIS_URL": "",
                    "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": False,
                    "HISTORY_DB_PATH": str(tmp_path / "prod3b.db"),
                }
            )

    def test_production_succeeds_with_strong_secrets_and_explicit_fallback(self, tmp_path):
        app = create_app(
            {
                "TESTING": True,
                "FLASK_ENV": "production",
                "SECRET_KEY": "strong-secret-key-at-least-32-chars",
                "API_AUTH_TOKEN": "strong-api-token-at-least-32-chars",
                "RATE_LIMIT_STORAGE_URI": "memory://",
                "RATE_LIMIT_ALLOW_MEMORY_FALLBACK": True,
                "THREAT_CACHE_REDIS_URL": "",
                "THREAT_CACHE_ALLOW_MEMORY_FALLBACK": True,
                "HISTORY_DB_PATH": str(tmp_path / "prod4.db"),
            }
        )
        assert app is not None


class TestHistoryStoreResourceCleanup:
    def test_sqlite_connections_closed_without_resource_warnings(self, tmp_path):
        db_file = tmp_path / "cleanup.db"
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            store = HistoryStore(db_path=db_file, enabled=True)
            store.record(
                ScanHistoryEntry(
                    request_id="req-cleanup-1",
                    url="https://example.com",
                    classification="safe",
                    decision="allow",
                    reason_codes=["model_low_risk"],
                    model_version="rf-9-live-v1",
                    checked_at="2026-12-10T01:40:00Z",
                )
            )
            data = store.list_entries(limit=10, offset=0)
            assert data["total"] == 1
            store.clear()

            # Force GC to ensure any leaked sqlite3.Connection would trigger ResourceWarning
            import gc
            gc.collect()

        resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        assert resource_warnings == []
