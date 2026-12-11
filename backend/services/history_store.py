"""
PhishGuard AI — SQLite Scan History Store
==========================================

Privacy-conscious, parameterised SQLite storage for scan history.
Respects ``SCAN_HISTORY_ENABLED`` and supports user-initiated deletion.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from api.schemas import ScanHistoryEntry


class HistoryStore:
    """SQLite-backed storage for user scan history."""

    def __init__(self, db_path: str | Path, enabled: bool = True) -> None:
        self.db_path = Path(db_path)
        self.enabled = enabled
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_history (
                    request_id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason_codes TEXT NOT NULL,
                    model_version TEXT NOT NULL,
                    checked_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    request_id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    investigated_at TEXT NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def record(self, entry: ScanHistoryEntry) -> bool:
        """Persist a scan entry if history recording is enabled."""
        if not self.enabled:
            return False
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scan_history
                (request_id, url, classification, decision, reason_codes, model_version, checked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.request_id,
                    entry.url,
                    entry.classification,
                    entry.decision,
                    json.dumps(entry.reason_codes),
                    entry.model_version,
                    entry.checked_at,
                ),
            )
            conn.commit()
        return True

    def list_entries(self, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """Return paginated scan history ordered newest-first."""
        safe_limit = max(1, min(limit, 200))
        safe_offset = max(0, offset)
        with self._connect() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM scan_history").fetchone()
            total = int(total_row["cnt"]) if total_row else 0
            rows = conn.execute(
                """
                SELECT request_id, url, classification, decision, reason_codes, model_version, checked_at
                FROM scan_history
                ORDER BY checked_at DESC
                LIMIT ? OFFSET ?
                """,
                (safe_limit, safe_offset),
            ).fetchall()

        entries = [
            ScanHistoryEntry(
                request_id=r["request_id"],
                url=r["url"],
                classification=r["classification"],
                decision=r["decision"],
                reason_codes=json.loads(r["reason_codes"]),
                model_version=r["model_version"],
                checked_at=r["checked_at"],
            ).to_dict()
            for r in rows
        ]
        return {
            "entries": entries,
            "total": total,
            "limit": safe_limit,
            "offset": safe_offset,
        }

    def clear(self) -> int:
        """Delete all scan history and investigation entries and return count deleted."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scan_history")
            conn.execute("DELETE FROM investigations")
            conn.commit()
            return int(cur.rowcount)

    def save_investigation(self, report_dict: dict[str, Any]) -> bool:
        """Persist a Threat Intelligence investigation report if enabled."""
        if not self.enabled:
            return False
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO investigations
                (request_id, url, domain, investigated_at, report_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    report_dict["request_id"],
                    report_dict["url"],
                    report_dict.get("domain", ""),
                    report_dict["investigated_at"],
                    json.dumps(report_dict),
                ),
            )
            conn.commit()
        return True

    def get_investigation(self, request_id: str) -> dict[str, Any] | None:
        """Fetch a persisted investigation report by request_id."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM investigations WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            return None
        return json.loads(row["report_json"])
