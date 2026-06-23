"""A SQLite-backed cache of per-source results with a per-source TTL.

Caching raw source results avoids hammering rate-limited APIs when the same
IOC is enriched repeatedly. Entries are keyed on ``(ioc_value, source_name)``,
so each source ages out independently.
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from typing import Any

from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.database.connection import Database

# Per-source TTLs (seconds).
DEFAULT_SOURCE_TTLS: dict[str, int] = {
    "virustotal": 3_600,  # 1h
    "abuseipdb": 21_600,  # 6h
    "shodan": 86_400,  # 24h
    "ipinfo": 43_200,  # 12h
}


class SqliteCache:
    """Stores and retrieves :class:`SourceResult` payloads with TTL expiry."""

    def __init__(
        self,
        database: Database,
        default_ttl: int = 3_600,
        source_ttls: dict[str, int] | None = None,
    ) -> None:
        self._db = database
        self._default_ttl = default_ttl
        self._source_ttls = source_ttls if source_ttls is not None else dict(DEFAULT_SOURCE_TTLS)

    def ttl_for(self, source_name: str) -> int:
        """Return the configured TTL for ``source_name`` (falls back to default)."""
        return self._source_ttls.get(source_name, self._default_ttl)

    def get(self, ioc_value: str, source_name: str) -> SourceResult | None:
        """Return a fresh cached result for ``(ioc_value, source_name)`` or ``None``."""
        conn = self._db.connect()
        row = conn.execute(
            "SELECT result_json, expires_at FROM ioc_cache WHERE ioc_value = ? AND source_name = ?",
            (ioc_value, source_name),
        ).fetchone()
        if row is None:
            return None
        if float(row["expires_at"]) < time.time():
            return None
        return self._deserialize(json.loads(row["result_json"]))

    def set(self, ioc_value: str, source_name: str, result: SourceResult) -> None:
        """Cache ``result``. Failed queries are not cached."""
        if not result.success:
            return
        now = time.time()
        expires_at = now + self.ttl_for(source_name)
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO ioc_cache (ioc_value, source_name, result_json, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ioc_value, source_name) DO UPDATE SET
                    result_json = excluded.result_json,
                    created_at = excluded.created_at,
                    expires_at = excluded.expires_at
                """,
                (ioc_value, source_name, json.dumps(self._serialize(result)), now, expires_at),
            )

    def invalidate(self, ioc_value: str) -> None:
        """Remove every cached source result for ``ioc_value``."""
        with self._db.transaction() as conn:
            conn.execute("DELETE FROM ioc_cache WHERE ioc_value = ?", (ioc_value,))

    def clear_all(self) -> int:
        """Remove every cached entry; return how many rows were deleted."""
        with self._db.transaction() as conn:
            cursor = conn.execute("DELETE FROM ioc_cache")
            return cursor.rowcount

    def purge_expired(self) -> int:
        """Delete expired rows; return how many were removed."""
        with self._db.transaction() as conn:
            cursor = conn.execute("DELETE FROM ioc_cache WHERE expires_at < ?", (time.time(),))
            return cursor.rowcount

    # --- (de)serialization -----------------------------------------------------

    @staticmethod
    def _serialize(result: SourceResult) -> dict[str, Any]:
        return {
            "source_name": result.source_name,
            "success": result.success,
            "raw_score": result.raw_score,
            "data": result.data,
            "error": result.error,
            "queried_at": result.queried_at.isoformat(),
        }

    @staticmethod
    def _deserialize(payload: dict[str, Any]) -> SourceResult:
        raw_score = payload.get("raw_score")
        return SourceResult(
            source_name=payload["source_name"],
            success=bool(payload["success"]),
            raw_score=int(raw_score) if raw_score is not None else None,
            data=payload.get("data", {}),
            error=payload.get("error"),
            cached=True,
            queried_at=datetime.fromisoformat(payload["queried_at"]),
        )
