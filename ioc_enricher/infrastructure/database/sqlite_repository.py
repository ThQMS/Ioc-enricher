"""SQLite-backed implementation of :class:`EnrichmentRepositoryInterface`.

SQLite access is synchronous; the methods are exposed as ``async`` to satisfy
the repository port. The queries are local and fast, so they run inline rather
than on a thread pool.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from typing import Any

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult
from ioc_enricher.domain.repositories.enrichment_repository import (
    EnrichmentRepositoryInterface,
)
from ioc_enricher.domain.value_objects.ioc_type import IocType
from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.risk_score import RiskScore
from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.database.connection import Database


class SqliteEnrichmentRepository(EnrichmentRepositoryInterface):
    """Stores and retrieves enrichment results in SQLite."""

    def __init__(self, database: Database) -> None:
        self._db = database

    async def save(self, result: EnrichmentResult) -> str:
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO enrichments
                    (id, ioc_value, ioc_type, risk_score, classification, from_cache, queried_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.id,
                    result.ioc.normalized,
                    result.ioc.ioc_type.value,
                    result.risk_score.value,
                    result.risk_score.classification,
                    int(result.from_cache),
                    result.queried_at.isoformat(),
                ),
            )
            conn.executemany(
                """
                INSERT INTO source_results
                    (enrichment_id, source_name, success, raw_score, error, cached,
                     queried_at, data_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        result.id,
                        s.source_name,
                        int(s.success),
                        s.raw_score,
                        s.error,
                        int(s.cached),
                        s.queried_at.isoformat(),
                        json.dumps(s.data),
                    )
                    for s in result.source_results
                ],
            )
        return result.id

    async def find_all(
        self,
        *,
        limit: int = 50,
        ioc_type: str | None = None,
        min_risk_score: int | None = None,
        since: datetime | None = None,
    ) -> list[EnrichmentResult]:
        clauses: list[str] = []
        params: list[Any] = []
        if ioc_type is not None:
            clauses.append("ioc_type = ?")
            params.append(ioc_type)
        if min_risk_score is not None:
            clauses.append("risk_score >= ?")
            params.append(min_risk_score)
        if since is not None:
            clauses.append("queried_at >= ?")
            params.append(since.isoformat())

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        conn = self._db.connect()
        rows = conn.execute(
            f"SELECT * FROM enrichments {where} ORDER BY queried_at DESC LIMIT ?",  # noqa: S608
            params,
        ).fetchall()
        return [self._hydrate(conn, row) for row in rows]

    # --- helpers ---------------------------------------------------------------

    def _hydrate(self, conn: sqlite3.Connection, row: sqlite3.Row) -> EnrichmentResult:
        source_rows = conn.execute(
            "SELECT * FROM source_results WHERE enrichment_id = ?",
            (row["id"],),
        ).fetchall()
        sources = [self._hydrate_source(sr) for sr in source_rows]
        ioc = IocValue(
            raw=row["ioc_value"],
            normalized=row["ioc_value"],
            ioc_type=IocType(row["ioc_type"]),
        )
        return EnrichmentResult(
            id=row["id"],
            ioc=ioc,
            risk_score=RiskScore(value=int(row["risk_score"])),
            source_results=sources,
            queried_at=datetime.fromisoformat(row["queried_at"]),
            from_cache=bool(row["from_cache"]),
            error_sources=[s.source_name for s in sources if not s.success],
        )

    @staticmethod
    def _hydrate_source(row: sqlite3.Row) -> SourceResult:
        raw_score = row["raw_score"]
        return SourceResult(
            source_name=row["source_name"],
            success=bool(row["success"]),
            raw_score=int(raw_score) if raw_score is not None else None,
            data=json.loads(row["data_json"]),
            error=row["error"],
            cached=bool(row["cached"]),
            queried_at=datetime.fromisoformat(row["queried_at"]),
        )
