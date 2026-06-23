"""Retrieve previously stored enrichment results with optional filters."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult
from ioc_enricher.domain.repositories.enrichment_repository import (
    EnrichmentRepositoryInterface,
)


@dataclass
class GetHistoryQuery:
    limit: int = 50
    ioc_type: str | None = None
    min_risk_score: int | None = None
    since_hours: int | None = None


class GetHistoryUseCase:
    def __init__(self, repository: EnrichmentRepositoryInterface) -> None:
        self._repo = repository

    async def execute(self, query: GetHistoryQuery) -> list[EnrichmentResult]:
        since = (
            datetime.now(UTC) - timedelta(hours=query.since_hours) if query.since_hours else None
        )
        return await self._repo.find_all(
            limit=query.limit,
            ioc_type=query.ioc_type,
            min_risk_score=query.min_risk_score,
            since=since,
        )
