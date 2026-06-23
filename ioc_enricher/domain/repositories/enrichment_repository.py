"""Abstract persistence port for enrichment results / history."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult


class EnrichmentRepositoryInterface(ABC):
    """Persists enrichment results and serves filtered history lookups.

    Implementations live in the infrastructure layer (e.g. SQLite). The domain
    depends only on this interface, never on a concrete database. The interface
    is asynchronous so implementations are free to use async drivers.
    """

    @abstractmethod
    async def save(self, result: EnrichmentResult) -> str:
        """Persist a result and return its id."""

    @abstractmethod
    async def find_all(
        self,
        *,
        limit: int = 50,
        ioc_type: str | None = None,
        min_risk_score: int | None = None,
        since: datetime | None = None,
    ) -> list[EnrichmentResult]:
        """Return stored results (newest first) matching the given filters.

        All filters are optional and combine with AND. ``since`` filters on
        ``queried_at``.
        """
