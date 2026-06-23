"""Tests for the batch and history use cases."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from ioc_enricher.application.use_cases import (
    BatchEnrichCommand,
    BatchEnrichUseCase,
    EnrichIocUseCase,
    GetHistoryQuery,
    GetHistoryUseCase,
)
from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult
from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.domain.services.risk_scorer import RiskScorer
from ioc_enricher.domain.value_objects.risk_score import RiskScore
from ioc_enricher.infrastructure.cache.sqlite_cache import SqliteCache
from ioc_enricher.infrastructure.database.sqlite_repository import SqliteEnrichmentRepository

from tests.conftest import FakeSource


def _enrich_use_case(
    source: FakeSource, cache: SqliteCache, repository: SqliteEnrichmentRepository
) -> EnrichIocUseCase:
    return EnrichIocUseCase(
        detector=IocDetector(),
        scorer=RiskScorer(),
        sources=[source],
        cache=cache,
        repository=repository,
    )


async def test_batch_enrich_runs_all_values(
    cache: SqliteCache, repository: SqliteEnrichmentRepository
) -> None:
    source = FakeSource()
    batch = BatchEnrichUseCase(_enrich_use_case(source, cache, repository))

    results = await batch.execute(
        BatchEnrichCommand(raw_values=["8.8.8.8", "1.1.1.1", "not-an-ioc"], max_concurrent=3)
    )
    await source.aclose()

    assert len(results) == 3
    assert results[2].warnings  # the invalid value produced warnings


async def test_get_history_use_case(repository: SqliteEnrichmentRepository) -> None:
    await repository.save(
        EnrichmentResult(
            id=uuid4().hex,
            ioc=IocDetector().detect("8.8.8.8"),
            risk_score=RiskScore(value=10),
            source_results=[],
            queried_at=datetime.now(UTC),
        )
    )
    history = await GetHistoryUseCase(repository).execute(GetHistoryQuery(limit=10))
    assert len(history) == 1


async def test_get_history_filters_by_min_score(
    repository: SqliteEnrichmentRepository,
) -> None:
    for score in (10, 90):
        await repository.save(
            EnrichmentResult(
                id=uuid4().hex,
                ioc=IocDetector().detect("8.8.8.8"),
                risk_score=RiskScore(value=score),
                source_results=[],
                queried_at=datetime.now(UTC),
            )
        )
    high = await GetHistoryUseCase(repository).execute(GetHistoryQuery(min_risk_score=50))
    assert [r.risk_score.value for r in high] == [90]
