"""Tests for EnrichIocUseCase."""

from __future__ import annotations

from ioc_enricher.application.use_cases import EnrichIocCommand, EnrichIocUseCase
from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.domain.services.risk_scorer import RiskScorer
from ioc_enricher.domain.value_objects.ioc_type import IocType
from ioc_enricher.infrastructure.cache.sqlite_cache import SqliteCache
from ioc_enricher.infrastructure.database.sqlite_repository import SqliteEnrichmentRepository

from tests.conftest import FakeSource, make_source_result


def _use_case(
    source: FakeSource, cache: SqliteCache, repository: SqliteEnrichmentRepository
) -> EnrichIocUseCase:
    return EnrichIocUseCase(
        detector=IocDetector(),
        scorer=RiskScorer(),
        sources=[source],
        cache=cache,
        repository=repository,
    )


async def test_returns_cached_result_when_available(
    cache: SqliteCache, repository: SqliteEnrichmentRepository
) -> None:
    cache.set("8.8.8.8", "virustotal", make_source_result(source_name="virustotal", raw_score=55))
    source = FakeSource()
    use_case = _use_case(source, cache, repository)

    enriched = await use_case.execute(EnrichIocCommand(raw_value="8.8.8.8"))
    await source.aclose()

    assert source.calls == 0  # served entirely from cache
    assert enriched.result.source_results[0].cached is True
    assert enriched.result.risk_score.value == 55


async def test_queries_source_when_cache_miss(
    cache: SqliteCache, repository: SqliteEnrichmentRepository
) -> None:
    source = FakeSource()
    use_case = _use_case(source, cache, repository)

    enriched = await use_case.execute(EnrichIocCommand(raw_value="8.8.8.8"))
    await source.aclose()

    assert source.calls == 1
    assert enriched.result.source_results[0].cached is False


async def test_force_refresh_bypasses_cache(
    cache: SqliteCache, repository: SqliteEnrichmentRepository
) -> None:
    source = FakeSource()
    use_case = _use_case(source, cache, repository)

    await use_case.execute(EnrichIocCommand(raw_value="8.8.8.8"))
    await use_case.execute(EnrichIocCommand(raw_value="8.8.8.8", force_refresh=True))
    await source.aclose()

    assert source.calls == 2


async def test_handles_unknown_ioc_type_with_warning(
    cache: SqliteCache, repository: SqliteEnrichmentRepository
) -> None:
    source = FakeSource()
    use_case = _use_case(source, cache, repository)

    enriched = await use_case.execute(EnrichIocCommand(raw_value="not-an-ioc"))
    await source.aclose()

    assert enriched.warnings
    assert enriched.result.ioc.ioc_type == IocType.UNKNOWN
    assert source.calls == 0


async def test_persists_result_to_repository(
    cache: SqliteCache, repository: SqliteEnrichmentRepository
) -> None:
    source = FakeSource()
    use_case = _use_case(source, cache, repository)

    await use_case.execute(EnrichIocCommand(raw_value="8.8.8.8"))
    await source.aclose()

    stored = await repository.find_all(limit=10)
    assert any(r.ioc.normalized == "8.8.8.8" for r in stored)
