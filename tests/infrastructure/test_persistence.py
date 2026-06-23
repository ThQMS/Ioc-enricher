"""Tests for the SQLite repository, cache, and migrations."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult
from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.risk_score import RiskScore
from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.cache.sqlite_cache import SqliteCache
from ioc_enricher.infrastructure.database.connection import Database
from ioc_enricher.infrastructure.database.migrations import schema_version
from ioc_enricher.infrastructure.database.sqlite_repository import SqliteEnrichmentRepository

from tests.conftest import make_source_result


def _result(value: str = "8.8.8.8", score: int = 70) -> EnrichmentResult:
    return EnrichmentResult(
        id=uuid4().hex,
        ioc=IocDetector().detect(value),
        risk_score=RiskScore(value=score),
        source_results=[make_source_result(source_name="virustotal", raw_score=score)],
        queried_at=datetime.now(UTC),
    )


def test_migrations_set_schema_version(memory_db: Database) -> None:
    assert schema_version(memory_db.connect()) == 1


async def test_save_returns_id(repository: SqliteEnrichmentRepository) -> None:
    result = _result()
    assert await repository.save(result) == result.id


async def test_find_all_newest_first(repository: SqliteEnrichmentRepository) -> None:
    await repository.save(_result(score=10))
    time.sleep(0.01)
    await repository.save(_result(score=50))
    results = await repository.find_all()
    assert [r.risk_score.value for r in results] == [50, 10]
    assert isinstance(results[0].ioc, IocValue)


async def test_find_all_filters_by_type(repository: SqliteEnrichmentRepository) -> None:
    await repository.save(_result("8.8.8.8"))
    await repository.save(_result("example.com"))
    results = await repository.find_all(ioc_type="ipv4")
    assert {r.ioc.ioc_type.value for r in results} == {"ipv4"}


async def test_find_all_filters_by_min_score(repository: SqliteEnrichmentRepository) -> None:
    await repository.save(_result(score=10))
    await repository.save(_result(score=80))
    results = await repository.find_all(min_risk_score=50)
    assert [r.risk_score.value for r in results] == [80]


async def test_find_all_filters_by_since(repository: SqliteEnrichmentRepository) -> None:
    await repository.save(_result())
    assert await repository.find_all(since=datetime.now(UTC) + timedelta(hours=1)) == []
    recent = await repository.find_all(since=datetime.now(UTC) - timedelta(hours=1))
    assert len(recent) == 1


async def test_find_all_respects_limit(repository: SqliteEnrichmentRepository) -> None:
    for _ in range(3):
        await repository.save(_result())
    assert len(await repository.find_all(limit=2)) == 2


def test_cache_round_trip(cache: SqliteCache, ip_ioc: IocValue) -> None:
    result = make_source_result(source_name="abuseipdb", raw_score=40)
    cache.set(ip_ioc.normalized, "abuseipdb", result)
    cached = cache.get(ip_ioc.normalized, "abuseipdb")
    assert cached is not None
    assert cached.cached is True
    assert cached.raw_score == 40


def test_cache_respects_expiry(memory_db: Database, ip_ioc: IocValue) -> None:
    cache = SqliteCache(memory_db, default_ttl=0, source_ttls={"abuseipdb": 0})
    cache.set(ip_ioc.normalized, "abuseipdb", make_source_result(source_name="abuseipdb"))
    # TTL 0 -> expires_at == created_at, so it's already stale.
    time.sleep(0.01)
    assert cache.get(ip_ioc.normalized, "abuseipdb") is None


def test_cache_skips_failed_results(cache: SqliteCache, ip_ioc: IocValue) -> None:
    cache.set(ip_ioc.normalized, "shodan", SourceResult.failed("shodan", "boom"))
    assert cache.get(ip_ioc.normalized, "shodan") is None


def test_cache_invalidate_removes_all_sources(cache: SqliteCache, ip_ioc: IocValue) -> None:
    cache.set(ip_ioc.normalized, "abuseipdb", make_source_result(source_name="abuseipdb"))
    cache.set(ip_ioc.normalized, "ipinfo", make_source_result(source_name="ipinfo", raw_score=None))
    cache.invalidate(ip_ioc.normalized)
    assert cache.get(ip_ioc.normalized, "abuseipdb") is None
    assert cache.get(ip_ioc.normalized, "ipinfo") is None
