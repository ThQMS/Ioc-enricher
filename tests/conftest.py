"""Shared pytest fixtures."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.domain.value_objects.ioc_type import IocType
from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.cache.sqlite_cache import SqliteCache
from ioc_enricher.infrastructure.database.connection import Database
from ioc_enricher.infrastructure.database.sqlite_repository import SqliteEnrichmentRepository
from ioc_enricher.infrastructure.http import RateLimitedClient
from ioc_enricher.infrastructure.sources.base import BaseSource


@pytest.fixture
def memory_db() -> Iterator[Database]:
    """An in-memory SQLite database with migrations applied."""
    db = Database(":memory:")
    db.connect()
    yield db
    db.close()


@pytest.fixture
def repository(memory_db: Database) -> SqliteEnrichmentRepository:
    return SqliteEnrichmentRepository(memory_db)


@pytest.fixture
def cache(memory_db: Database) -> SqliteCache:
    return SqliteCache(memory_db, default_ttl=3600)


@pytest.fixture
def ip_ioc() -> IocValue:
    return IocDetector().detect("8.8.8.8")


@pytest.fixture
def domain_ioc() -> IocValue:
    return IocDetector().detect("example.com")


def make_source_result(
    source_name: str = "demo",
    raw_score: int | None = 70,
    success: bool = True,
    error: str | None = None,
) -> SourceResult:
    """Helper to build a SourceResult in tests."""
    return SourceResult(
        source_name=source_name,
        success=success,
        raw_score=raw_score,
        data={"summary": "test"},
        error=error,
    )


class FakeSource(BaseSource):
    """A source that returns a fixed score and counts how often it's queried."""

    name = "virustotal"  # a weighted source, so the score passes through
    supported_types = [IocType.IPV4.value]

    def __init__(self, score: int = 80) -> None:
        super().__init__(RateLimitedClient(requests=1000, window_seconds=1))
        self._score = score
        self.calls = 0

    async def enrich(self, ioc: IocValue) -> SourceResult:
        if not self.supports(ioc):
            return self._error_result(f"unsupported type: {ioc.ioc_type.value}")
        self.calls += 1
        return SourceResult(
            source_name=self.name,
            success=True,
            raw_score=self._score,
            data={"summary": "fake"},
        )
