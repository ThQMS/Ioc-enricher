"""Enrich a single IOC across all applicable sources."""

from __future__ import annotations

import asyncio
import dataclasses
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult
from ioc_enricher.domain.repositories.enrichment_repository import (
    EnrichmentRepositoryInterface,
)
from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.domain.services.risk_scorer import RiskScorer
from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.cache.sqlite_cache import SqliteCache
from ioc_enricher.infrastructure.sources.base import BaseSource
from ioc_enricher.logging import get_logger

logger = get_logger(__name__)


@dataclass
class EnrichIocCommand:
    raw_value: str
    force_refresh: bool = False  # ignora cache se True
    sources: list[str] | None = None  # None = todas as fontes suportadas


@dataclass
class EnrichIocResult:
    result: EnrichmentResult
    warnings: list[str] = field(default_factory=list)


class EnrichIocUseCase:
    """
    Orquestra o enriquecimento de um único IOC.
    1. Detecta tipo do IOC
    2. Filtra fontes que suportam o tipo
    3. Para cada fonte: verifica cache, consulta se necessário
    4. Calcula score consolidado
    5. Persiste resultado no histórico
    6. Retorna EnrichmentResult
    """

    def __init__(
        self,
        detector: IocDetector,
        scorer: RiskScorer,
        sources: list[BaseSource],
        cache: SqliteCache,
        repository: EnrichmentRepositoryInterface,
    ) -> None:
        self._detector = detector
        self._scorer = scorer
        self._sources = {s.name: s for s in sources}
        self._cache = cache
        self._repository = repository

    async def execute(self, command: EnrichIocCommand) -> EnrichIocResult:
        ioc = self._detector.detect(command.raw_value)
        warnings: list[str] = []

        if ioc.ioc_type.value == "unknown":
            warnings.append(f"Could not detect IOC type for: {command.raw_value}")

        active_sources = self._filter_sources(ioc, command.sources)
        if not active_sources:
            warnings.append(f"No sources support IOC type: {ioc.ioc_type.label()}")

        source_results = await self._enrich_all(ioc, active_sources, command.force_refresh)
        risk_score = self._scorer.calculate(source_results)

        result = EnrichmentResult(
            id=str(uuid.uuid4()),
            ioc=ioc,
            risk_score=risk_score,
            source_results=source_results,
            queried_at=datetime.now(UTC),
            from_cache=all(r.cached for r in source_results if r.success),
            error_sources=[r.source_name for r in source_results if not r.success],
        )

        await self._repository.save(result)
        return EnrichIocResult(result=result, warnings=warnings)

    def _filter_sources(self, ioc: IocValue, names: list[str] | None) -> list[BaseSource]:
        candidates = [s for s in self._sources.values() if s.supports(ioc)]
        if names:
            wanted = set(names)
            candidates = [s for s in candidates if s.name in wanted]
        return candidates

    async def _enrich_all(
        self, ioc: IocValue, sources: list[BaseSource], force: bool
    ) -> list[SourceResult]:
        tasks = [self._enrich_one(ioc, source, force) for source in sources]
        return list(await asyncio.gather(*tasks))

    async def _enrich_one(self, ioc: IocValue, source: BaseSource, force: bool) -> SourceResult:
        if not force:
            cached = self._cache.get(ioc.normalized, source.name)
            if cached:
                return dataclasses.replace(cached, cached=True)
        result = await source.enrich(ioc)
        if result.success:
            self._cache.set(ioc.normalized, source.name, result)
        return result
