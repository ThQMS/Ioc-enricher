"""The consolidated enrichment result across every queried source."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.risk_score import RiskScore
from ioc_enricher.domain.value_objects.source_result import SourceResult


@dataclass
class EnrichmentResult:
    """
    Resultado consolidado de enriquecimento de um IOC.
    Imutável após criação — cada campo representa um snapshot no tempo.
    """

    id: str
    ioc: IocValue
    risk_score: RiskScore
    source_results: list[SourceResult]
    queried_at: datetime
    from_cache: bool = False
    error_sources: list[str] = field(default_factory=list)

    @property
    def is_malicious(self) -> bool:
        return self.risk_score.value >= 50

    @property
    def successful_sources(self) -> list[SourceResult]:
        return [s for s in self.source_results if s.success]

    @property
    def source_count(self) -> int:
        return len(self.successful_sources)

    def get_source(self, name: str) -> SourceResult | None:
        return next((s for s in self.source_results if s.source_name == name), None)
