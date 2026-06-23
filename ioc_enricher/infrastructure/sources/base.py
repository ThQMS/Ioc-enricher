"""Abstract base class shared by all enrichment sources."""

from __future__ import annotations

from abc import ABC, abstractmethod

from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.http.rate_limited_client import RateLimitedClient


class BaseSource(ABC):
    """
    Contrato para todas as fontes de enriquecimento.
    Cada implementação é responsável por:
      1. Fazer a requisição para a API externa
      2. Normalizar o score para 0-100
      3. Extrair campos relevantes em data{}
      4. Nunca lançar exceção — sempre retorna SourceResult com success=False em caso de erro

    O ``RateLimitedClient`` (já configurado com base_url / auth / rate limit) é
    injetado pelo composition root, mantendo a fonte livre de detalhes de
    credenciais e transporte.
    """

    #: Identificador único da fonte (definido por cada subclasse).
    name: str
    #: Tipos de IOC suportados, como valores de ``IocType`` (ex.: ``"ipv4"``).
    supported_types: list[str]

    def __init__(self, client: RateLimitedClient) -> None:
        self._client = client

    @abstractmethod
    async def enrich(self, ioc: IocValue) -> SourceResult:
        """Enriquece um IOC. Nunca lança exceção."""

    def supports(self, ioc: IocValue) -> bool:
        return ioc.ioc_type.value in self.supported_types

    async def aclose(self) -> None:
        """Release the injected HTTP client."""
        await self._client.aclose()

    def _error_result(self, error: str) -> SourceResult:
        return SourceResult(
            source_name=self.name,
            success=False,
            raw_score=None,
            data={},
            error=error,
        )


def available_sources(sources: list[BaseSource], ioc: IocValue) -> list[BaseSource]:
    """Filter ``sources`` to those that support ``ioc``."""
    return [s for s in sources if s.supports(ioc)]
