"""Shared formatter protocol and result-to-dict serialization."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult


@runtime_checkable
class Formatter(Protocol):
    """Anything that can render a list of results into a single string."""

    def render(self, results: list[EnrichmentResult]) -> str:
        """Render ``results`` into the formatter's output representation."""
        ...


def result_to_dict(result: EnrichmentResult) -> dict[str, Any]:
    """Convert an :class:`EnrichmentResult` to a plain, JSON-serializable dict."""
    return {
        "id": result.id,
        "ioc": result.ioc.normalized,
        "type": result.ioc.ioc_type.value,
        "risk_score": result.risk_score.value,
        "classification": result.risk_score.classification,
        "is_malicious": result.is_malicious,
        "queried_at": result.queried_at.isoformat(),
        "from_cache": result.from_cache,
        "error_sources": result.error_sources,
        "sources": [
            {
                "source": s.source_name,
                "success": s.success,
                "raw_score": s.raw_score,
                "summary": s.summary,
                "error": s.error,
                "cached": s.cached,
                "data": s.data,
            }
            for s in result.source_results
        ],
    }
