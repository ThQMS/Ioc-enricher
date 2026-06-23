"""Render results as CSV (one row per IOC)."""

from __future__ import annotations

import csv
import io

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult

_COLUMNS = [
    "ioc",
    "type",
    "risk_score",
    "classification",
    "queried_at",
    "sources_ok",
    "sources_failed",
    "from_cache",
]


class CsvFormatter:
    """Flattens each result into a single summary row."""

    def render(self, results: list[EnrichmentResult]) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(_COLUMNS)
        for r in results:
            writer.writerow(
                [
                    r.ioc.normalized,
                    r.ioc.ioc_type.value,
                    r.risk_score.value,
                    r.risk_score.classification,
                    r.queried_at.isoformat(),
                    ";".join(s.source_name for s in r.successful_sources),
                    ";".join(r.error_sources),
                    str(r.from_cache).lower(),
                ]
            )
        return buffer.getvalue()
