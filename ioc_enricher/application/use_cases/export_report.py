"""Export enrichment results to a file in a chosen format."""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult
from ioc_enricher.presentation.output.formatter import Formatter


class ReportFormat(StrEnum):
    """Supported export formats."""

    JSON = "json"
    CSV = "csv"
    TEXT = "text"


class ExportReport:
    """Writes results to disk using an injected :class:`Formatter`.

    The use case stays ignorant of *how* each format is rendered: callers
    supply a formatter per :class:`ReportFormat`, keeping the presentation
    details out of the application layer.
    """

    def __init__(self, formatters: dict[ReportFormat, Formatter]) -> None:
        self._formatters = formatters

    def render(self, results: Sequence[EnrichmentResult], fmt: ReportFormat) -> str:
        """Render ``results`` to a string in the requested format."""
        try:
            formatter = self._formatters[fmt]
        except KeyError as exc:
            raise ValueError(f"No formatter registered for {fmt}") from exc
        return formatter.render(list(results))

    def to_file(
        self,
        results: Sequence[EnrichmentResult],
        path: str | Path,
        fmt: ReportFormat,
    ) -> Path:
        """Render ``results`` and write them to ``path``; return the path."""
        output = self.render(results, fmt)
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(output, encoding="utf-8")
        return destination
