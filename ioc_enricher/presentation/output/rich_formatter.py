"""Render EnrichmentResults for the terminal with rich."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult

if TYPE_CHECKING:  # avoid an application <-> presentation import cycle at runtime
    from ioc_enricher.application.use_cases.enrich_ioc import EnrichIocResult


class RichFormatter:
    """Formata EnrichmentResult para terminal com rich."""

    def __init__(self, console: Console | None = None) -> None:
        self._console = console or Console()

    # --- live output -----------------------------------------------------------

    def format_single(self, result: EnrichmentResult, warnings: list[str]) -> None:
        self._console.print(self._header_panel(result))
        self._console.print(self._sources_table(result))
        for w in warnings:
            self._console.print(f"[yellow]⚠ {w}[/yellow]")

    def format_batch(self, results: list[EnrichIocResult]) -> None:
        table = Table(show_header=True, header_style="bold", title="Batch Enrichment")
        table.add_column("IOC")
        table.add_column("Type", width=12)
        table.add_column("Score", width=8, justify="center")
        table.add_column("Classification", width=14)
        table.add_column("Sources", width=8, justify="center")
        table.add_column("", width=3)  # warning marker
        for item in results:
            r = item.result
            color = r.risk_score.color
            table.add_row(
                r.ioc.raw,
                r.ioc.ioc_type.label(),
                f"[{color}]{r.risk_score.value}[/{color}]",
                f"[{color}]{r.risk_score.classification}[/{color}]",
                str(len(r.successful_sources)),
                "[yellow]⚠[/yellow]" if item.warnings else "",
            )
        self._console.print(table)

    def format_history(self, results: list[EnrichmentResult]) -> None:
        table = Table(show_header=True, header_style="bold", title="Enrichment History")
        table.add_column("IOC")
        table.add_column("Type", width=12)
        table.add_column("Score", width=8, justify="center")
        table.add_column("Classification", width=14)
        table.add_column("Date", width=18)
        table.add_column("Sources")
        for r in results:
            color = r.risk_score.color
            sources = ", ".join(s.source_name for s in r.successful_sources) or "-"
            table.add_row(
                r.ioc.raw,
                r.ioc.ioc_type.label(),
                f"[{color}]{r.risk_score.value}[/{color}]",
                f"[{color}]{r.risk_score.classification}[/{color}]",
                r.queried_at.strftime("%Y-%m-%d %H:%M"),
                sources,
            )
        self._console.print(table)

    # --- string rendering (for file export / the Formatter protocol) -----------

    def render(self, results: list[EnrichmentResult]) -> str:
        recorder = Console(record=True, width=100)
        for result in results:
            recorder.print(self._header_panel(result))
            recorder.print(self._sources_table(result))
        return recorder.export_text()

    # --- renderable builders ----------------------------------------------------

    def _header_panel(self, result: EnrichmentResult) -> Panel:
        color = result.risk_score.color
        cache_tag = "[yellow]FROM CACHE[/yellow]" if result.from_cache else "[dim]live[/dim]"
        body = (
            f"[bold]{result.ioc.raw}[/bold]  "
            f"[{color}]{result.risk_score.classification}[/{color}]  "
            f"Score: [{color}]{result.risk_score.value}/100[/{color}]  "
            f"Type: {result.ioc.ioc_type.label()}  "
            f"{cache_tag}"
        )
        return Panel(body, title="IOC Enrichment Result", border_style=color)

    @staticmethod
    def _sources_table(result: EnrichmentResult) -> Table:
        table = Table(show_header=True, header_style="bold")
        table.add_column("Source", width=14)
        table.add_column("Score", width=8, justify="center")
        table.add_column("Summary")
        table.add_column("Cached", width=8, justify="center")
        score_color = result.risk_score.color
        for sr in result.source_results:
            if sr.success:
                score_str = (
                    f"[{score_color}]{sr.raw_score}[/{score_color}]"
                    if sr.raw_score is not None
                    else "[dim]N/A[/dim]"
                )
                table.add_row(
                    sr.source_name,
                    score_str,
                    sr.summary,
                    "[green]✓[/green]" if sr.cached else "",
                )
            else:
                table.add_row(
                    sr.source_name,
                    "[red]ERR[/red]",
                    f"[red]{sr.error}[/red]",
                    "",
                )
        return table
