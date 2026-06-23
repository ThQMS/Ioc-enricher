"""Click command-line interface and dependency wiring (composition root)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import IO, TypeVar

import click
from rich.console import Console

from ioc_enricher.application.use_cases import (
    BatchEnrichCommand,
    BatchEnrichUseCase,
    EnrichIocCommand,
    EnrichIocUseCase,
    ExportReport,
    GetHistoryQuery,
    GetHistoryUseCase,
    ReportFormat,
)
from ioc_enricher.config import Settings, load_settings
from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult
from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.domain.services.risk_scorer import RiskScorer
from ioc_enricher.infrastructure.cache.sqlite_cache import SqliteCache
from ioc_enricher.infrastructure.database.connection import Database
from ioc_enricher.infrastructure.database.sqlite_repository import SqliteEnrichmentRepository
from ioc_enricher.infrastructure.http import RateLimitedClient
from ioc_enricher.infrastructure.sources import (
    AbuseIPDBSource,
    BaseSource,
    IpInfoSource,
    ShodanSource,
    VirusTotalSource,
)
from ioc_enricher.logging import configure_logging
from ioc_enricher.presentation.output import (
    CsvFormatter,
    JsonFormatter,
    RichFormatter,
)

T = TypeVar("T")


@dataclass
class Container:
    """Holds wired dependencies for the lifetime of a CLI invocation."""

    settings: Settings
    history_db: Database
    cache_db: Database
    sources: list[BaseSource]
    cache: SqliteCache
    repository: SqliteEnrichmentRepository
    scorer: RiskScorer

    @property
    def enrich_use_case(self) -> EnrichIocUseCase:
        return EnrichIocUseCase(
            detector=IocDetector(),
            scorer=self.scorer,
            sources=self.sources,
            cache=self.cache,
            repository=self.repository,
        )

    async def _aclose_sources(self) -> None:
        await asyncio.gather(*(s.aclose() for s in self.sources))

    def close_db(self) -> None:
        """Close the (synchronous) database connections."""
        self.history_db.close()
        self.cache_db.close()

    def run(self, coro: Awaitable[T]) -> T:
        """Run ``coro`` and close the async HTTP clients on the same loop.

        httpx clients must be closed on the loop that created them, so source
        cleanup happens here rather than in a separate ``asyncio.run`` at
        context teardown (which would use a different, already-closed loop).
        """

        async def runner() -> T:
            try:
                return await coro
            finally:
                await self._aclose_sources()

        return asyncio.run(runner())


def build_container(settings: Settings) -> Container:
    """Assemble every dependency from configuration.

    Each source gets a pre-configured ``RateLimitedClient`` (base auth + rate
    budget). Sources whose API key is missing are simply not built; IPinfo is
    always available (its token is optional).
    """
    history_db = Database(settings.db_path)
    cache_db = Database(settings.cache_db_path)
    timeout = int(settings.http_timeout_seconds)
    sources: list[BaseSource] = []

    if settings.virustotal_api_key:
        sources.append(
            VirusTotalSource(
                RateLimitedClient(
                    requests=4,
                    window_seconds=60,
                    headers={"x-apikey": settings.virustotal_api_key},
                    timeout=timeout,
                )
            )
        )
    if settings.abuseipdb_api_key:
        sources.append(
            AbuseIPDBSource(
                RateLimitedClient(
                    requests=1000,
                    window_seconds=86_400,
                    headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
                    timeout=timeout,
                )
            )
        )
    if settings.shodan_api_key:
        sources.append(
            ShodanSource(
                RateLimitedClient(
                    requests=1,
                    window_seconds=1,
                    params={"key": settings.shodan_api_key},
                    timeout=timeout,
                )
            )
        )
    ipinfo_params = {"token": settings.ipinfo_token} if settings.ipinfo_token else None
    sources.append(
        IpInfoSource(
            RateLimitedClient(
                requests=5,
                window_seconds=1,
                params=ipinfo_params,
                timeout=timeout,
            )
        )
    )

    return Container(
        settings=settings,
        history_db=history_db,
        cache_db=cache_db,
        sources=sources,
        cache=SqliteCache(cache_db, default_ttl=settings.cache_ttl_seconds),
        repository=SqliteEnrichmentRepository(history_db),
        scorer=RiskScorer(),
    )


# Map the CLI's format choice onto the ExportReport format used for --output.
_FORMAT_TO_REPORT = {
    "rich": ReportFormat.TEXT,
    "json": ReportFormat.JSON,
    "csv": ReportFormat.CSV,
}


def _export_use_case() -> ExportReport:
    return ExportReport(
        {
            ReportFormat.JSON: JsonFormatter(),
            ReportFormat.CSV: CsvFormatter(),
            ReportFormat.TEXT: RichFormatter(),
        }
    )


def _save(results: list[EnrichmentResult], fmt: str, output: str, console: Console) -> None:
    destination = _export_use_case().to_file(results, output, _FORMAT_TO_REPORT[fmt])
    console.print(f"[green]Saved to[/green] {destination}")


def _warnings_to_stderr(warnings: list[str]) -> None:
    for warning in warnings:
        click.echo(f"! {warning}", err=True)


# --- CLI definition ------------------------------------------------------------


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(version="1.0.0")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """Enrich indicators of compromise from multiple threat-intel sources."""
    settings = load_settings()
    configure_logging(settings.log_level)
    container = build_container(settings)
    ctx.obj = container
    # Async HTTP clients are closed inside Container.run; here we only need to
    # close the synchronous database connection at teardown.
    ctx.call_on_close(container.close_db)


@cli.command()
@click.argument("ioc_value")
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(["rich", "json", "csv"]),
    default="rich",
    help="Output format.",
)
@click.option(
    "-s",
    "--sources",
    "sources",
    multiple=True,
    help="Specific sources to query (repeatable).",
)
@click.option("--force-refresh", is_flag=True, help="Bypass cache.")
@click.option("-o", "--output", type=click.Path(), default=None, help="Save to file.")
@click.pass_obj
def enrich(
    container: Container,
    ioc_value: str,
    fmt: str,
    sources: tuple[str, ...],
    force_refresh: bool,
    output: str | None,
) -> None:
    """Enrich a single IOC (IP, domain, URL, or file hash)."""
    console = Console()
    command = EnrichIocCommand(
        raw_value=ioc_value,
        force_refresh=force_refresh,
        sources=list(sources) or None,
    )
    enriched = container.run(container.enrich_use_case.execute(command))

    if output:
        _warnings_to_stderr(enriched.warnings)
        _save([enriched.result], fmt, output, console)
    elif fmt == "rich":
        RichFormatter(console).format_single(enriched.result, enriched.warnings)
    elif fmt == "json":
        _warnings_to_stderr(enriched.warnings)
        console.print(JsonFormatter(single_object=True).render([enriched.result]))
    else:
        _warnings_to_stderr(enriched.warnings)
        console.print(CsvFormatter().render([enriched.result]), end="")


@cli.command()
@click.option("-f", "--file", "file", type=click.File("r"), default=None, help="File with IOCs.")
@click.option("-i", "--iocs", "iocs", multiple=True, help="IOCs inline (repeatable).")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["rich", "json", "csv"]),
    default="rich",
    help="Output format.",
)
@click.option("--concurrent", default=3, show_default=True, help="Max concurrent requests.")
@click.option("-o", "--output", type=click.Path(), default=None, help="Save to file.")
@click.pass_obj
def batch(
    container: Container,
    file: IO[str] | None,
    iocs: tuple[str, ...],
    fmt: str,
    concurrent: int,
    output: str | None,
) -> None:
    """Enrich multiple IOCs from a file (one per line) and/or --iocs."""
    console = Console()
    values: list[str] = list(iocs)
    if file is not None:
        values += [
            line.strip() for line in file if line.strip() and not line.lstrip().startswith("#")
        ]
    if not values:
        raise click.ClickException("No IOCs provided. Use --file and/or --iocs.")

    use_case = BatchEnrichUseCase(container.enrich_use_case)
    command = BatchEnrichCommand(
        raw_values=values,
        max_concurrent=concurrent,
        output_format=fmt,
    )
    enriched = container.run(use_case.execute(command))
    results = [item.result for item in enriched]

    if output:
        for item in enriched:
            _warnings_to_stderr(item.warnings)
        _save(results, fmt, output, console)
    elif fmt == "rich":
        RichFormatter(console).format_batch(enriched)
    elif fmt == "json":
        console.print(JsonFormatter().render(results))
    else:
        console.print(CsvFormatter().render(results), end="")


@cli.command()
@click.option("--limit", default=20, show_default=True, help="Max records to show.")
@click.option(
    "--type",
    "ioc_type",
    type=click.Choice(["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"]),
    default=None,
    help="Filter by IOC type.",
)
@click.option("--min-score", "min_score", type=int, default=None, help="Minimum risk score.")
@click.option("--since", "since", type=int, default=None, help="Hours ago.")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["rich", "json", "csv"]),
    default="rich",
    help="Output format.",
)
@click.pass_obj
def history(
    container: Container,
    limit: int,
    ioc_type: str | None,
    min_score: int | None,
    since: int | None,
    fmt: str,
) -> None:
    """List stored enrichment history, with optional filters."""
    console = Console()
    use_case = GetHistoryUseCase(container.repository)
    query = GetHistoryQuery(
        limit=limit,
        ioc_type=ioc_type,
        min_risk_score=min_score,
        since_hours=since,
    )
    results = container.run(use_case.execute(query))
    if not results:
        console.print("[yellow]No matching history found.[/yellow]")
        return
    if fmt == "rich":
        RichFormatter(console).format_history(results)
    elif fmt == "json":
        console.print(JsonFormatter().render(results))
    else:
        console.print(CsvFormatter().render(results), end="")


@cli.command(name="clear-cache")
@click.option("--ioc", default=None, help="Clear cache for specific IOC only.")
@click.confirmation_option(prompt="Clear all cached results?")
@click.pass_obj
def clear_cache(container: Container, ioc: str | None) -> None:
    """Clear cached source results (all, or for a single IOC)."""
    console = Console()
    if ioc:
        normalized = IocDetector().detect(ioc).normalized
        container.cache.invalidate(normalized)
        console.print(f"[green]Cleared cache for[/green] {normalized}")
    else:
        removed = container.cache.clear_all()
        console.print(f"[green]Cleared {removed} cached entries.[/green]")


if __name__ == "__main__":  # pragma: no cover
    cli()
