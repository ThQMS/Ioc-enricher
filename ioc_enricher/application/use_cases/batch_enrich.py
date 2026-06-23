"""Enrich many IOCs concurrently, bounded by a semaphore."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from ioc_enricher.application.use_cases.enrich_ioc import (
    EnrichIocCommand,
    EnrichIocResult,
    EnrichIocUseCase,
)


@dataclass
class BatchEnrichCommand:
    raw_values: list[str]  # lista de IOCs
    max_concurrent: int = 3  # paralelo limitado para respeitar rate limits
    force_refresh: bool = False
    output_format: str = "rich"  # rich | json | csv


class BatchEnrichUseCase:
    def __init__(self, enrich_use_case: EnrichIocUseCase) -> None:
        self._enrich = enrich_use_case

    async def execute(self, command: BatchEnrichCommand) -> list[EnrichIocResult]:
        semaphore = asyncio.Semaphore(command.max_concurrent)

        async def enrich_with_limit(value: str) -> EnrichIocResult:
            async with semaphore:
                return await self._enrich.execute(
                    EnrichIocCommand(raw_value=value, force_refresh=command.force_refresh)
                )

        return list(
            await asyncio.gather(
                *[enrich_with_limit(v) for v in command.raw_values],
                return_exceptions=False,
            )
        )
