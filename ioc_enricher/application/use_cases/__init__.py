"""Use cases — one class per user-facing operation."""

from ioc_enricher.application.use_cases.batch_enrich import (
    BatchEnrichCommand,
    BatchEnrichUseCase,
)
from ioc_enricher.application.use_cases.enrich_ioc import (
    EnrichIocCommand,
    EnrichIocResult,
    EnrichIocUseCase,
)
from ioc_enricher.application.use_cases.export_report import ExportReport, ReportFormat
from ioc_enricher.application.use_cases.get_history import (
    GetHistoryQuery,
    GetHistoryUseCase,
)

__all__ = [
    "BatchEnrichCommand",
    "BatchEnrichUseCase",
    "EnrichIocCommand",
    "EnrichIocResult",
    "EnrichIocUseCase",
    "ExportReport",
    "GetHistoryQuery",
    "GetHistoryUseCase",
    "ReportFormat",
]
