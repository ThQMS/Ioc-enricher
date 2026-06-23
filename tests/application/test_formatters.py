"""Tests for output formatters and the export use case."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from ioc_enricher.application.use_cases import ExportReport, ReportFormat
from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult
from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.domain.value_objects.risk_score import RiskScore
from ioc_enricher.presentation.output import CsvFormatter, JsonFormatter, RichFormatter

from tests.conftest import make_source_result


def _result() -> EnrichmentResult:
    return EnrichmentResult(
        id=uuid4().hex,
        ioc=IocDetector().detect("8.8.8.8"),
        risk_score=RiskScore(value=70),
        source_results=[make_source_result(source_name="virustotal", raw_score=70)],
        queried_at=datetime.now(UTC),
    )


def test_json_formatter_single_object() -> None:
    rendered = JsonFormatter(single_object=True).render([_result()])
    parsed = json.loads(rendered)
    assert parsed["ioc"] == "8.8.8.8"
    assert parsed["classification"] == "HIGH"
    assert parsed["is_malicious"] is True
    assert parsed["sources"][0]["source"] == "virustotal"


def test_json_formatter_array_for_many() -> None:
    rendered = JsonFormatter().render([_result(), _result()])
    assert isinstance(json.loads(rendered), list)


def test_csv_formatter_has_header_and_row() -> None:
    rendered = CsvFormatter().render([_result()])
    lines = rendered.strip().splitlines()
    assert lines[0].startswith("ioc,type,risk_score")
    assert "8.8.8.8" in lines[1]


def test_rich_formatter_returns_text() -> None:
    rendered = RichFormatter().render([_result()])
    assert "8.8.8.8" in rendered


def test_rich_format_single_prints_to_console() -> None:
    from rich.console import Console

    console = Console(record=True, width=100)
    RichFormatter(console).format_single(_result(), warnings=["heads up"])
    output = console.export_text()
    assert "8.8.8.8" in output
    assert "heads up" in output


def test_rich_format_history_prints_table() -> None:
    from rich.console import Console

    console = Console(record=True, width=120)
    RichFormatter(console).format_history([_result()])
    output = console.export_text()
    assert "8.8.8.8" in output
    assert "History" in output


def test_export_report_writes_file(tmp_path: Path) -> None:
    export = ExportReport(
        {
            ReportFormat.JSON: JsonFormatter(),
            ReportFormat.CSV: CsvFormatter(),
            ReportFormat.TEXT: RichFormatter(),
        }
    )
    destination = tmp_path / "report.json"
    written = export.to_file([_result()], destination, ReportFormat.JSON)
    assert written.exists()
    assert json.loads(written.read_text(encoding="utf-8"))[0]["ioc"] == "8.8.8.8"
