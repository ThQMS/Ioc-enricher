"""Tests for value objects: IocValue, RiskScore, SourceResult."""

from __future__ import annotations

import pytest
from ioc_enricher.domain.value_objects.ioc_type import IocType
from ioc_enricher.domain.value_objects.ioc_value import InvalidIocValueError, IocValue
from ioc_enricher.domain.value_objects.risk_score import RiskScore
from ioc_enricher.domain.value_objects.source_result import SourceResult


def test_ioc_value_rejects_empty() -> None:
    with pytest.raises(InvalidIocValueError):
        IocValue(raw="   ", normalized="", ioc_type=IocType.UNKNOWN)


def test_ioc_value_str_is_normalized() -> None:
    value = IocValue(raw="8.8.8.8", normalized="8.8.8.8", ioc_type=IocType.IPV4)
    assert str(value) == "8.8.8.8"


@pytest.mark.parametrize(
    ("value", "classification"),
    [
        (0, "CLEAN"),
        (10, "LOW"),
        (40, "MEDIUM"),
        (60, "HIGH"),
        (75, "CRITICAL"),
        (95, "CRITICAL"),
    ],
)
def test_risk_classification_bands(value: int, classification: str) -> None:
    assert RiskScore(value=value).classification == classification


def test_risk_color_matches_classification() -> None:
    assert RiskScore(value=90).color == "red"
    assert RiskScore(value=0).color == "green"
    assert RiskScore(value=30).color == "yellow"


@pytest.mark.parametrize("value", [-1, 101, 500])
def test_risk_score_out_of_range_raises(value: int) -> None:
    with pytest.raises(ValueError):
        RiskScore(value=value)


def test_risk_score_from_value_clamps() -> None:
    assert RiskScore.from_value(250.0).value == 100
    assert RiskScore.from_value(-5.0).value == 0
    assert RiskScore.from_value(49.6).value == 50


def test_source_result_skipped_is_unsuccessful() -> None:
    result = SourceResult.skipped("x", "missing key")
    assert result.success is False
    assert result.raw_score is None
    assert result.error == "missing key"
    assert result.summary == "Error: missing key"


def test_source_result_not_found_is_successful_without_score() -> None:
    result = SourceResult.not_found("x")
    assert result.success is True
    assert result.raw_score is None
    assert result.data["found"] is False


def test_source_result_summary_reads_data() -> None:
    result = SourceResult(source_name="x", success=True, raw_score=50, data={"summary": "hello"})
    assert result.summary == "hello"


def test_source_result_summary_default_when_missing() -> None:
    result = SourceResult(source_name="x", success=True, raw_score=50, data={})
    assert result.summary == "No summary available"
