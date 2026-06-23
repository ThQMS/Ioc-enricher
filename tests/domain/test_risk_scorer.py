"""Tests for risk score consolidation."""

from __future__ import annotations

from ioc_enricher.domain.services.risk_scorer import RiskScorer
from ioc_enricher.domain.value_objects.source_result import SourceResult


def _ok(source_name: str, raw_score: int) -> SourceResult:
    return SourceResult(source_name=source_name, success=True, raw_score=raw_score, data={})


def test_weighted_score_with_all_sources() -> None:
    # vt=80@.5, abuseipdb=20@.3, shodan=10@.2 -> (40+6+2)/1.0 = 48
    score = RiskScorer().calculate([_ok("virustotal", 80), _ok("abuseipdb", 20), _ok("shodan", 10)])
    assert score.value == 48


def test_score_with_single_source() -> None:
    assert RiskScorer().calculate([_ok("virustotal", 42)]).value == 42


def test_score_zero_when_no_results() -> None:
    assert RiskScorer().calculate([]).value == 0
    assert RiskScorer().calculate([SourceResult.failed("x", "boom")]).value == 0


def test_score_clamped_to_100() -> None:
    score = RiskScorer().calculate([_ok("virustotal", 100), _ok("abuseipdb", 100)])
    assert score.value == 100


def test_classification_critical_above_75() -> None:
    assert RiskScorer().calculate([_ok("virustotal", 90)]).classification == "CRITICAL"


def test_classification_clean_at_zero() -> None:
    assert RiskScorer().calculate([]).classification == "CLEAN"
