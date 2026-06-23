"""Tests for the VirusTotal source (httpx mocked with respx)."""

from __future__ import annotations

import httpx
import respx
from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.infrastructure.http import RateLimitedClient
from ioc_enricher.infrastructure.sources import VirusTotalSource

_detect = IocDetector().detect


def _source() -> VirusTotalSource:
    return VirusTotalSource(RateLimitedClient(requests=1000, window_seconds=1))


@respx.mock
async def test_parse_malicious_response() -> None:
    respx.get(url__regex=r"https://www\.virustotal\.com/api/v3/ip_addresses/.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 8,
                            "suspicious": 0,
                            "harmless": 80,
                            "undetected": 12,
                        }
                    }
                }
            },
        )
    )
    source = _source()
    result = await source.enrich(_detect("8.8.8.8"))
    await source.aclose()

    assert result.success is True
    assert result.raw_score == 8  # 8 malicious / 100 engines
    assert result.data["malicious"] == 8


@respx.mock
async def test_returns_not_found_on_404() -> None:
    # NOTE: per the VirusTotal source spec, a 404 is a successful "not found"
    # (raw_score 0), not an error — the indicator is simply unknown to VT.
    respx.get(url__regex=r".*/files/.*").mock(return_value=httpx.Response(404))
    source = _source()
    result = await source.enrich(_detect("d41d8cd98f00b204e9800998ecf8427e"))
    await source.aclose()

    assert result.success is True
    assert result.raw_score == 0


@respx.mock
async def test_returns_error_on_rate_limit() -> None:
    respx.get(url__regex=r".*/domains/.*").mock(return_value=httpx.Response(429))
    source = _source()
    result = await source.enrich(_detect("evil.example.com"))
    await source.aclose()

    assert result.success is False
    assert result.error == "Rate limit exceeded"


@respx.mock
async def test_returns_error_on_timeout() -> None:
    respx.get(url__regex=r".*/ip_addresses/.*").mock(side_effect=httpx.TimeoutException("slow"))
    source = _source()
    result = await source.enrich(_detect("8.8.8.8"))
    await source.aclose()

    assert result.success is False
    assert result.error == "Request timed out"
