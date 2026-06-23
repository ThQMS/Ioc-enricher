"""Tests for source adapters using respx to mock httpx."""

from __future__ import annotations

import httpx
import pytest
import respx
from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.domain.value_objects.ioc_type import IocType
from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.infrastructure.http import RateLimitedClient
from ioc_enricher.infrastructure.sources import (
    AbuseIPDBSource,
    BaseSource,
    IpInfoSource,
    ShodanSource,
    VirusTotalSource,
)

_detect = IocDetector().detect


def _client() -> RateLimitedClient:
    # Generous budget so rate limiting never sleeps during tests.
    return RateLimitedClient(requests=1000, window_seconds=1)


def _build(cls: type[BaseSource]) -> BaseSource:
    return cls(_client())


@respx.mock
async def test_abuseipdb_uses_confidence_score() -> None:
    respx.get("https://api.abuseipdb.com/api/v2/check").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "abuseConfidenceScore": 73,
                    "totalReports": 12,
                    "countryCode": "BR",
                    "isp": "X",
                }
            },
        )
    )
    source = _build(AbuseIPDBSource)
    result = await source.enrich(_detect("1.2.3.4"))
    await source.aclose()
    assert result.raw_score == 73
    assert result.data["totalReports"] == 12
    assert "73%" in result.data["summary"]


@respx.mock
async def test_shodan_scores_ports_and_cves() -> None:
    respx.get(url__regex=r"https://api\.shodan\.io/shodan/host/.*").mock(
        return_value=httpx.Response(
            200,
            json={"ports": [22, 80], "vulns": ["CVE-2021-1"], "org": "ACME"},
        )
    )
    source = _build(ShodanSource)
    result = await source.enrich(_detect("1.2.3.4"))
    await source.aclose()
    # 2 ports * 10 = 20 ; 1 CVE * 20 = 20 ; total 40
    assert result.raw_score == 40
    assert result.data["summary"] == "2 open ports, 1 CVEs found"


@respx.mock
async def test_shodan_port_and_cve_caps() -> None:
    respx.get(url__regex=r"https://api\.shodan\.io/shodan/host/.*").mock(
        return_value=httpx.Response(
            200,
            json={"ports": list(range(20)), "vulns": [f"CVE-{i}" for i in range(20)]},
        )
    )
    source = _build(ShodanSource)
    result = await source.enrich(_detect("1.2.3.4"))
    await source.aclose()
    assert result.raw_score == 100  # 50 (ports cap) + 50 (cve cap)


async def test_source_error_for_unsupported_type() -> None:
    source = _build(AbuseIPDBSource)
    result = await source.enrich(_detect("example.com"))
    await source.aclose()
    assert result.success is False
    assert "unsupported" in (result.error or "")


@respx.mock
async def test_ipinfo_adds_no_score() -> None:
    respx.get(url__regex=r"https://ipinfo\.io/.*/json").mock(
        return_value=httpx.Response(
            200, json={"city": "Mountain View", "country": "US", "org": "AS15169 Google"}
        )
    )
    source = _build(IpInfoSource)
    result = await source.enrich(_detect("8.8.8.8"))
    await source.aclose()
    assert result.success is True
    assert result.raw_score is None
    assert result.data["country"] == "US"
    assert result.data["summary"] == "Mountain View, US — AS15169 Google"


@respx.mock
async def test_ipinfo_resolves_domain_to_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    import ioc_enricher.infrastructure.sources.ipinfo as ipinfo_mod

    async def fake_resolve(host: str) -> str:
        assert host == "example.com"
        return "93.184.216.34"

    monkeypatch.setattr(ipinfo_mod.IpInfoSource, "_resolve", staticmethod(fake_resolve))
    route = respx.get("https://ipinfo.io/93.184.216.34/json").mock(
        return_value=httpx.Response(
            200, json={"city": "Norwell", "country": "US", "org": "EdgeCast"}
        )
    )
    source = _build(IpInfoSource)
    result = await source.enrich(_detect("example.com"))
    await source.aclose()
    assert route.called
    assert result.success is True
    assert result.data["city"] == "Norwell"


@respx.mock
async def test_http_error_becomes_error_result() -> None:
    respx.get("https://api.abuseipdb.com/api/v2/check").mock(return_value=httpx.Response(429))
    source = _build(AbuseIPDBSource)
    result = await source.enrich(_detect("1.2.3.4"))
    await source.aclose()
    assert result.success is False
    assert result.error == "Rate limit exceeded"


@pytest.mark.parametrize(
    "source_cls",
    [VirusTotalSource, AbuseIPDBSource, ShodanSource, IpInfoSource],
)
def test_sources_declare_supported_types(source_cls: type[BaseSource]) -> None:
    assert len(_build(source_cls).supported_types) > 0


def test_supported_sources_mapping_matches_adapters() -> None:
    """IocType.supported_sources() must agree with each adapter's capability."""
    sources = [_build(c) for c in (VirusTotalSource, AbuseIPDBSource, ShodanSource, IpInfoSource)]
    for ioc_type in IocType:
        if ioc_type is IocType.UNKNOWN:
            assert ioc_type.supported_sources() == []
            continue
        probe = IocValue(raw="x", normalized="x", ioc_type=ioc_type)
        actual = {s.name for s in sources if s.supports(probe)}
        assert actual == set(ioc_type.supported_sources()), ioc_type
