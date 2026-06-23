"""Shodan source — exposed services / ports for an IP address."""

from __future__ import annotations

from typing import Any

import httpx

from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.sources.base import BaseSource

_HOST_URL = "https://api.shodan.io/shodan/host"

# Scoring weights (capped). Vulnerabilities weigh more than open ports.
_PER_PORT = 10
_PER_CVE = 20
_PORT_CAP = 50
_CVE_CAP = 50


class ShodanSource(BaseSource):
    """
    API de host do Shodan.
    Suporta: ipv4 apenas.
    Score (0-100): +10 por porta aberta (max 50) + 20 por CVE (max 50).

    O cliente injetado deve trazer o parâmetro de query ``key``.
    """

    name = "shodan"
    supported_types = ["ipv4"]

    async def enrich(self, ioc: IocValue) -> SourceResult:
        if not self.supports(ioc):
            return self._error_result(f"unsupported type: {ioc.ioc_type.value}")
        try:
            response = await self._client.get(f"{_HOST_URL}/{ioc.normalized}")
            if response.status_code == 404:
                # Shodan has no record of this host — treat as no exposure.
                return SourceResult(
                    source_name=self.name,
                    success=True,
                    raw_score=0,
                    data={"summary": "No information available on Shodan"},
                )
            if response.status_code == 401:
                return self._error_result("Invalid API key")
            if response.status_code == 429:
                return self._error_result("Rate limit exceeded")

            response.raise_for_status()
            return self._parse_response(response.json())

        except httpx.TimeoutException:
            return self._error_result("Request timed out")
        except httpx.RequestError as e:
            return self._error_result(f"Network error: {e}")

    def _parse_response(self, body: dict[str, Any]) -> SourceResult:
        ports = list(body.get("ports", []) or [])
        # NOTE: the free Shodan tier does NOT return the "vulns" field, so the
        # CVE component of the score is effectively 0 unless on a paid plan.
        vulns = list(body.get("vulns", []) or [])

        raw_score = min(_PORT_CAP, _PER_PORT * len(ports)) + min(_CVE_CAP, _PER_CVE * len(vulns))
        return SourceResult(
            source_name=self.name,
            success=True,
            raw_score=max(0, min(100, raw_score)),
            data={
                "ports": ports,
                "os": body.get("os"),
                "country_name": body.get("country_name"),
                "org": body.get("org"),
                "vulns": vulns,
                "hostnames": body.get("hostnames", []),
                "summary": f"{len(ports)} open ports, {len(vulns)} CVEs found",
            },
        )
