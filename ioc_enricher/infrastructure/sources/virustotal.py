"""VirusTotal v3 source."""

from __future__ import annotations

import base64
from typing import Any

import httpx

from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.sources.base import BaseSource

_BASE_URL = "https://www.virustotal.com/api/v3"


class VirusTotalSource(BaseSource):
    """
    API v3 do VirusTotal.
    Rate limit free tier: 4 req/min, 500 req/dia.
    Suporta: IPs, domínios, URLs, hashes (MD5, SHA1, SHA256).
    Score: malicious_count / total_engines * 100

    O cliente injetado deve trazer o header ``x-apikey``.
    """

    name = "virustotal"
    supported_types = ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"]

    _ENDPOINT_MAP = {
        "ipv4": "/ip_addresses/{value}",
        "ipv6": "/ip_addresses/{value}",
        "domain": "/domains/{value}",
        "url": "/urls/{value_encoded}",
        "md5": "/files/{value}",
        "sha1": "/files/{value}",
        "sha256": "/files/{value}",
    }

    async def enrich(self, ioc: IocValue) -> SourceResult:
        if not self.supports(ioc):
            return self._error_result(f"unsupported type: {ioc.ioc_type.value}")
        try:
            endpoint = self._build_endpoint(ioc)
            response = await self._client.get(endpoint)

            if response.status_code == 404:
                return SourceResult(
                    source_name=self.name,
                    success=True,
                    raw_score=0,
                    data={"summary": "Not found in VirusTotal database"},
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

    def _build_endpoint(self, ioc: IocValue) -> str:
        template = self._ENDPOINT_MAP[ioc.ioc_type.value]
        if "{value_encoded}" in template:
            encoded = base64.urlsafe_b64encode(ioc.normalized.encode()).decode().strip("=")
            return f"{_BASE_URL}{template.format(value_encoded=encoded)}"
        return f"{_BASE_URL}{template.format(value=ioc.normalized)}"

    def _parse_response(self, data: dict[str, Any]) -> SourceResult:
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) or 1

        raw_score = round((malicious + suspicious * 0.5) / total * 100)

        return SourceResult(
            source_name=self.name,
            success=True,
            raw_score=raw_score,
            data={
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "total_engines": total,
                "summary": f"{malicious} of {total} engines flagged as malicious",
            },
        )
