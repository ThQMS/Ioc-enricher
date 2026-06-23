"""AbuseIPDB source — IP reputation via crowdsourced abuse reports."""

from __future__ import annotations

import httpx

from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.sources.base import BaseSource

_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBSource(BaseSource):
    """
    API v2 do AbuseIPDB.
    Suporta: ipv4, ipv6.
    Score: ``abuseConfidenceScore`` (já 0-100, usado diretamente).

    O cliente injetado deve trazer o header ``Key``.
    """

    name = "abuseipdb"
    supported_types = ["ipv4", "ipv6"]

    async def enrich(self, ioc: IocValue) -> SourceResult:
        if not self.supports(ioc):
            return self._error_result(f"unsupported type: {ioc.ioc_type.value}")
        try:
            response = await self._client.get(
                _CHECK_URL,
                params={"ipAddress": ioc.normalized, "maxAgeInDays": 90},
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

    def _parse_response(self, payload: dict[str, object]) -> SourceResult:
        data = payload.get("data", {})
        if not isinstance(data, dict):
            return self._error_result("unexpected response shape")
        score = int(data.get("abuseConfidenceScore", 0))
        reports = int(data.get("totalReports", 0))
        country = data.get("countryCode")
        return SourceResult(
            source_name=self.name,
            success=True,
            raw_score=max(0, min(100, score)),
            data={
                "abuseConfidenceScore": score,
                "totalReports": reports,
                "countryCode": country,
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "isWhitelisted": data.get("isWhitelisted"),
                "usageType": data.get("usageType"),
                "summary": f"Confidence score {score}%, {reports} reports from {country}",
            },
        )
