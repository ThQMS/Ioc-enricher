"""IPinfo source — geolocation / ASN context.

IPinfo is a pure context source: it returns no maliciousness score
(``raw_score`` is ``None``), only geolocation and ASN ownership.

The ``/{ip}/json`` endpoint only accepts IP addresses, so when given a domain we
first resolve it to an IP (async DNS) and query that, keeping the original
domain in the returned data.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import httpx

from ioc_enricher.domain.value_objects.ioc_type import IocType
from ioc_enricher.domain.value_objects.ioc_value import IocValue
from ioc_enricher.domain.value_objects.source_result import SourceResult
from ioc_enricher.infrastructure.sources.base import BaseSource

_BASE_URL = "https://ipinfo.io"


class IpInfoSource(BaseSource):
    """
    API do IPinfo.
    Suporta: ipv4, ipv6, domain (domínio é resolvido para IP antes da consulta).
    Não retorna score de malícia — apenas contexto. ``raw_score`` é ``None``.

    O cliente injetado pode trazer o parâmetro de query ``token`` (opcional).
    """

    name = "ipinfo"
    supported_types = ["ipv4", "ipv6", "domain"]

    async def enrich(self, ioc: IocValue) -> SourceResult:
        if not self.supports(ioc):
            return self._error_result(f"unsupported type: {ioc.ioc_type.value}")
        try:
            target = ioc.normalized
            if ioc.ioc_type == IocType.DOMAIN:
                resolved = await self._resolve(ioc.normalized)
                if resolved is None:
                    return self._error_result(f"could not resolve domain: {ioc.normalized}")
                target = resolved

            response = await self._client.get(f"{_BASE_URL}/{target}/json")
            if response.status_code == 429:
                return self._error_result("Rate limit exceeded")
            response.raise_for_status()
            return self._parse_response(response.json(), queried_ip=target)

        except httpx.TimeoutException:
            return self._error_result("Request timed out")
        except httpx.RequestError as e:
            return self._error_result(f"Network error: {e}")

    @staticmethod
    async def _resolve(host: str) -> str | None:
        """Resolve ``host`` to its first IP address, or ``None`` on failure."""
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, None)
        except socket.gaierror:
            return None
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                return str(sockaddr[0])
        return None

    def _parse_response(self, body: dict[str, Any], queried_ip: str) -> SourceResult:
        city = body.get("city")
        country = body.get("country")
        org = body.get("org")
        return SourceResult(
            source_name=self.name,
            success=True,
            raw_score=None,  # context only — does not move the risk score
            data={
                "ip": body.get("ip", queried_ip),
                "city": city,
                "region": body.get("region"),
                "country": country,
                "org": org,
                "timezone": body.get("timezone"),
                "is_bogon": body.get("bogon", False),
                "hostname": body.get("hostname"),
                "summary": f"{city}, {country} — {org}",
            },
        )
