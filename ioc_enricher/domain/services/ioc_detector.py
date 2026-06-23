"""Automatic IOC type detection from a raw value.

Detection order: IPv4 → IPv6 → hash (by length) → URL → domain. A value that
matches nothing yields :data:`IocType.UNKNOWN` (rather than raising), so callers
can decide how to treat unrecognized input.
"""

from __future__ import annotations

import ipaddress
import re

from ioc_enricher.domain.value_objects.ioc_type import IocType
from ioc_enricher.domain.value_objects.ioc_value import IocValue


class UnknownIocTypeError(ValueError):
    """Raised by callers (e.g. use cases) when an UNKNOWN type is not usable."""


class IocDetector:
    """Detects the :class:`IocType` of a raw indicator value."""

    _MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
    _SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
    _SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
    _DOMAIN_RE = re.compile(
        r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}$"
    )

    def detect(self, raw_value: str) -> IocValue:
        """Detect the type of ``raw_value`` and return a complete IocValue."""
        normalized = self._normalize(raw_value)

        ioc_type = (
            self._detect_ip(normalized)
            or self._detect_hash(normalized)
            or self._detect_url(normalized)
            or self._detect_domain(normalized)
            or IocType.UNKNOWN
        )
        return IocValue(raw=raw_value, normalized=normalized, ioc_type=ioc_type)

    @staticmethod
    def _normalize(raw_value: str) -> str:
        """Trim, "refang", and lower-case a raw value for stable keying."""
        text = raw_value.strip()
        text = text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
        text = text.replace("hxxps://", "https://").replace("hxxp://", "http://")
        text = text.replace("[@]", "@")
        return text.lower()

    def _detect_ip(self, value: str) -> IocType | None:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return None
        return IocType.IPV4 if addr.version == 4 else IocType.IPV6

    def _detect_hash(self, value: str) -> IocType | None:
        if self._MD5_RE.match(value):
            return IocType.MD5
        if self._SHA1_RE.match(value):
            return IocType.SHA1
        if self._SHA256_RE.match(value):
            return IocType.SHA256
        return None

    @staticmethod
    def _detect_url(value: str) -> IocType | None:
        return IocType.URL if value.startswith(("http://", "https://")) else None

    def _detect_domain(self, value: str) -> IocType | None:
        return IocType.DOMAIN if self._DOMAIN_RE.match(value) else None
