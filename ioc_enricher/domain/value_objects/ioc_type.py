"""The set of indicator-of-compromise types this tool understands."""

from __future__ import annotations

from enum import StrEnum


class IocType(StrEnum):
    """Supported IOC types.

    A :class:`~enum.StrEnum` so values serialize cleanly to JSON / SQLite.
    """

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    UNKNOWN = "unknown"

    # --- categorization helpers ------------------------------------------------

    @property
    def is_ip(self) -> bool:
        """Whether this type represents an IP address."""
        return self in (IocType.IPV4, IocType.IPV6)

    @property
    def is_hash(self) -> bool:
        """Whether this type represents a file hash."""
        return self in (IocType.MD5, IocType.SHA1, IocType.SHA256)

    @property
    def is_network_name(self) -> bool:
        """Whether this type represents a domain or URL."""
        return self in (IocType.DOMAIN, IocType.URL)

    # --- presentation / capability ---------------------------------------------

    def label(self) -> str:
        """A human-readable label for the type."""
        labels: dict[IocType, str] = {
            IocType.IPV4: "IPv4 Address",
            IocType.IPV6: "IPv6 Address",
            IocType.DOMAIN: "Domain",
            IocType.URL: "URL",
            IocType.MD5: "MD5 Hash",
            IocType.SHA1: "SHA-1 Hash",
            IocType.SHA256: "SHA-256 Hash",
            IocType.UNKNOWN: "Unknown",
        }
        return labels[self]

    def supported_sources(self) -> list[str]:
        """The source names able to enrich this type.

        This is the canonical declaration of which sources apply to which type;
        each :class:`BaseSource` subclass declares the same capability via
        ``supported_types``. A test guards the two against drifting apart.
        """
        support: dict[IocType, list[str]] = {
            IocType.IPV4: ["virustotal", "abuseipdb", "shodan", "ipinfo"],
            IocType.IPV6: ["virustotal", "abuseipdb", "ipinfo"],
            IocType.DOMAIN: ["virustotal", "ipinfo"],
            IocType.URL: ["virustotal"],
            IocType.MD5: ["virustotal"],
            IocType.SHA1: ["virustotal"],
            IocType.SHA256: ["virustotal"],
            IocType.UNKNOWN: [],
        }
        return support[self]
