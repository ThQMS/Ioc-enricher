"""Tests for automatic IOC type detection."""

from __future__ import annotations

from ioc_enricher.domain.services.ioc_detector import IocDetector
from ioc_enricher.domain.value_objects.ioc_type import IocType


def test_detects_ipv4() -> None:
    assert IocDetector().detect("192.168.1.1").ioc_type == IocType.IPV4


def test_detects_ipv6() -> None:
    assert IocDetector().detect("2001:db8::1").ioc_type == IocType.IPV6


def test_detects_md5() -> None:
    assert IocDetector().detect("d41d8cd98f00b204e9800998ecf8427e").ioc_type == IocType.MD5


def test_detects_sha256() -> None:
    digest = "e3b0c44298fc1c149afb" + "f4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert IocDetector().detect(digest).ioc_type == IocType.SHA256


def test_detects_domain() -> None:
    assert IocDetector().detect("malicious.example.com").ioc_type == IocType.DOMAIN


def test_detects_url() -> None:
    assert IocDetector().detect("https://evil.com/payload").ioc_type == IocType.URL


def test_detects_unknown() -> None:
    assert IocDetector().detect("not-an-ioc-123").ioc_type == IocType.UNKNOWN


def test_normalizes_to_lowercase() -> None:
    result = IocDetector().detect("8.8.8.8")
    assert result.normalized == "8.8.8.8"


def test_hash_detection_is_case_insensitive() -> None:
    assert IocDetector().detect("D41D8CD98F00B204E9800998ECF8427E").ioc_type == IocType.MD5


def test_refangs_defanged_value() -> None:
    result = IocDetector().detect("hxxps://evil[.]example[.]com/x")
    assert result.ioc_type == IocType.URL
    assert "[.]" not in result.normalized
    assert result.normalized.startswith("https://")
