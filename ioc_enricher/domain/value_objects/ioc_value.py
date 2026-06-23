"""A validated, normalized representation of a raw IOC string + its type."""

from __future__ import annotations

from dataclasses import dataclass

from ioc_enricher.domain.value_objects.ioc_type import IocType


class InvalidIocValueError(ValueError):
    """Raised when a raw IOC value is empty or otherwise unusable."""


@dataclass(frozen=True, slots=True)
class IocValue:
    """An immutable indicator value.

    - ``raw`` is exactly what the user supplied.
    - ``normalized`` is the lower-cased, refanged form used as the cache /
      history key.
    - ``ioc_type`` is the type detected for the value.

    Instances are normally produced by
    :class:`~ioc_enricher.domain.services.ioc_detector.IocDetector`, which fills
    in ``normalized`` and ``ioc_type``.
    """

    raw: str
    normalized: str
    ioc_type: IocType

    def __post_init__(self) -> None:
        if not self.raw or not self.raw.strip():
            raise InvalidIocValueError("IOC value cannot be empty")

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.normalized
