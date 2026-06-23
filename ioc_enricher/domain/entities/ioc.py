"""The IOC entity: an indicator value with its automatically detected type."""

from __future__ import annotations

from dataclasses import dataclass

from ioc_enricher.domain.value_objects.ioc_type import IocType
from ioc_enricher.domain.value_objects.ioc_value import IocValue


@dataclass(frozen=True, slots=True)
class Ioc:
    """An indicator of compromise.

    Wraps an :class:`IocValue` (which already carries the normalized form and
    detected type) and exposes convenient accessors. Construct via
    :meth:`detect`, which runs the
    :class:`~ioc_enricher.domain.services.ioc_detector.IocDetector`.
    """

    value: IocValue

    @classmethod
    def detect(cls, raw: str) -> Ioc:
        """Parse ``raw`` and detect its type.

        The detector is imported lazily to avoid a circular import between the
        entity and the service.
        """
        from ioc_enricher.domain.services.ioc_detector import IocDetector

        return cls(value=IocDetector().detect(raw))

    @property
    def type(self) -> IocType:
        """The detected IOC type."""
        return self.value.ioc_type

    @property
    def normalized(self) -> str:
        """Canonical string form used as the cache / history key."""
        return self.value.normalized

    @property
    def is_known(self) -> bool:
        """Whether the type was successfully recognized."""
        return self.value.ioc_type is not IocType.UNKNOWN

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.value.raw} ({self.type})"
