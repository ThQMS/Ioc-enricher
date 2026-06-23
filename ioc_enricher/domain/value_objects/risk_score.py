"""A 0-100 risk score with a human-readable classification band."""

from __future__ import annotations

from dataclasses import dataclass

# Classification bands and their Rich terminal colors.
_COLORS: dict[str, str] = {
    "CRITICAL": "red",
    "HIGH": "orange3",
    "MEDIUM": "yellow",
    "LOW": "blue",
    "CLEAN": "green",
}


@dataclass(frozen=True, slots=True)
class RiskScore:
    """An integer score in the inclusive range [0, 100]."""

    value: int  # 0-100

    def __post_init__(self) -> None:
        if not 0 <= self.value <= 100:
            raise ValueError(f"RiskScore must be 0-100, got {self.value}")

    @classmethod
    def from_value(cls, value: float) -> RiskScore:
        """Build a score from a float, clamping to [0, 100] and rounding."""
        clamped = max(0.0, min(100.0, value))
        return cls(value=round(clamped))

    @property
    def classification(self) -> str:
        """Qualitative band derived from the numeric score."""
        if self.value >= 75:
            return "CRITICAL"
        if self.value >= 50:
            return "HIGH"
        if self.value >= 25:
            return "MEDIUM"
        if self.value > 0:
            return "LOW"
        return "CLEAN"

    @property
    def color(self) -> str:
        """Rich color name for this score's classification."""
        return _COLORS[self.classification]

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"{self.value}/100 ({self.classification})"
