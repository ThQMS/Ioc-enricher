"""The outcome of querying a single enrichment source for one IOC."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class SourceResult:
    """Normalized result returned by a single source.

    - ``raw_score`` is the source's own 0-100 signal (``None`` when the source
      provides context only, e.g. IPinfo, or when the indicator was not found).
    - ``data`` holds the source-specific payload we keep.
    - ``success`` is ``False`` for skipped or errored queries; ``error`` then
      carries the reason.
    """

    source_name: str
    success: bool
    raw_score: int | None  # score original da fonte (0-100 normalizado)
    data: dict[str, Any]  # dados brutos retornados pela fonte
    error: str | None = None
    cached: bool = False
    queried_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def summary(self) -> str:
        # resumo de 1 linha para display rápido no terminal
        if not self.success:
            return f"Error: {self.error}"
        summary = self.data.get("summary")
        return summary if isinstance(summary, str) else "No summary available"

    # --- convenience constructors ----------------------------------------------

    @classmethod
    def skipped(cls, source_name: str, reason: str) -> SourceResult:
        """A query that was not attempted (missing key / unsupported type)."""
        return cls(
            source_name=source_name,
            success=False,
            raw_score=None,
            data={},
            error=reason,
        )

    @classmethod
    def failed(cls, source_name: str, error: str) -> SourceResult:
        """A query that was attempted but errored."""
        return cls(
            source_name=source_name,
            success=False,
            raw_score=None,
            data={},
            error=error,
        )

    @classmethod
    def not_found(cls, source_name: str) -> SourceResult:
        """A successful query for an indicator the source has no record of.

        Recorded as a success with no score, so a 404 neither lowers nor raises
        the consolidated risk.
        """
        return cls(
            source_name=source_name,
            success=True,
            raw_score=None,
            data={"found": False, "summary": "not found"},
        )
