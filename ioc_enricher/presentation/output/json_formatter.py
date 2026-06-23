"""Render results as pretty-printed JSON."""

from __future__ import annotations

import json

from ioc_enricher.domain.entities.enrichment_result import EnrichmentResult
from ioc_enricher.presentation.output.formatter import result_to_dict


class JsonFormatter:
    """Serializes results to a JSON array (or single object when one result)."""

    def __init__(self, *, indent: int = 2, single_object: bool = False) -> None:
        self._indent = indent
        self._single_object = single_object

    def render(self, results: list[EnrichmentResult]) -> str:
        payload = [result_to_dict(r) for r in results]
        if self._single_object and len(payload) == 1:
            return json.dumps(payload[0], indent=self._indent, ensure_ascii=False)
        return json.dumps(payload, indent=self._indent, ensure_ascii=False)
