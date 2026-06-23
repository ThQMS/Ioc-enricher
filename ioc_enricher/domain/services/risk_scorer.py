"""Consolidate per-source scores into a single weighted risk score."""

from __future__ import annotations

from ioc_enricher.domain.value_objects.risk_score import RiskScore
from ioc_enricher.domain.value_objects.source_result import SourceResult


class RiskScorer:
    """
    Consolida scores de múltiplas fontes em um score único.
    Cada fonte tem peso diferente baseado em confiabilidade histórica.

    Pesos (soma = 1.0):
      VirusTotal: 0.50  (mais fontes internas, mais confiável)
      AbuseIPDB:  0.30  (crowd-sourced, boa cobertura de IPs maliciosos)
      Shodan:     0.20  (infra exposição — não é score de malícia diretamente)
    """

    _WEIGHTS: dict[str, float] = {
        "virustotal": 0.50,
        "abuseipdb": 0.30,
        "shodan": 0.20,
    }

    def calculate(self, source_results: list[SourceResult]) -> RiskScore:
        successful = [s for s in source_results if s.success and s.raw_score is not None]

        if not successful:
            return RiskScore(0)

        weighted_sum = 0.0
        weight_total = 0.0

        for result in successful:
            raw_score = result.raw_score
            if raw_score is None:  # pragma: no cover - filtered above
                continue
            weight = self._WEIGHTS.get(result.source_name, 0.1)
            weighted_sum += raw_score * weight
            weight_total += weight

        if weight_total == 0:
            return RiskScore(0)

        final_score = round(weighted_sum / weight_total)
        return RiskScore(max(0, min(100, final_score)))

    def explain(self, source_results: list[SourceResult]) -> list[str]:
        """Retorna explicação legível do cálculo para incluir no relatório."""
        lines = []
        for r in source_results:
            if r.success and r.raw_score is not None:
                w = self._WEIGHTS.get(r.source_name, 0.1)
                lines.append(f"{r.source_name}: score={r.raw_score}, weight={w:.0%}")
        return lines
