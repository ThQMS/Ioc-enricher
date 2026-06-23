# Changelog

Todas as mudanças relevantes deste projeto são documentadas aqui.

O formato segue [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e o
projeto adota [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [Unreleased]

## [1.0.0] - 2026-06-23

### Added

- Detecção automática de tipo de IOC (IPv4, IPv6, domínio, URL, MD5, SHA1,
  SHA256) com normalização e *refang* de valores defanged.
- Fontes de enriquecimento: **VirusTotal**, **AbuseIPDB**, **Shodan** e
  **IPinfo**, com cliente HTTP assíncrono e rate limiting por janela deslizante.
- Score de risco consolidado (0–100) por média ponderada e classificação
  (`CLEAN`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`).
- Cache em SQLite com TTL por fonte e histórico persistido (arquivos separados:
  `DB_PATH` e `CACHE_DB_PATH`).
- CLI (`enrich`, `batch`, `history`, `clear-cache`) com saída `rich`/`json`/`csv`
  e exportação para arquivo (`--output`).
- Arquitetura limpa em quatro camadas; documentação em `docs/`
  (`ARCHITECTURE.md`, `SOURCES.md`, `IOC_TYPES.md`).
- Quality gate: `ruff format`, `ruff` (lint), `mypy --strict`, `pytest` (75
  testes) e empacotamento com Docker.

[Unreleased]: https://github.com/your-user/ioc-enricher/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/your-user/ioc-enricher/releases/tag/v1.0.0
