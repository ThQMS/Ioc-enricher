# ioc-enricher

[![CI](https://github.com/your-user/ioc-enricher/actions/workflows/ci.yml/badge.svg)](https://github.com/your-user/ioc-enricher/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Code style: ruff](https://img.shields.io/badge/style-ruff-261230.svg)](https://github.com/astral-sh/ruff)

> 🎓 **Projeto de estudo** (pós-graduação em Blue Team). Construído com qualidade
> de produção — arquitetura limpa, tipagem estrita e CI — mas destinado a uso
> educacional. Substitua `your-user` pelos seus dados do GitHub ao publicar.

## Overview

CLI para enriquecimento de IOCs (indicators of compromise) com múltiplas fontes
de Threat Intelligence. Recebe um IP, domínio, URL ou hash de arquivo, detecta o
tipo automaticamente, consulta as fontes aplicáveis em paralelo (respeitando o
rate limit de cada uma), faz cache dos resultados e consolida tudo em um único
score de risco (0–100), além de guardar o histórico localmente.

Desenvolvido durante pós-graduação em Blue Team, para uso educacional.

```text
$ ioc-enricher enrich 8.8.8.8
╭───────────────────────── IOC Enrichment Result ─────────────────────────╮
│ 8.8.8.8  CLEAN  Score: 0/100  Type: IPv4 Address  live                   │
╰──────────────────────────────────────────────────────────────────────────╯
 Source         Score    Summary                                    Cached
 virustotal     0        0 of 86 engines flagged as malicious
 abuseipdb      0        Confidence score 0%, 0 reports from US
 shodan         0        2 open ports, 0 CVEs found
 ipinfo         N/A      Mountain View, US — AS15169 Google LLC
```

## Fontes suportadas

| Fonte | Tipos | Rate limit (free) | Dados retornados |
| --- | --- | --- | --- |
| VirusTotal | IPs, domínio, URL, MD5/SHA1/SHA256 | 4/min, 500/dia | contagem de engines (malicious/suspicious/harmless), reputação |
| AbuseIPDB | IPv4, IPv6 | 1.000/dia | abuseConfidenceScore, total de reports, país, ISP |
| Shodan | IPv4 | depende do plano | portas abertas, CVEs, org, OS, hostnames |
| IPinfo | IPv4, IPv6, domínio | ~50k/mês (token) | geolocalização, ASN/org (contexto, sem score) |

Detalhes em [docs/SOURCES.md](docs/SOURCES.md). A consolidação é uma média
ponderada (VirusTotal 0.50, AbuseIPDB 0.30, Shodan 0.20); IPinfo é contexto e
não afeta o score.

## Instalação e configuração

Requer Python 3.11+.

```bash
pip install -e ".[dev]"      # instalação editável com ferramentas de dev
cp .env.example .env         # adicione suas API keys
```

As variáveis são lidas do ambiente ou de um `.env` na raiz. Toda fonte sem chave
configurada é simplesmente ignorada; o IPinfo funciona sem token.

| Variável | Default | Função |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | – | chave do VirusTotal v3 |
| `ABUSEIPDB_API_KEY` | – | chave do AbuseIPDB |
| `SHODAN_API_KEY` | – | chave do Shodan |
| `IPINFO_TOKEN` | – | token do IPinfo (opcional) |
| `DB_PATH` | `~/.ioc-enricher/history.db` | arquivo SQLite do histórico |
| `CACHE_DB_PATH` | `~/.ioc-enricher/cache.db` | arquivo SQLite do cache |
| `CACHE_TTL_SECONDS` | `86400` | TTL de cache padrão |
| `HTTP_TIMEOUT_SECONDS` | `20.0` | timeout por requisição |
| `LOG_LEVEL` | `INFO` | verbosidade do log |

## Uso

```bash
ioc-enricher enrich 8.8.8.8
ioc-enricher enrich malicious.com --format json
ioc-enricher enrich 1.2.3.4 --sources virustotal --sources abuseipdb
ioc-enricher enrich 1.2.3.4 --force-refresh

ioc-enricher batch --file iocs.txt --output report.csv
ioc-enricher batch --iocs 8.8.8.8 --iocs malicious.com

ioc-enricher history --min-score 50
ioc-enricher history --type ipv4 --since 24

ioc-enricher clear-cache              # limpa todo o cache
ioc-enricher clear-cache --ioc 8.8.8.8
```

Também disponível como módulo: `python -m ioc_enricher enrich 8.8.8.8`.

## Arquitetura

Arquitetura limpa / hexagonal em quatro camadas. A regra de dependência aponta
para dentro: camadas externas dependem das internas, nunca o contrário.

```mermaid
flowchart LR
    P[presentation<br/>CLI + formatters] --> A[application<br/>use cases]
    A --> D[domain<br/>entities · value objects<br/>detector · scorer]
    I[infrastructure<br/>sources · cache · repository] --> D
```

Detalhes em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); os tipos de IOC
suportados e a detecção automática em [docs/IOC_TYPES.md](docs/IOC_TYPES.md).

## Desenvolvimento

```bash
pytest                 # suíte de testes com cobertura
ruff check .           # lint (E, W, F, I, N, UP, S/bandit)
mypy ioc_enricher      # checagem de tipos estrita
```

## Docker

```bash
docker build -t ioc-enricher .
docker run --rm -v "$PWD/data:/data" --env-file .env ioc-enricher enrich 8.8.8.8
```

## Disclaimer

Uso educacional. As APIs externas têm seus próprios termos de uso e limites —
respeite-os. Use apenas em operações de segurança **autorizadas** (resposta a
incidentes, pesquisa, threat hunting).

## Contributing & License

Contribuições são bem-vindas — veja [CONTRIBUTING.md](CONTRIBUTING.md),
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) e a política de
[segurança](SECURITY.md). Licenciado sob os termos da licença
[MIT](LICENSE) © 2026 Thiago Henrique.
