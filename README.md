# ioc-enricher

[![CI](https://github.com/ThQMS/Ioc-enricher/actions/workflows/ci.yml/badge.svg)](https://github.com/ThQMS/Ioc-enricher/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Code style: ruff](https://img.shields.io/badge/style-ruff-261230.svg)](https://github.com/astral-sh/ruff)
[![Checked with mypy](https://img.shields.io/badge/mypy-strict-2a6db2.svg)](https://mypy-lang.org/)

CLI de **enriquecimento de IOCs** (indicators of compromise) que consulta
múltiplas fontes de Threat Intelligence, consolida tudo em um único score de
risco (0–100) e guarda o histórico localmente.

> 🎓 **Projeto de estudo** (pós-graduação em Blue Team). Construído com qualidade
> de produção — arquitetura limpa, tipagem estrita, testes e CI — mas destinado
> a uso educacional.

---

## Índice

- [Visão geral](#visão-geral)
- [Funcionalidades](#funcionalidades)
- [Como funciona](#como-funciona)
- [Fontes suportadas](#fontes-suportadas)
- [Tipos de IOC](#tipos-de-ioc)
- [Instalação](#instalação)
- [Configuração](#configuração)
- [Uso](#uso)
- [Score de risco](#score-de-risco)
- [Arquitetura](#arquitetura)
- [Estrutura do projeto](#estrutura-do-projeto)
- [Testes e qualidade](#testes-e-qualidade)
- [Docker](#docker)
- [Limitações](#limitações)
- [Contribuindo](#contribuindo)
- [Licença](#licença)
- [Disclaimer](#disclaimer)

---

## Visão geral

Você passa um **IP, domínio, URL ou hash de arquivo**; a ferramenta detecta o
tipo automaticamente, consulta em paralelo todas as fontes que suportam aquele
tipo (respeitando o rate limit de cada uma), faz cache dos resultados brutos e
devolve um veredito consolidado de risco — no terminal, em JSON ou CSV. Cada
enriquecimento é gravado em um histórico local consultável.

Casos de uso típicos: triagem de alertas (SOC/Blue Team), resposta a
incidentes, threat hunting e enriquecimento de listas de IOCs.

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

## Funcionalidades

- 🔎 **Detecção automática de tipo** — IPv4, IPv6, domínio, URL, MD5, SHA1,
  SHA256 (com *refang* de valores defanged, ex.: `hxxp://evil[.]com`).
- 🌐 **Múltiplas fontes** — VirusTotal, AbuseIPDB, Shodan e IPinfo, consultadas
  concorrentemente.
- 📊 **Score consolidado** — média ponderada por confiabilidade da fonte, com
  classificação (`CLEAN`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`).
- ⚡ **Cache com TTL por fonte** — evita estourar rate limits ao repetir
  consultas; arquivo separado do histórico.
- 🗂️ **Histórico persistente** — todo enriquecimento é salvo e pode ser
  filtrado por tipo, score mínimo e janela de tempo.
- 🧱 **Rate limiting** — janela deslizante configurada por fonte.
- 🖥️ **Saída flexível** — tabelas `rich` no terminal, ou `json`/`csv` para
  pipelines e relatórios (`--output`).
- 🧩 **Extensível** — adicionar uma fonte é criar uma subclasse de `BaseSource`.

## Como funciona

```text
valor bruto ─▶ detecção do tipo ─▶ seleção das fontes que suportam o tipo
   ─▶ (cache hit? devolve) ou (consulta a fonte ─▶ grava no cache)
   ─▶ consolidação do score ─▶ persiste no histórico ─▶ formata a saída
```

1. **Detecção** (`IocDetector`) — IP → hash → URL → domínio; nada bate → `UNKNOWN`.
2. **Seleção** — só as fontes que suportam o tipo (e que têm chave) são chamadas.
3. **Cache** — chave `(ioc, fonte)`; em *hit* não há requisição de rede.
4. **Consolidação** (`RiskScorer`) — média ponderada dos scores das fontes.
5. **Persistência** — resultado salvo no SQLite de histórico.
6. **Apresentação** — `rich`/`json`/`csv`, com avisos (ex.: tipo desconhecido).

## Fontes suportadas

| Fonte | Tipos | Rate limit (free) | Peso | Dados retornados |
| --- | --- | --- | :---: | --- |
| **VirusTotal** | IPs, domínio, URL, MD5/SHA1/SHA256 | 4/min, 500/dia | 0.50 | contagem de engines (malicious/suspicious/harmless), reputação |
| **AbuseIPDB** | IPv4, IPv6 | 1.000/dia | 0.30 | abuseConfidenceScore, total de reports, país, ISP |
| **Shodan** | IPv4 | depende do plano | 0.20 | portas abertas, CVEs, org, OS, hostnames |
| **IPinfo** | IPv4, IPv6, domínio | ~50k/mês (token) | — | geolocalização, ASN/org (contexto, **sem score**) |

O IPinfo é fonte de **contexto** e não move o score. Como obter cada chave,
limites e confiabilidade: **[docs/SOURCES.md](docs/SOURCES.md)**.

## Tipos de IOC

| Tipo | Exemplo | Detecção |
| --- | --- | --- |
| IPv4 / IPv6 | `8.8.8.8`, `2001:db8::1` | `ipaddress` |
| Domínio | `malicious.example.com` | regex de hostname + TLD |
| URL | `https://evil.com/x` | começa com `http(s)://` |
| MD5 / SHA1 / SHA256 | 32 / 40 / 64 hex | tamanho do hash |

Casos de borda (IP privado, loopback, hash inválido, defang) em
**[docs/IOC_TYPES.md](docs/IOC_TYPES.md)**.

## Instalação

Requer **Python 3.11+**.

```bash
git clone https://github.com/ThQMS/Ioc-enricher.git
cd Ioc-enricher
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"            # use ".[dev]" para as ferramentas de dev
cp .env.example .env               # adicione suas API keys
```

## Configuração

As variáveis são lidas do ambiente ou de um `.env` na raiz. Toda fonte sem
chave configurada é simplesmente ignorada; o IPinfo funciona sem token.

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
# Enriquecer um único IOC (tipo detectado automaticamente)
ioc-enricher enrich 8.8.8.8
ioc-enricher enrich malicious.com --format json
ioc-enricher enrich d41d8cd98f00b204e9800998ecf8427e

# Restringir fontes / ignorar cache / salvar em arquivo
ioc-enricher enrich 1.2.3.4 --sources virustotal --sources abuseipdb
ioc-enricher enrich 1.2.3.4 --force-refresh
ioc-enricher enrich 1.2.3.4 --format csv --output report.csv

# Lote: de um arquivo (um IOC por linha; '#' = comentário) e/ou inline
ioc-enricher batch --file iocs.txt --concurrent 3
ioc-enricher batch --iocs 8.8.8.8 --iocs malicious.com

# Histórico, com filtros
ioc-enricher history --min-score 50
ioc-enricher history --type ipv4 --since 24 --limit 50

# Cache
ioc-enricher clear-cache              # limpa todo o cache (pede confirmação)
ioc-enricher clear-cache --ioc 8.8.8.8
```

Também disponível como módulo: `python -m ioc_enricher enrich 8.8.8.8`.

Saída `--format json` (resumida), ideal para pipelines:

```json
{
  "ioc": "8.8.8.8",
  "type": "ipv4",
  "risk_score": 0,
  "classification": "CLEAN",
  "is_malicious": false,
  "sources": [{ "source": "ipinfo", "success": true, "raw_score": null }]
}
```

> Nas saídas `json`/`csv`, os avisos (ex.: tipo desconhecido) vão para o
> **stderr**, mantendo o `stdout` estruturado e fácil de canalizar.

## Score de risco

O `RiskScore` (0–100) é a média ponderada dos `raw_score` das fontes que
produzem score, mapeada para uma classificação e cor:

| Score | Classificação | Cor |
| --- | --- | --- |
| 0 | `CLEAN` | verde |
| 1–24 | `LOW` | azul |
| 25–49 | `MEDIUM` | amarelo |
| 50–74 | `HIGH` | laranja |
| 75–100 | `CRITICAL` | vermelho |

`is_malicious` é verdadeiro a partir de 50.

## Arquitetura

Arquitetura limpa / hexagonal em quatro camadas. A regra de dependência aponta
para dentro: camadas externas dependem das internas, nunca o contrário.

```mermaid
flowchart LR
    P[presentation<br/>CLI + formatters] --> A[application<br/>use cases]
    A --> D[domain<br/>entities · value objects<br/>detector · scorer]
    I[infrastructure<br/>sources · cache · repository] --> D
```

- **domain** — regra de negócio pura: entidades, value objects, detector e
  scorer. Sem I/O, sem SDKs.
- **application** — use cases que orquestram domínio + portas (command/query).
- **infrastructure** — adapters: fontes HTTP, cache e repositório SQLite.
- **presentation** — CLI (Click) e formatters de saída.

Detalhes e o fluxo de dados em **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## Estrutura do projeto

```text
ioc_enricher/
├── domain/            # entidades, value objects, detector, scorer, portas
├── application/       # use cases (enrich, batch, history, export)
├── infrastructure/    # sources, cache, database, http client
└── presentation/      # CLI + formatters (rich/json/csv)
tests/                 # domain / application / infrastructure
docs/                  # ARCHITECTURE, SOURCES, IOC_TYPES
```

## Testes e qualidade

O CI roda exatamente estes passos (em Python 3.11 e 3.12); todos precisam
passar:

```bash
ruff format --check .       # formatação
ruff check .                # lint (E, W, F, I, N, UP, S/bandit)
mypy ioc_enricher tests     # tipos (strict)
pytest                      # testes + cobertura
```

A suíte usa `respx` para mockar HTTP e SQLite em memória — nenhuma chamada de
rede real nos testes.

## Docker

```bash
docker build -t ioc-enricher .
docker run --rm -v "$PWD/data:/data" --env-file .env ioc-enricher enrich 8.8.8.8
```

A imagem persiste `history.db` e `cache.db` no volume `/data`.

## Limitações

- Por ser projeto de estudo, as heurísticas de score são simples e os pesos das
  fontes são fixos (não calibrados com dados reais).
- A consulta de host do Shodan e o campo `vulns` podem exigir plano pago.
- O acesso ao SQLite é síncrono (adequado a um CLI de baixo volume).

## Contribuindo

Contribuições e sugestões são bem-vindas — veja
**[CONTRIBUTING.md](CONTRIBUTING.md)** e o
**[Código de Conduta](CODE_OF_CONDUCT.md)**. Para vulnerabilidades, siga a
**[Política de Segurança](SECURITY.md)** (não abra issue pública).

## Licença

Distribuído sob a licença **[MIT](LICENSE)** © 2026 Thiago Henrique.

## Disclaimer

Uso educacional. As APIs externas têm seus próprios termos de uso e limites —
respeite-os. Utilize apenas em operações de segurança **autorizadas**.
