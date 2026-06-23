# Architecture

`ioc-enricher` is structured as a clean / hexagonal architecture. The guiding
rule is the **dependency rule**: source-code dependencies only ever point
*inward*, toward the domain. The domain knows nothing about HTTP, SQLite, or
Click.

```
┌─────────────────────────────────────────────────────────────┐
│ presentation  (Click CLI, Rich/JSON/CSV formatters)         │
│   └── depends on ──► application                            │
├─────────────────────────────────────────────────────────────┤
│ application   (use cases: enrich, batch, history, export)   │
│   └── depends on ──► domain  (+ infrastructure ports)       │
├─────────────────────────────────────────────────────────────┤
│ domain        (entities, value objects, services, ports)    │
│   └── depends on ──► nothing (pure Python stdlib)           │
├─────────────────────────────────────────────────────────────┤
│ infrastructure (HTTP sources, SQLite cache + repository)    │
│   └── implements ──► domain ports                           │
└─────────────────────────────────────────────────────────────┘
```

## Layers

### Domain (`ioc_enricher/domain`)

Pure business logic with no I/O and no third-party runtime dependencies.

- **value_objects/**
  - `IocType` — a `StrEnum` of supported types (`IPV4`, `IPV6`, `DOMAIN`,
    `URL`, `MD5`, `SHA1`, `SHA256`, plus `UNKNOWN`). Exposes `label()` and the
    canonical `supported_sources()` capability map.
  - `IocValue` — an immutable `(raw, normalized, ioc_type)` triple. The
    detector "refangs" defanged inputs (`hxxp://evil[.]com`) when building it.
    This is the primary IOC type passed through the enrichment pipeline.
  - `RiskScore` — an integer `0–100` with a `classification` band
    (`CLEAN/LOW/MEDIUM/HIGH/CRITICAL`) and a Rich `color`.
  - `SourceResult` — a normalized result from one source: `source_name`,
    `success`, `raw_score` (`0–100` or `None`), `data` (with a `summary`),
    `error`, `cached`, `queried_at`.
- **entities/**
  - `EnrichmentResult` — the consolidated result across all sources: `id`,
    `ioc` (an `IocValue`), `risk_score`, `source_results`, `queried_at`,
    `from_cache`, `error_sources`; plus `is_malicious` / `successful_sources`.
  - `Ioc` — a thin convenience wrapper over `IocValue` (`Ioc.detect(raw)`),
    kept for ergonomics; the pipeline itself operates on `IocValue`.
- **services/**
  - `IocDetector` — detects the type from a raw value (IP → hash → URL →
    domain) and returns a complete `IocValue` (`UNKNOWN` if nothing matches).
  - `RiskScorer` — `calculate()` consolidates per-source `raw_score`s into one
    weighted-mean score (per-source weights in `_WEIGHTS`); `explain()` returns
    a readable breakdown.
- **repositories/**
  - `EnrichmentRepositoryInterface` — abstract async persistence port
    (`save`, `find_all`), implemented in infrastructure.

### Application (`ioc_enricher/application`)

Use cases orchestrate the domain and the infrastructure ports. They contain no
business rules of their own — they wire steps together. Each takes a typed
**command/query** object and returns a typed result.

- `EnrichIocUseCase` — `EnrichIocCommand(raw_value, force_refresh, sources)` →
  `EnrichIocResult(result, warnings)`. Detects the type, filters supporting
  sources (optionally to a named subset), checks cache / fans out concurrently,
  scores, and persists. An undetectable type yields a **warning** (not an
  error) and an empty source set.
- `BatchEnrichUseCase` — `BatchEnrichCommand(raw_values, max_concurrent, …)` →
  `list[EnrichIocResult]`, running `EnrichIocUseCase` under a semaphore.
- `GetHistoryUseCase` — `GetHistoryQuery(limit, ioc_type, min_risk_score,
  since_hours)` → filtered `list[EnrichmentResult]` (newest first) via the
  repository's `find_all`.
- `ExportReport` — renders results to a file via an injected `Formatter`.

### Infrastructure (`ioc_enricher/infrastructure`)

Concrete adapters for the outside world.

- **http/** `RateLimitedClient` — an `httpx.AsyncClient` wrapper with a
  sliding-window limiter (`requests` per `window_seconds`) plus base
  `headers`/`params` for auth. One client is built per source by the
  composition root and **injected** into the source.
- **sources/** `BaseSource` + `VirusTotalSource`, `AbuseIPDBSource`,
  `ShodanSource`, `IpInfoSource`. A source declares `name` / `supported_types`
  (class attributes) and takes its `RateLimitedClient` via the constructor. Its
  `enrich(IocValue)` **never raises** — it guards the supported type and
  converts any error into a `SourceResult(success=False, …)` so one failing
  source never aborts a run.
- **cache/** `SqliteCache` — caches raw `SourceResult`s in `ioc_cache` keyed on
  `(ioc_value, source_name)` with a per-source TTL; `invalidate(ioc_value)`
  drops every source's entry for an IOC.
- **database/** `Database` (connection + WAL), `migrations` (versioned via
  `PRAGMA user_version`), and `SqliteEnrichmentRepository`.

### Presentation (`ioc_enricher/presentation`)

- **cli/** `commands.py` — the Click command group (`enrich`, `batch`,
  `history`, `clear-cache`) and the composition root (`build_container`) that
  wires every dependency from `Settings`. Each command builds a use-case
  command/query, runs it via `Container.run`, and dispatches to a formatter.
- **output/**
  - `RichFormatter` — terminal rendering: `format_single` (panel + per-source
    table + warnings), `format_batch` (one row per IOC), `format_history`
    (history table); plus `render() -> str` for the `Formatter` protocol /
    `--output` file export.
  - `JsonFormatter`, `CsvFormatter` — string rendering via `render`.

For `--output`, the CLI reuses `ExportReport` (mapping `rich → TEXT`,
`json → JSON`, `csv → CSV`). For JSON/CSV to stdout, warnings are written to
stderr so the structured output stays clean.

## Data flow for `enrich`

1. The CLI builds a `Container` from `Settings` (API keys, paths, TTLs).
2. `EnrichIocUseCase.execute(command)` calls `IocDetector().detect(raw)` → an
   `IocValue` (an `UNKNOWN` type adds a warning instead of raising).
3. Supporting sources are selected (optionally narrowed to `command.sources`).
4. For each source: unless `force_refresh`, check `SqliteCache`; on miss, call
   `source.enrich(ioc)` through the `RateLimitedClient`, then cache successes.
5. `RiskScorer.calculate(results)` produces the final weighted `RiskScore`.
6. An `EnrichmentResult` (with a fresh `id`) is persisted via
   `SqliteEnrichmentRepository.save` (async).
7. The use case returns `EnrichIocResult(result, warnings)`; a formatter renders
   it to the terminal or a file.

## Why these boundaries

- **Testability** — the domain and use cases are tested without any network or
  disk (in-memory SQLite + fake sources + `respx` for HTTP).
- **Swappability** — adding a source means adding one `BaseSource` subclass and
  registering it in `build_container`. Swapping SQLite for another store means
  one new `EnrichmentRepository` implementation.
- **Resilience** — error handling lives at the adapter boundary, so partial
  failures degrade gracefully.
