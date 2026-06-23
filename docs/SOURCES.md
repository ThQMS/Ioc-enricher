# Sources

Each source is an adapter over `BaseSource`. The composition root
(`build_container`) constructs each source with a pre-configured
`RateLimitedClient` (base auth headers/params + a sliding-window rate budget of
`requests` per `window_seconds`) and only builds sources whose API key is
present (IPinfo is always built — its token is optional). At enrichment time a
source is queried only when it `supports()` the IOC type. Sources run
concurrently, and a source's `enrich()` **never raises** — any failure is
returned as a `SourceResult` with `success=False` and an `error` message.

Every source returns a normalized `SourceResult` with:

- **source_name** — the source identifier
- **success** — `True` if the query completed (including "not found")
- **raw_score** — its own 0–100 signal, or `None` for context-only sources
- **data** — the source-specific fields we keep (includes a one-line `summary`)
- **error** — the failure reason when `success` is `False`
- **cached** — whether the result was served from the local cache

### Consolidation & weighting

`RiskScorer.calculate()` produces the final 0–100 score as a **weighted mean**
of the sources that returned a `raw_score`. Weights reflect historical
reliability:

| Source | Weight |
| --- | --- |
| VirusTotal | 0.50 |
| AbuseIPDB | 0.30 |
| Shodan | 0.20 |
| (any other) | 0.10 |

Sources with no `raw_score` (IPinfo, or a "not found" response) are excluded
from the calculation — they add context without moving the number. The final
score maps to a classification band (`CLEAN`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`);
see [IOC_TYPES.md](IOC_TYPES.md#risk-classification). `RiskScorer.explain()`
returns a human-readable breakdown of each source's contribution.

---

## VirusTotal

- **What:** aggregates 70+ antivirus engines and URL/file scanners.
- **Module:** `infrastructure/sources/virustotal.py`
- **Supports:** IPv4, IPv6, domain, URL, MD5, SHA1, SHA256
- **API:** v3 (`https://www.virustotal.com/api/v3`), header `x-apikey`
- **Docs:** <https://docs.virustotal.com/reference/overview>
- **Get a free key:** sign up at <https://www.virustotal.com/gui/join-us>, then
  copy the key from your profile → *API key*. Set `VIRUSTOTAL_API_KEY`.
- **Rate limit (free tier):** 4 requests/min, 500/day → `requests=4, window_seconds=60`
- **Cache TTL:** 1h
- **Returns:** `last_analysis_stats` (malicious / suspicious / harmless /
  undetected engine counts), total engines
- **raw_score:** `(malicious + 0.5 × suspicious) / total_engines × 100`
- **Consolidation weight:** `0.50` — broad, multi-engine aggregation
- **Notes:** A `404` returns a successful result with `raw_score=0` (unknown to
  VT). `401`/`429` return explicit error results. URL ids are the unpadded
  URL-safe base64 of the URL.

## AbuseIPDB

- **What:** crowdsourced database of IPs reported for abusive activity.
- **Module:** `infrastructure/sources/abuseipdb.py`
- **Supports:** IPv4, IPv6
- **API:** v2 `check` (`https://api.abuseipdb.com/api/v2/check`), header `Key`
- **Docs:** <https://docs.abuseipdb.com/>
- **Get a free key:** register at <https://www.abuseipdb.com/register>, then
  *Account → API*. Set `ABUSEIPDB_API_KEY`.
- **Rate limit (free tier):** 1,000 checks/day → `requests=1000, window_seconds=86400`
- **Cache TTL:** 6h
- **Returns:** `abuseConfidenceScore` (already 0–100), `totalReports`,
  `countryCode`, `isp`, `domain`, `usageType`, `isWhitelisted`
- **raw_score:** uses `abuseConfidenceScore` directly
- **summary:** `Confidence score {score}%, {totalReports} reports from {countryCode}`
- **Consolidation weight:** `0.30` — crowdsourced abuse reports; can lag or
  carry false positives for shared infrastructure
- **Notes:** queried with `maxAgeInDays=90`.

## Shodan

- **What:** a search engine for Internet-exposed hosts/services.
- **Module:** `infrastructure/sources/shodan.py`
- **Supports:** IPv4 (IPv6 coverage is poor, so it is intentionally excluded)
- **API:** `host` (`https://api.shodan.io/shodan/host/{ip}`), `key` query param
- **Docs:** <https://developer.shodan.io/api>
- **Get a free key:** create an account at <https://account.shodan.io/register>;
  the API key is on your account dashboard. Set `SHODAN_API_KEY`. (Host lookups
  may require a paid membership or query credits.)
- **Rate limit:** plan-dependent → `requests=1, window_seconds=1`
- **Cache TTL:** 24h
- **Returns:** open `ports`, `vulns` (CVEs), `org`, `os`, `country_name`,
  `hostnames`
- **raw_score:** `min(50, 10 × #ports) + min(50, 20 × #CVEs)` (0–100)
- **Consolidation weight:** `0.20` — Shodan is an *exposure* scanner, not a
  reputation feed: open ports/CVEs raise suspicion but absence of data is not
  "clean"
- **Notes:** A `404` returns a successful result with `raw_score=0` (no Shodan
  record). **The free Shodan tier does not return the `vulns` field**, so the
  CVE component is effectively 0 unless on a paid plan.

## IPinfo

- **What:** IP geolocation and ASN/ownership context (not a reputation feed).
- **Module:** `infrastructure/sources/ipinfo.py`
- **Supports:** IPv4, IPv6, **domain** (resolved to an IP via async DNS first)
- **API:** `https://ipinfo.io/{ip}/json`, optional `token` query param
- **Docs:** <https://ipinfo.io/developers>
- **Get a free token:** optional — works anonymously at a lower limit. For more,
  sign up at <https://ipinfo.io/signup> and copy the token. Set `IPINFO_TOKEN`.
- **Rate limit:** ~50k/month with a free token → configured `requests=5, window_seconds=1`
- **Cache TTL:** 12h
- **Returns:** `ip`, `city`, `region`, `country`, `org` (ASN), `timezone`,
  `is_bogon`, `hostname`
- **summary:** `{city}, {country} — {org}`
- **raw_score:** `None` — **context only**, never affects the risk score, but
  enriches the report with geolocation and ASN ownership
- **Notes:** the only source built without an API key. For a domain it resolves
  to the first A/AAAA record and queries that IP, keeping the resolved IP in
  `data["ip"]`.

---

## Adding a source

1. Subclass `BaseSource` in `infrastructure/sources/` and set the `name` and
   `supported_types` class attributes.
2. Implement `enrich(ioc: IocValue) -> SourceResult`. Guard the supported type,
   wrap the request in `try/except` and convert any failure into
   `self._error_result(...)` so it **never raises**.
3. In `build_container` (`presentation/cli/commands.py`), construct a
   `RateLimitedClient` with the right base auth (headers or `params`) and rate
   budget, inject it into the source, and add the source to
   `IocType.supported_sources()`.
4. Add a consolidation weight to `RiskScorer._WEIGHTS` (defaults to `0.10` if
   unlisted) and a cache TTL to `DEFAULT_SOURCE_TTLS`.
5. Document its limits, fields, and weight here.
