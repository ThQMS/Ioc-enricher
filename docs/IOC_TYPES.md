# IOC Types & Detection

The tool detects an IOC's type automatically from its raw value via
`IocDetector` (`domain/services/ioc_detector.py`). You never pass the type by
hand. `IocDetector.detect()` returns a fully populated `IocValue` (raw +
normalized + detected `ioc_type`). Detection is **order-sensitive** to avoid
ambiguity — for example, a 64-hex-character string is a SHA-256 hash, never a
domain.

## Detection order

1. **IP address** — parsed with the stdlib `ipaddress` module (IPv4 / IPv6)
2. **File hash** — exact hex-length match (MD5 → SHA1 → SHA256)
3. **URL** — value starts with `http://` or `https://`
4. **Domain** — matches the hostname regex (labels + a valid TLD)

If nothing matches, the type is `IocType.UNKNOWN`. The detector itself never
raises; instead the `EnrichIoc` use case raises `UnknownIocTypeError` for an
UNKNOWN type (the CLI reports a clean error; batch mode skips the value with a
warning).

## Normalization

Before detection, `IocValue.parse` "refangs" common analyst-shared formats so
that defanged IOCs still work:

| Input | Normalized |
| --- | --- |
| `evil[.]com` | `evil.com` |
| `hxxp://bad.tld` | `http://bad.tld` |
| `1.2.3.4[:]443` | `1.2.3.4:443` |
| `user[@]host` | `user@host` |

`Ioc.normalized` further lower-cases hashes, IPs, and domains so they hash to a
single cache/history key regardless of input casing.

## Supported types

| Type | Enum | Example | Detection rule |
| --- | --- | --- | --- |
| IPv4 | `IocType.IPV4` | `8.8.8.8` | `ipaddress.ip_address` → version 4 |
| IPv6 | `IocType.IPV6` | `2001:4860:4860::8888` | `ipaddress.ip_address` → version 6 |
| Domain | `IocType.DOMAIN` | `evil.example.com` | hostname regex, valid TLD, ≤253 chars |
| URL | `IocType.URL` | `https://evil.tld/x` | `urlparse` yields scheme + netloc |
| MD5 | `IocType.MD5` | 32 hex chars | `^[a-fA-F0-9]{32}$` |
| SHA1 | `IocType.SHA1` | 40 hex chars | `^[a-fA-F0-9]{40}$` |
| SHA256 | `IocType.SHA256` | 64 hex chars | `^[a-fA-F0-9]{64}$` |
| Unknown | `IocType.UNKNOWN` | – | nothing else matched |

### Type helpers

`IocType` exposes convenience members used across the codebase:

- `is_ip` — IPv4 or IPv6
- `is_hash` — MD5, SHA1, or SHA256
- `is_network_name` — domain or URL
- `label()` — a human-readable name (e.g. `"IPv4 Address"`)
- `supported_sources()` — the source names that can enrich this type

## Which sources apply to which type

This is the canonical mapping from `IocType.supported_sources()`. A test
(`test_supported_sources_mapping_matches_adapters`) guards it against the
adapters' own `supported_types` so the two never drift apart.

| Type | VirusTotal | AbuseIPDB | Shodan | IPinfo |
| --- | :---: | :---: | :---: | :---: |
| IPv4 | ✅ | ✅ | ✅ | ✅ |
| IPv6 | ✅ | ✅ | – | ✅ |
| Domain | ✅ | – | – | ✅ (resolved to IP) |
| URL | ✅ | – | – | – |
| MD5 / SHA1 / SHA256 | ✅ | – | – | – |

Shodan is restricted to IPv4 (its host API has poor IPv6 coverage). IPinfo
resolves a domain to its first IP before querying. A source that does not
support the detected type is excluded from the run. See
[SOURCES.md](SOURCES.md) for per-source details.

## Edge cases

- **Private / RFC 1918 IPs** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
  are detected as valid `IPV4`/`IPV6`. They enrich fine, but public threat-intel
  sources usually have no data on them — expect `CLEAN`/“not found”. (IPinfo
  flags non-routable addresses via `is_bogon`.)
- **Loopback / link-local** (`127.0.0.1`, `::1`, `169.254.x.x`) are likewise
  valid IPs with no meaningful external reputation.
- **Invalid hashes** — a hex string of the wrong length (e.g. 31 or 33 chars)
  matches no hash pattern and, failing the other rules, becomes `UNKNOWN`.
- **Non-hex “hash-like” strings** — 32 chars containing non-hex characters do
  not match MD5; they may instead match the domain rule or fall through to
  `UNKNOWN`.
- **URLs without a scheme** (`evil.com/path`) are *not* URLs (no `http(s)://`);
  the bare host may match `DOMAIN` while the path is ignored.
- **Defanged input** (`hxxp://evil[.]com`, `1[.]2[.]3[.]4`) is refanged before
  detection, so it classifies as if it were never defanged.
- **`UNKNOWN`** never raises: the enrichment use case records a warning and
  returns a result with no sources (risk `0`).

## Risk classification

The consolidated `RiskScore` (0–100) maps to a classification band and a Rich
color:

| Score | Classification | Color |
| --- | --- | --- |
| 0 | `CLEAN` | green |
| 1–24 | `LOW` | blue |
| 25–49 | `MEDIUM` | yellow |
| 50–74 | `HIGH` | orange3 |
| 75–100 | `CRITICAL` | red |
