# CyberSentinel Architecture

CyberSentinel is a **modular monolith**: one Python package, split into modules
with clear responsibilities, that runs as a single process. This keeps the system
easy to run, test and reason about while still allowing individual modules to be
replaced (for example, swapping the JSON alert source for a Splunk source).

> This document describes the target design. Sections are marked
> **Implemented** or **Planned** so that the document never overstates progress.

## Investigation pipeline

```mermaid
flowchart LR
    A[Alert sources<br/>JSON / JSONL] --> B[ingestion<br/>parse · validate · normalise]
    B --> C[ioc<br/>extract · validate · dedupe]
    C --> D[enrichment<br/>threat-intel providers]
    B --> E[detection<br/>explainable rules]
    D --> E
    B --> F[correlation<br/>shared entities · time windows]
    C --> F
    E --> G[attack<br/>ATT&CK mappings]
    E --> H[reporting<br/>JSON · Markdown]
    F --> H
    G --> H
    I[(storage<br/>SQLite via SQLAlchemy)] -.- B & C & D & E & F & H
    J[api<br/>FastAPI] --> I
    K[frontend<br/>React + TS] --> J
```

## Modules

| Module | Responsibility | Status |
|---|---|---|
| `config` | Environment-based settings with validation; no secrets in code | Implemented |
| `ingestion` | Read alert files safely, validate structure, normalise fields, assign IDs, detect duplicates | Implemented |
| `cli` | Command-line entry point (`cybersentinel ingest ...`) | Implemented |
| `ioc` | Extract and validate IPv4, domains, MD5/SHA-1/SHA-256; handle defanged values | Implemented |
| `enrichment` | Provider interface, mock provider, VirusTotal provider, caching, rate limits | Implemented |
| `detection` | YAML rule engine producing evidence-backed, explainable findings | Implemented |
| `correlation` | Link and group related alerts by host, user, indicator, process lineage and time window, with reasons | Implemented |
| `attack` | Pinned MITRE ATT&CK® v20.1 technique data and evidence-based mapping | Implemented |
| `pipeline` | Chains all stages; shared by CLI, reports and the future API | Implemented |
| `reporting` | JSON and Markdown investigation reports separating observed facts from conclusions | Implemented |
| `storage` | SQLAlchemy models, repository and SQLite persistence | Implemented |
| `service` | Application operations used by the API (import, enrich, investigate, report) | Implemented |
| `api` | FastAPI REST endpoints (thin layer over the service layer) | Implemented |
| `frontend/` | React + TypeScript dashboard consuming the REST API | Implemented |
| `evaluation` | Labelled synthetic dataset generator, metrics and experiment runner (`cybersentinel evaluate`) | Implemented |
| `Dockerfile`, `frontend/Dockerfile`, `docker-compose.yml` | Hardened API and dashboard containers; only the dashboard is published | Implemented |

**Design rule:** business logic lives in the domain modules. The CLI and the
future API are thin adapters that call into them, so every capability can be
unit-tested without a web server or database.

## Ingestion design (Implemented)

```mermaid
flowchart TD
    F[file path] --> R[read_alert_file<br/>size limit · UTF-8 · strict JSON]
    R -->|object / list / alerts-wrapper / JSONL| L[list of raw records]
    L --> N[normalise_alert<br/>field aliases · Pydantic validation]
    N -->|valid| A[Alert]
    N -->|invalid| E[IngestionError<br/>record index + field issues]
    A --> D{fingerprint seen?}
    D -->|no| OK[IngestionResult.alerts]
    D -->|yes| DUP[IngestionResult.duplicates]
```

Key decisions:

- **Two identifiers.** Each alert gets a CyberSentinel `alert_id` (UUID4) so IDs
  are unique even across sources. The source system's own ID is preserved as
  `source_alert_id`, because analysts need it to pivot back to the SIEM.
- **Original event is preserved.** The full input record is stored unchanged in
  `raw`. Normalisation must never destroy evidence.
- **Content fingerprint.** A SHA-256 of the canonicalised raw record detects
  exact duplicates (for example, the same alert exported twice). Duplicates are
  reported rather than silently dropped.
- **Field aliases.** Common source field names (`hostname`, `ComputerName`,
  `@timestamp`, ...) map onto one schema. This is the seam where future
  Splunk/Elastic/Sysmon adapters plug in.
- **Timestamps are normalised to UTC.** Timezone-naive timestamps are *assumed*
  UTC, and that assumption is recorded in `ingestion_notes` so the report can
  show it. Timestamps too far in the future are rejected as likely clock or
  parsing errors.
- **Severity uses a fixed vocabulary** (`informational`, `low`, `medium`,
  `high`, `critical`) with a small alias table (`info`, `crit`, ...). Numeric
  severities are rejected because vendors disagree on what the numbers mean;
  guessing would introduce silent errors.
- **One bad record does not fail a batch.** Errors are collected per record with
  the record index and the offending field.

## IOC extraction design (Implemented)

```mermaid
flowchart TD
    A[Alert] --> S[structured fields<br/>source_ip · destination_ip · domain · file_hash]
    A --> T[free text<br/>title · description · command_line]
    T --> R["refang<br/>evil[.]com → evil.com, hxxp → http"]
    R --> C[candidate regexes]
    S --> V
    C --> V{validators}
    V -->|valid| O[Observation<br/>indicator + alert_id + fields + defanged]
    V -->|invalid| X[RejectedCandidate<br/>with reason]
    O --> G[IndicatorSummary<br/>alerts · first/last observed]
```

Key decisions:

- **Regexes find candidates; validators decide.** The patterns are permissive
  and easy to read. Every decision about what *is* an indicator lives in
  `ioc/validate.py`, which explains each rejection.
- **IPv4 via `ipaddress`.** This rejects out-of-range octets and leading zeros
  (`010.1.1.1` is ambiguous: decimal 10 or octal 8?). Each address gets a
  *scope* (global, private, loopback, documentation, ...). Private addresses are
  kept because they matter for correlation; later, only global ones will be
  sent to public threat-intelligence services.
- **Avoiding false positives.** In free text, names ending in common file
  extensions (`powershell.exe`, `a.ps1`, `out.dmp`) are not treated as domains,
  and internal-only suffixes (`.local`, `.corp`, ...) are excluded. Four-part
  numbers inside longer dotted runs (version strings like `10.0.19041.1`) are
  not IPs. Hex runs inside base64 are not hashes.
- **Structured fields are trusted for type.** A value in the `domain` field
  ending in `.zip` is accepted, because `.zip` is a real TLD and the field says
  it is a domain; the same text in a description is treated as a file name.
- **Defanged status is preserved.** Refanged indicators are flagged, because
  "an analyst already wrote this up as malicious" is useful context.
- **Association.** Each indicator is linked to every alert and field it was
  seen in. `first_observed`/`last_observed` use the alerts' own timestamps
  (when the activity happened), not processing time.
- **Hash type is inferred from length only.** A 32-hex value is labelled MD5
  even though other 128-bit identifiers look identical; SHA-512 and IPv6
  indicators are not supported yet (IPv6 is reported as a rejected candidate).

## Threat-intelligence enrichment design (Implemented)

```mermaid
flowchart TD
    I[Indicator] --> E{Enricher}
    E -->|type unsupported| U[unsupported]
    E -->|"private IP / reserved domain<br/>and provider is external"| S[skipped]
    E -->|fresh found/not_found in cache| C[cached result]
    E -->|over per-run budget| B[skipped]
    E --> P[provider.lookup]
    P --> RL{"rate limiter<br/>4/min · 500/day"}
    RL -->|would exceed| R[rate_limited]
    RL --> H[HTTPS request]
    H --> N[normalised EnrichmentResult]
    N -->|found / not_found| K[(SQLite cache, TTL)]
```

Key decisions:

- **Status and assessment are separate fields.** `status` says what happened
  to the lookup (`found`, `not_found`, `skipped`, `unsupported`,
  `rate_limited`, `error`). `assessment` describes what the provider reported
  (`flagged`, `not_flagged`, `unknown`). Every failure and every "no record"
  is `unknown`, never benign.
- **"Flagged" is evidence, not a verdict.** It means at least one engine or
  source reported malicious or suspicious. The raw counts (`detections`,
  `suspicious`, `total_sources`) are kept so a one-in-ninety detection cannot
  be mistaken for a consensus. Thresholds belong to the detection engine.
- **Privacy before lookup.** Private, loopback and documentation IPs, and
  RFC 2606/6761 reserved domains (`.example`, `.test`, ...), are never sent to
  an external provider. Sending them would leak internal network details
  and cannot return useful intelligence.
- **Quota protection in three layers.** A sliding-window rate limiter matches
  VirusTotal's documented public limits, a cache avoids repeat lookups, and a
  per-run budget (`--max-lookups`) caps spending. Only definitive answers are
  cached; errors and rate limits are retried on the next run.
- **Provider attribution and time.** Every result carries the provider name,
  the lookup time (preserved when served from cache), the provider's own last
  analysis time when available, and a reference URL (`links.self`).
- **Mock provider.** Offline, deterministic and backed by bundled synthetic
  records so the tool and its tests work without credentials. Its results
  are labelled `[mock data]`.

### VirusTotal provider

Built from the official API v3 documentation (reviewed 2026-11-30):
`GET /ip_addresses/{ip}`, `/domains/{domain}`, `/files/{hash}`; `x-apikey`
header; public limits of 4 requests/minute and 500/day. Documented error
codes map to statuses (404 to `not_found`, 429 to `rate_limited`,
401/403/5xx to `error`). `total_sources` counts only engines that gave a
verdict (malicious, suspicious, harmless, undetected). For files, timeouts,
failures and unsupported-type results are kept in `details` instead.

Not assumed because undocumented: a URL format for VirusTotal's web report
pages, and `Retry-After` behaviour (requests are not automatically retried).

**Terms of use:** VirusTotal's Public API must not be used in commercial
products or services. CyberSentinel is a non-commercial open-source project;
anyone deploying it commercially needs a premium licence.

## Detection design (Implemented)

Rules are YAML data validated by Pydantic models. The engine is generic and
never changes when rules are added. See
[detection-rules.md](detection-rules.md) for the rule format, the confidence
method and the rule catalogue.

Key decisions:

- **Required vs corroborating conditions.** Required conditions decide
  whether a rule triggers. Corroborating conditions only raise confidence,
  or are reported as missing information when the alert lacks the data.
  This keeps "did it match?" separate from "how well supported is it?".
- **Severity, confidence and evidence stay separate.** No combined score is
  produced. Confidence is an ordinal label (low/medium/high) derived by a
  documented step rule, not a probability.
- **Evidence is minimal and attributed.** Regex evidence records only the
  matched text, capped at 200 characters, because command lines can contain
  secrets. Threat-intel evidence names the provider and lookup time.
- **Alerts only see their own enrichment.** In the pipeline, each alert is
  evaluated against enrichment results for indicators extracted from that
  alert, never against indicators from other alerts.
- **Rules carry their own tests**, and every rule must include at least one
  case that triggers and one that does not.
- **Results are persisted per investigation.** The CLI prints findings as
  text or JSON; through the API they are stored in `detection_results` with
  their evidence (see [database.md](database.md)).

## Correlation design (Implemented)

```mermaid
flowchart LR
    A[alerts sorted by time] --> P{pair within window?}
    P -->|no| X[stop scanning: later alerts are further away]
    P -->|yes| R[collect reasons]
    R -->|none| U[no link]
    R -->|any specific shared fact| C[confirmed link]
    R -->|context only| W[potential link]
    C & W --> G[union-find groups]
    G --> T[timeline + summary]
```

| Reason | Strength | Why |
|---|---|---|
| `duplicate`: same SHA-256 fingerprint of the original event | confirmed | Same event reported twice (e.g. exported by two tools) |
| `shared_indicator`: file hash, domain or external IP | confirmed | A specific artefact appears in both alerts |
| `process_lineage`: earlier alert's process is the later alert's parent, same host | confirmed | Direct execution chain (by name only; PIDs are not available) |
| `shared_indicator`: internal (private) IP | potential | DHCP reassignment and NAT make internal addresses weak identifiers |
| `shared_host` | potential | Busy hosts generate many unrelated alerts |
| `shared_user` | potential | Users act on many systems; `CORP\alice` and `alice@corp` are compared as `alice` |

Key decisions:

- **Time proximity alone never links alerts.** It is a precondition (the
  pair must fall within the window), not a reason.
- **"Confirmed" qualifies the relationship, not the conclusion.** Two
  alerts sharing a hash are certainly related; whether that is one incident,
  or malicious at all, is still the analyst's call. Groups are labelled
  *confirmed* only if confirmed links alone connect every member.
- **Noise controls.** Service accounts (`SYSTEM`, `LOCAL SERVICE`, ...),
  placeholder host names and user-listed indicators (e.g. a corporate update
  domain) are ignored, so they cannot pull unrelated alerts together.
- **Caveats travel with links.** If either alert's timezone was assumed
  during ingestion, the link says the time gap may be wrong.
- **Chaining is a known effect.** Groups are connected components, so A-B and
  B-C put A and C together even if A and C are further apart than the window
  or share nothing. `--confirmed-only` restricts grouping to strong links.
- **Reproducibility.** The settings used (window, ignore lists, grouping
  mode) are returned with every result.
- **Cost.** Alerts are sorted and each is compared only with later alerts
  inside the window, so the work grows with alerts x alerts-per-window.

## ATT&CK mapping design (Implemented)

Technique metadata comes from a pinned, checksummed extract of the official
Enterprise ATT&CK v20.1 STIX bundle. Rules declare mappings with a `fit`,
a rationale and optional evidence requirements. A technique is attached to
a finding only when that evidence was observed, and mapping confidence is the
lower of finding confidence and fit. See [attack-mapping.md](attack-mapping.md).

## Reporting design (Implemented)

`run_pipeline()` produces an `AnalysisResult`; `build_report()` turns it into
an `InvestigationReport` with separate *observed facts* and *analysis*
sections, generated limitations, evidence references and reproducibility
data; renderers produce JSON or safely escaped Markdown. See
[reporting.md](reporting.md).

## Persistence and API design (Implemented)

```mermaid
flowchart LR
    C[HTTP client] --> M[middleware<br/>size limit · CORS · headers · API key]
    M --> R[routes<br/>validation · schemas]
    R --> S[service<br/>one unit of work per call]
    S --> P[pipeline / domain modules]
    S --> D[repository] --> DB[(SQLite)]
```

Routes contain no business logic; the service layer validates with the
domain modules, persists through the repository and commits. The same
pipeline that powers the CLI analyses investigations, so API and CLI results
match. See [api.md](api.md) and [database.md](database.md).

## Dashboard (Implemented)

A React + TypeScript single-page app (Vite) in `frontend/` calls the REST
API under `/api`, which the dev server proxies to `cybersentinel serve`.
See [dashboard.md](dashboard.md).

## Data model (Implemented subset)

`Alert` (see `src/cybersentinel/ingestion/models.py`):

| Field | Type | Notes |
|---|---|---|
| `alert_id` | UUID | Assigned by CyberSentinel |
| `source_alert_id` | str? | ID from the originating system |
| `timestamp` | datetime (UTC) | Required |
| `source` | str | Required, lower-cased (e.g. `sysmon`) |
| `severity` | enum | Required |
| `title` | str | Required, ≤ 512 chars |
| `description` | str? | ≤ 10 000 chars |
| `host`, `user` | str? | Host lower-cased; user case preserved |
| `process_name`, `process_id`, `parent_process_name`, `command_line` | optional | Process context |
| `source_ip`, `destination_ip` | IP? | Validated with `ipaddress` |
| `destination_port` | int? | 0–65535 |
| `domain`, `file_hash` | str? | Validated in the IOC milestone |
| `tags` | list[str] | De-duplicated |
| `raw` | dict | Original record, unmodified |
| `fingerprint` | str | SHA-256 of canonical raw JSON |
| `ingested_at` | datetime (UTC) | When CyberSentinel processed it |
| `ingestion_notes` | list[str] | Assumptions made during normalisation |

The relational schema is documented in [database.md](database.md) and the
REST API in [api.md](api.md).
