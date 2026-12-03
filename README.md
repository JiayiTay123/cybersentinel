# CyberSentinel

[![CI](https://github.com/JiayiTay123/cybersentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/JiayiTay123/cybersentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

An open-source security alert investigation platform for IOC extraction, threat
intelligence enrichment, explainable detection, evidence correlation, MITRE
ATT&CK mapping and incident reporting.

> **Status: version 1.0.0** ([release notes](docs/releases/v1.0.0.md),
> [changelog](CHANGELOG.md)). The full investigation pipeline works through
> the CLI, a REST API with SQLite persistence, a React dashboard and Docker
> Compose, and has been evaluated on a labelled synthetic dataset
> ([results](docs/evaluation.md)). It is a research and learning project,
> not a production security product; read the [limitations](#limitations).

## Overview

Security analysts spend much of each investigation on repetitive work: reading
an alert, pulling out IPs, domains and hashes, looking them up in threat-intel
services, finding related alerts on the same host or user, and writing it all
up. CyberSentinel automates that groundwork while keeping every conclusion
**explainable**: each finding states which evidence it is based on, why that
evidence matters, what is missing, and what an analyst should check next.

## Problem statement

Automated security tooling often produces opaque scores ("risk: 87") or labels
an indicator "malicious" on the strength of a single reputation lookup. Analysts
cannot defend a decision built on evidence they cannot see. CyberSentinel's
design principles:

- **Evidence over scores** — severity, confidence and evidence quality are kept
  separate; no uncalibrated "probability of compromise".
- **Unknown is not benign** — and a bad reputation alone is not proof.
- **Observed facts are separated from analytical conclusions** in every report.
- **Original evidence is never modified** — normalisation keeps the raw event.

## Objectives

1. Ingest and validate security alerts from files (later: SIEM/EDR sources).
2. Extract and validate indicators of compromise (IOCs).
3. Enrich indicators with threat intelligence, with attribution and timestamps.
4. Evaluate explainable, rule-based detections.
5. Correlate related alerts with recorded reasons.
6. Map evidence-backed findings to MITRE ATT&CK techniques.
7. Generate JSON and Markdown investigation reports.
8. Evaluate the approach on a labelled synthetic dataset (research component).

## Features

| Feature | Status |
|---|---|
| JSON / JSON Lines alert ingestion with strict, safe parsing | ✅ Implemented |
| Alert validation and normalisation (timestamps → UTC, severity vocabulary, field aliases) | ✅ Implemented |
| Per-record error reporting and duplicate detection | ✅ Implemented |
| `cybersentinel ingest` CLI | ✅ Implemented |
| IOC extraction (IPv4, domains, MD5/SHA-1/SHA-256) with validation, refanging and alert association | ✅ Implemented |
| `cybersentinel iocs` CLI | ✅ Implemented |
| Threat-intelligence enrichment: offline mock provider, VirusTotal provider, SQLite cache, rate limiting | ✅ Implemented |
| `cybersentinel enrich` CLI | ✅ Implemented |
| Explainable detection rules: YAML rules with evidence, rationale, confidence, missing information and next steps (6 rules) | ✅ Implemented |
| `cybersentinel detect` and `cybersentinel rules` CLI | ✅ Implemented |
| Event correlation: confirmed/potential links with reasons, time window, grouping, timelines | ✅ Implemented |
| `cybersentinel correlate` CLI (multiple files) | ✅ Implemented |
| MITRE ATT&CK® mapping: pinned official v20.1 data, evidence-based mappings, coverage view | ✅ Implemented |
| `cybersentinel attack` coverage CLI | ✅ Implemented |
| JSON and Markdown investigation reports (facts vs analysis, evidence hashes, safe Markdown) | ✅ Implemented |
| `cybersentinel report` CLI | ✅ Implemented |
| SQLite persistence (SQLAlchemy) for alerts, indicators, enrichment, findings, investigations, reports | ✅ Implemented |
| REST API (FastAPI) with OpenAPI docs, pagination, validation, optional API key | ✅ Implemented |
| `cybersentinel import` and `cybersentinel serve` | ✅ Implemented |
| Web dashboard (React + TypeScript): overview, alert and IOC explorers, investigation workspace, report viewer | ✅ Implemented |
| Docker images and Compose stack (hardened containers, smoke-tested in CI) | ✅ Implemented |
| Reproducible evaluation: labelled synthetic dataset generator, six experiments, `cybersentinel evaluate` | ✅ Implemented |

## Architecture

CyberSentinel is a modular monolith: one Python package with a module per
responsibility (`ingestion`, `ioc`, `enrichment`, `detection`, `correlation`,
`attack`, `reporting`, `storage`, `api`). The CLI and the future API are thin
layers over these modules. See [docs/architecture.md](docs/architecture.md).

```mermaid
flowchart LR
    A[Alert files] --> B[ingestion] --> C[ioc] --> D[enrichment]
    B --> E[detection]
    D --> E
    C --> F[correlation]
    E --> G[ATT&CK mapping]
    E & F & G --> H[reporting]
```

## Installation

Requires Python 3.12 or newer.

```bash
git clone https://github.com/JiayiTay123/cybersentinel.git
cd cybersentinel
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
```

On Windows with several Python versions installed, choose one explicitly,
for example `py -3.12 -m venv .venv`.

A walkthrough for presenting the project is in [docs/demo.md](docs/demo.md).

### Dashboard (optional)

Requires Node.js LTS. See [docs/dashboard.md](docs/dashboard.md).

```bash
cybersentinel serve            # terminal 1: API on 127.0.0.1:8000
cd frontend && npm ci && npm run dev   # terminal 2: http://127.0.0.1:5173
```

### Docker (optional)

With Docker installed, the API and dashboard run without a local Python or
Node.js installation:

```bash
docker compose up --build        # dashboard: http://127.0.0.1:8080
docker compose exec api cybersentinel import examples/alerts/phishing_defanged.json
docker compose down              # add --volumes to delete the database
```

Only the dashboard is published, on `127.0.0.1:8080`; the API is reachable
only through the dashboard's `/api` proxy on the private Compose network.
Both containers run as non-root users with read-only filesystems, no Linux
capabilities and `no-new-privileges`. Optional settings
(`CYBERSENTINEL_API_KEY`, `VIRUSTOTAL_API_KEY`,
`CYBERSENTINEL_ENRICHMENT_PROVIDERS`) are read from your environment or a
`.env` file next to `docker-compose.yml`, which is never copied into an image.

The images are built, started and smoke-tested on every push by the
`docker` CI job (pages, SPA routing, CSP, API through the proxy, CLI import
inside the container, non-root users, read-only filesystem, unpublished API
port). They have been verified in CI, not on the author's machine.

## Configuration

Configuration comes from environment variables; see [.env.example](.env.example).

| Variable | Default | Purpose |
|---|---|---|
| `CYBERSENTINEL_LOG_LEVEL` | `INFO` | Log verbosity (logs go to stderr) |
| `CYBERSENTINEL_MAX_INPUT_BYTES` | `10485760` | Largest alert file accepted |
| `CYBERSENTINEL_FUTURE_TOLERANCE_SECONDS` | `300` | Allowed clock skew for future timestamps |
| `CYBERSENTINEL_DATABASE_URL` | `sqlite:///cybersentinel.db` | Database for `import` and the API |
| `CYBERSENTINEL_CORS_ORIGINS` | Vite dev server | Browser origins allowed to call the API |
| `CYBERSENTINEL_ENRICHMENT_PROVIDERS` | `mock` | Providers the API uses by default |
| `CYBERSENTINEL_API_KEY` | none | Optional `X-API-Key` secret; required for non-loopback `serve` |
| `VIRUSTOTAL_API_KEY` | none | Needed only for `--provider virustotal` |

The CLI also reads a `.env` file in the current directory (it is git-ignored).
Variables already set in the environment take precedence.

### Using VirusTotal

1. Create a free VirusTotal account and copy your API key from your profile.
2. Copy `.env.example` to `.env` and set `VIRUSTOTAL_API_KEY=...`. Never
   commit this file.
3. Run with `--provider virustotal --cache enrichment-cache.sqlite`.

The free Public API allows 4 requests per minute and 500 per day, and
**must not be used in commercial products or services**. CyberSentinel waits
between requests to stay inside the minute limit, caches results, and caps
requests per run (`--max-lookups`, default 20). Private IPs and reserved
documentation domains are never sent.

## Usage

```bash
cybersentinel ingest examples/alerts/mixed_batch.json          # summary
cybersentinel ingest examples/alerts/sysmon_events.jsonl --json # full JSON
cybersentinel ingest exported.json --source splunk              # default source
cybersentinel iocs examples/alerts/phishing_defanged.json --show-rejected
cybersentinel enrich examples/alerts/phishing_defanged.json                     # offline mock data
cybersentinel enrich alerts.json --provider virustotal --cache enrichment-cache.sqlite
cybersentinel detect examples/alerts/powershell_encoded.json                    # full pipeline
cybersentinel detect alerts.json --no-enrich --json                             # rules only, JSON
cybersentinel rules                                                             # list rules
cybersentinel correlate export1.json export2.jsonl --window 30                 # related alerts
cybersentinel attack                                                            # ATT&CK coverage
cybersentinel report alerts.json --format both --output reports/                # investigation report
cybersentinel import alerts.json                                                # store in the database
cybersentinel serve                                                             # REST API, docs at /docs
```

The REST API exposes the same pipeline for stored alerts and investigations;
see [docs/api.md](docs/api.md) and the database schema in
[docs/database.md](docs/database.md).

Exit codes: `0` all records ingested, `1` some records invalid, `2` the file
could not be used.

## Example alerts

Synthetic examples live in [examples/alerts](examples/alerts) (see
[examples/README.md](examples/README.md)). Sample output (log line omitted):

```text
$ cybersentinel ingest examples/alerts/mixed_batch.json
File:        mixed_batch.json
Records:     4
Ingested:    2
Invalid:     1
Duplicates:  1

Alerts:
  2026-11-28T02:02:11Z  high          LSASS memory access by unsigned process  [edr] host=dc01 user=svc_backup
  2026-11-28T10:05:00Z  low           Outbound connection to rarely seen destination  [firewall] host=ws-042.corp.example
      note: timestamp had no timezone; assumed UTC

Invalid records:
  record 2: timestamp: timestamp is not a valid ISO 8601 date-time
  record 2: severity: unknown severity label; expected one of: informational, low, medium, high, critical

Duplicates (skipped):
  record 3: same content as alert <alert_id>
```

IOC extraction on the phishing example:

```text
$ cybersentinel iocs examples/alerts/phishing_defanged.json --show-rejected
File: phishing_defanged.json  alerts: 3  invalid records: 0
Indicators: 6  rejected candidates: 2

TYPE    VALUE                                         SCOPE          ALERTS  FIELDS
domain  login.pay-portal.example                      -                   2  domain,description (defanged)
domain  pay-portal.example                            -                   1  description (defanged)
ipv4    10.20.30.31                                   private             1  source_ip
ipv4    198.51.100.77                                 documentation       1  destination_ip,description
md5     44d88612fea8a8f36de82e1278abb02f              -                   1  file_hash
sha256  275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f -                   1  file_hash

Rejected candidates:
  invoice-8812.exe                         [description] '.exe' looks like a file extension, not a domain
  invoice-8812.exe                         [command_line] '.exe' looks like a file extension, not a domain
```

Enrichment with the offline mock provider (synthetic data, abbreviated):

```text
$ cybersentinel enrich examples/alerts/phishing_defanged.json
File: phishing_defanged.json  alerts: 3  indicators: 6  provider requests: 6
NOTE: 'mock' results come from bundled SYNTHETIC data, not real intelligence.

domain  login.pay-portal.example
  mock        found         flagged      [mock data] 7 of 90 synthetic sources report malicious, 1 suspicious

ipv4    10.20.30.31
  mock        not_found     unknown      [mock data] no record for this indicator; unknown is not the same as benign
...
'flagged' means a provider reported detections; it is evidence to weigh, not proof of compromise. 'unknown' is never evidence of safety.
```

Detection (abbreviated). Every finding states its evidence, why it matters,
how confidence was reached, what is missing and what to do next:

```text
$ cybersentinel detect examples/alerts/powershell_encoded.json
[MEDIUM severity | high confidence] CS-WIN-001 PowerShell started with an encoded command
  Why:        Encoding hides the script from casual review ... It is also used by some
              legitimate administration and deployment tools, so the behaviour alone is weak evidence ...
  Evidence:
    - [required] process_name: powershell.exe
    - [required] command_line: -EncodedCommand
    - [corroborating] command_line: -EncodedCommand VwByAGkAdABlAC0ATwB1...
    - [corroborating] parent_process_name: winword.exe
    - [corroborating] command_line: -NoProfile
  Confidence: base low; raised to high by 3 corroborating observation(s): ...
  Missing:    The decoded script is not part of the alert. Decode the Base64 (UTF-16LE) ...
  Next step:  Decode the encoded command offline and review what it does.
  ATT&CK:     T1059.001 Command and Scripting Interpreter: PowerShell [Execution] - high (...)
  ATT&CK:     T1027.010 Obfuscated Files or Information: Command Obfuscation [Stealth] - medium
              (lower of finding confidence (high) and mapping fit (medium))
```

See [docs/detection-rules.md](docs/detection-rules.md) for the rule format and
catalogue, and [docs/attack-mapping.md](docs/attack-mapping.md) for how ATT&CK
mappings are decided.

Correlation of the phishing example. Every link states why the alerts are
related, and how strongly:

```text
$ cybersentinel correlate examples/alerts/phishing_defanged.json
Group 1 [POTENTIAL] 3 alerts over 14m 51s involving host(s) ws-031 and user(s) carol; shared indicators: domain:login.pay-portal.example
  Timeline:
    2026-11-28T08:40:12Z  [9b15df59] email-gateway  Suspicious link in inbound email  user=CORP\carol
    2026-11-28T08:52:47Z  [5951367b] proxy          User visited newly observed domain  host=ws-031.corp.example user=CORP\carol
    2026-11-28T08:55:03Z  [bd0933a9] edr            Downloaded file executed from user profile  host=ws-031.corp.example user=CORP\carol
  Why these alerts are linked:
    [9b15df59] -> [5951367b] (+12m 35s) confirmed
      - shared_indicator: both contain domain login.pay-portal.example
      - shared_user: both involve user carol
    [5951367b] -> [bd0933a9] (+2m 16s) potential
      - shared_host: both on host ws-031
      - shared_user: both involve user carol
    ...
```

The group is *potential*, not confirmed: nothing specific ties the executed
file to the phishing domain. The alerts only share a host and user a few
minutes apart. That is a lead for the analyst, stated as such.

### Investigation report

`cybersentinel report` combines every stage into one report that keeps
**observed facts** (evidence files and their SHA-256 hashes, alerts,
indicators, threat-intel results) apart from **automated conclusions**
(findings, correlation, ATT&CK). Read the sample generated from the synthetic
phishing example:
[examples/reports/phishing-investigation.md](examples/reports/phishing-investigation.md)
(JSON version alongside). See [docs/reporting.md](docs/reporting.md).

## Screenshots

The dashboard below shows only the synthetic example data from `examples/`.

![Dashboard overview](docs/screenshots/dashboard.jpg)

![Investigation workspace: related activity with link reasons](docs/screenshots/investigation-correlation.jpg)

![Investigation workspace: evidence-based ATT&CK mapping and recommendations](docs/screenshots/investigation-attack.jpg)

![Report viewer with SHA-256 integrity check](docs/screenshots/report-viewer.jpg)

## Testing

```bash
pytest            # backend unit and API integration tests
ruff check .      # lint (includes bandit security rules)
ruff format --check .
mypy              # strict type checking
cd frontend && npm run typecheck && npm run lint && npm test   # dashboard
```

## Research methodology

Research question: *Can automated IOC enrichment and evidence correlation
improve security investigation efficiency while maintaining acceptable
detection accuracy?*

CyberSentinel is evaluated offline on a deterministic, labelled synthetic
dataset (530 valid alerts per seed: 170 malicious in 95 incidents, 360 benign
including deliberate look-alikes, plus malformed records, broken lines and
duplicates). It runs through the same pipeline as the CLI and API. Six
experiments measure detection accuracy, the effect of enrichment, robustness
to enrichment failures, correlation quality, ATT&CK mapping accuracy, and
ingestion and processing time. See
[docs/research-methodology.md](docs/research-methodology.md) and the full
[research report](docs/research-report.md).

```bash
cybersentinel evaluate --seed 42 --repeats 5   # regenerates data/evaluation/ and evaluation/results/
```

## Evaluation

Measured on seed 42 (ranges over seeds 42, 7 and 2026 in
[docs/evaluation.md](docs/evaluation.md)):

| Measure | Result |
|---|---|
| Detection at confidence ≥ medium | precision 0.820, recall 0.806, F1 0.813, false-positive rate 0.083 |
| Same, without threat-intelligence enrichment | precision 0.765, recall 0.382, F1 0.510 |
| Correlation, 60 min, confirmed links only | pair precision 1.000, recall 0.500, 9.4% fewer triage units |
| Correlation, 60 min, all links | pair precision 0.709, recall 1.000, 20.6% fewer triage units |
| Link precision: confirmed vs potential | 1.000 vs 0.588 |
| ATT&CK mapping | precision 0.657, recall 0.788 |
| Obfuscated PowerShell (evasion) | 0 of 15 detected |
| Processing time | about 0.11 ms per alert (excluding network and API rate limits) |

The evaluation also found a real bug: a dump file name was extracted as a
domain and linked unrelated incidents; it was fixed. **These results come from
synthetic data written by the same author as the rules.** They show the
system behaves as designed, not that it detects real attacks, and analyst
efficiency was not measured. See [docs/limitations.md](docs/limitations.md).

## Limitations

- Only file-based JSON input is supported.
- Duplicate detection finds exact duplicates only.
- Timezone-naive timestamps are assumed to be UTC (and flagged as such).
- Numeric severities are rejected rather than guessed.
- Detection uses six hand-written rules over single alerts. Confidence
  levels are an ordinal step rule rather than calibrated probabilities, and
  the reputation thresholds (3 and 10 sources) are judgements, not measured
  optima. Obfuscated command lines evade the rules (0 of 15 in the evaluation).
- ATT&CK coverage is 5 techniques across 4 tactics; mapping fit values are
  the rule author's judgement.
- The evaluation uses synthetic data only; see
  [docs/limitations.md](docs/limitations.md) for what it can and cannot show.
- The dashboard keeps an API key, if used, in sessionStorage. The Docker
  stack serves plain HTTP on loopback; add a TLS-terminating proxy before
  exposing it to a network.
- The API has at most one shared key (no user accounts or roles), no TLS of
  its own and no client rate limiting; schema migrations are not set up yet.
- Reports cover one analysis run. Investigations and reports are stored, but
  there is no case-management workflow (assignment, notes, closure) and no
  PDF output.
- Correlation compares alerts pairwise within one time window; process
  lineage uses names only (no process IDs), same-named accounts in different
  domains are treated as one user, and grouping can chain alerts that are
  only indirectly related.
- Rules match command-line text, so obfuscation (caret insertion, string
  concatenation, environment variables) can evade them.
- Enrichment has one real provider (VirusTotal). Its free tier is slow
  (4 lookups/minute) and limited to non-commercial use. Results reflect the
  provider's data at lookup time; cached results can be up to 24 hours old.
  The VirusTotal client is tested against recorded-format responses served
  by a mock HTTP transport; it has not been exercised against the live API
  with a real key.
- IOC extraction covers IPv4, domains and MD5/SHA-1/SHA-256 only (no IPv6,
  URLs as a separate type, e-mail addresses or SHA-512 yet). Hash type is
  inferred from length. Heuristics that avoid false positives (file-extension
  suffixes, version strings) can also cause false negatives, e.g. a real
  domain under the `.zip` TLD mentioned only in free text.
- See [docs/threat-model.md](docs/threat-model.md) for security limitations.

## Roadmap

**Completed**
- Project foundation, configuration and tooling
- Alert ingestion, validation, normalisation and CLI
- IOC extraction, validation, refanging and alert association
- Threat-intelligence enrichment (mock + VirusTotal), caching, rate limiting
- Explainable rule-based detection with embedded rule tests
- Explainable event correlation with timelines
- Evidence-based MITRE ATT&CK mapping (official v20.1 data)
- JSON and Markdown investigation reports (**MVP complete**)
- SQLite persistence and REST API
- Web dashboard: overview, alert and IOC explorers, investigation workspace, report viewer
- Docker images and Compose stack, smoke-tested in CI (**version 0.3 complete**)
- Reproducible research evaluation and report (**version 0.4 complete**)
- Release 1.0.0: criteria review, demonstration guide, release notes

**Possible future work** (not scheduled)
- Additional threat-intelligence providers (e.g. AbuseIPDB)
- Evaluation on public or real (anonymised) datasets
- Process IDs in lineage correlation; command-line de-obfuscation
- Database schema migrations; user accounts and roles for the API

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

CyberSentinel is released under the [MIT License](LICENSE). It includes an
extract of MITRE ATT&CK® data: © 2026 The MITRE Corporation. This work is
reproduced and distributed with the permission of The MITRE Corporation. See
[NOTICE](NOTICE). CyberSentinel is not affiliated with or endorsed by MITRE.
