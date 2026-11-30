# CyberSentinel

[![CI](https://github.com/JiayiTay123/cybersentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/JiayiTay123/cybersentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

An open-source security alert investigation platform for IOC extraction, threat
intelligence enrichment, explainable detection, evidence correlation, MITRE
ATT&CK mapping and incident reporting.

> **Status: early development (pre-0.1).** Alert ingestion and its CLI work
> today. Everything else is listed under [Roadmap](#roadmap) as planned.
> This README only describes features as implemented once they are.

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
| IOC extraction and validation | Planned |
| Threat-intelligence enrichment (mock + real provider) | Planned |
| Explainable detection rules | Planned |
| Event correlation | Planned |
| MITRE ATT&CK mapping | Planned |
| JSON / Markdown reports | Planned |
| REST API, database, dashboard | Planned |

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

## Configuration

Configuration comes from environment variables; see [.env.example](.env.example).

| Variable | Default | Purpose |
|---|---|---|
| `CYBERSENTINEL_LOG_LEVEL` | `INFO` | Log verbosity (logs go to stderr) |
| `CYBERSENTINEL_MAX_INPUT_BYTES` | `10485760` | Largest alert file accepted |
| `CYBERSENTINEL_FUTURE_TOLERANCE_SECONDS` | `300` | Allowed clock skew for future timestamps |

## Usage

```bash
cybersentinel ingest examples/alerts/mixed_batch.json          # summary
cybersentinel ingest examples/alerts/sysmon_events.jsonl --json # full JSON
cybersentinel ingest exported.json --source splunk              # default source
```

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

## Screenshots

Screenshots will be added when the dashboard exists. Until then, the CLI output
above is the interface.

## Testing

```bash
pytest            # unit tests
ruff check .      # lint (includes bandit security rules)
ruff format --check .
mypy              # strict type checking
```

## Research methodology

Planned research question: *Can automated IOC enrichment and evidence
correlation improve security investigation efficiency while maintaining
acceptable detection accuracy?* The methodology, dataset and results will be
documented in `docs/research-methodology.md` and `docs/evaluation.md`.
**No evaluation has been performed yet**, so no results are reported.

## Limitations

- Only file-based JSON input is supported.
- Duplicate detection finds exact duplicates only.
- Timezone-naive timestamps are assumed to be UTC (and flagged as such).
- Numeric severities are rejected rather than guessed.
- See [docs/threat-model.md](docs/threat-model.md) for security limitations.

## Roadmap

**Completed**
- Project foundation, configuration and tooling
- Alert ingestion, validation, normalisation and CLI

**In progress**
- IOC extraction and validation

**Planned**
- MVP: mock threat intelligence, detection rules, correlation, ATT&CK mapping, JSON/Markdown reports
- 0.2: database persistence, investigations, enrichment caching, external provider, REST API
- 0.3: dashboard, IOC explorer, investigation timeline, report viewer, Docker
- 0.4: evaluation dataset, research metrics, robustness testing, evaluation report
- 1.0: released only when functionality, tests and documentation are complete

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
