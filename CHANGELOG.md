# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Project skeleton, tooling (ruff, mypy, pytest) and environment-based settings.
- `Alert` schema and `normalise_alert()`: field aliases, UTC timestamp
  normalisation (ISO 8601 and Unix epochs), fixed severity vocabulary, IP
  validation, preserved original record and SHA-256 content fingerprint.
- `ingest_file()`: safe reading of `.json` and `.jsonl` alert files with size
  limits, strict JSON parsing, per-record errors and duplicate detection.
- `cybersentinel ingest` command-line interface.
- Synthetic example alerts.
- Architecture documentation, threat model, contributing and security policy.
- IOC validation (`ioc.validate`) for IPv4 (with scope), domains and
  MD5/SHA-1/SHA-256, and `refang()` for common defanging styles.
- IOC extraction from structured and free-text alert fields with
  de-duplication, per-alert association, cross-alert summaries and reported
  rejected candidates.
- `cybersentinel iocs` command and a defanged phishing example.

- Threat-intelligence enrichment: normalised `EnrichmentResult` (lookup status
  separate from a descriptive assessment), offline `MockProvider` with bundled
  synthetic data, `VirusTotalProvider` (API v3), sliding-window rate limiter,
  TTL-based SQLite cache and an `Enricher` that never sends private IPs or
  reserved domains to external providers.
- `cybersentinel enrich` command and `.env` file loading.

- Explainable detection engine: YAML rules (validated, `yaml.safe_load`) with
  required and corroborating conditions over alert fields and
  threat-intelligence results; findings cite evidence, rationale, a
  confidence label with its derivation, missing information, next steps,
  limitations and ATT&CK technique IDs.
- Six initial rules (CS-WIN-001 to CS-WIN-005, CS-TI-001), each with embedded
  test cases, plus regex-backtracking tests for all bundled rules.
- `cybersentinel detect` (full pipeline) and `cybersentinel rules` commands.
- `docs/detection-rules.md`: rule format, confidence method, catalogue.

- Event correlation: links between alerts within a configurable window with
  recorded reasons (duplicate, shared indicator, process lineage, shared
  host, shared user), confirmed vs potential strength, union-find grouping
  with timelines and summaries, unrelated alerts, noise ignore lists and
  timezone caveats.
- `cybersentinel correlate` command for one or more alert files.

- MITRE ATT&CK® mapping: pinned, checksummed extract of Enterprise ATT&CK v20.1
  with a deterministic build script; rules declare mappings with fit,
  rationale and evidence requirements; findings map to techniques only when
  that evidence is observed, with confidence = min(finding, fit).
- `cybersentinel attack` coverage command; ATT&CK details in `detect` output.
- `docs/attack-mapping.md`, `NOTICE` and MITRE's licence terms.

- Shared investigation pipeline (`run_pipeline`) used by the CLI and reports.
- Investigation reports in JSON and Markdown: summary with severity basis,
  observed facts (input SHA-256s, alerts, indicators, threat intel), analysis
  (timeline, findings, correlation, ATT&CK), recommendations, evidence gaps,
  generated limitations, evidence references and reproducibility data.
- Injection-safe Markdown rendering and non-overwriting report files.
- `cybersentinel report` command and a sample report in `examples/reports/`.
- SHA-256 and size of each ingested file.

### Fixed
- CLI output no longer crashes on characters the console encoding cannot
  represent.
- JSON nesting depth is limited explicitly (64 levels) on every Python version.

### Security
- Human-readable CLI output escapes control characters from alert content.
