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

### Fixed
- JSON nesting depth is limited explicitly (64 levels) on every Python version.

### Security
- Human-readable CLI output escapes control characters from alert content.
