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
