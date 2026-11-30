# Example alerts

All examples are **synthetic**. They use documentation IP ranges
(RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), private
addresses, and `.example` / `.test` domains, so nothing here refers to a real
organisation or real infrastructure. The hashes used are the public EICAR
anti-virus test-file MD5 and SHA-256.

| File | What it demonstrates |
|---|---|
| `alerts/powershell_encoded.json` | A single, fully populated alert |
| `alerts/mixed_batch.json` | `{"alerts": [...]}` wrapper, field aliases, a naive timestamp, an invalid record and an exact duplicate |
| `alerts/sysmon_events.jsonl` | JSON Lines with Sysmon-style field names, an epoch timestamp, a numeric severity (rejected) and a malformed line |
| `alerts/phishing_defanged.json` | Three related alerts for IOC extraction: defanged URL and email, a shared domain, a Sysmon-style `MD5=...,SHA256=...` hash field, and text that must *not* become an indicator (a file name and a version string) |

`reports/phishing-investigation.md` and `.json` are a report generated from
`alerts/phishing_defanged.json` with the offline mock provider, committed so
the output can be read without installing CyberSentinel. Regenerate with
`cybersentinel report examples/alerts/phishing_defanged.json --format both --output <dir>`.

Try them:

```bash
cybersentinel ingest examples/alerts/powershell_encoded.json
cybersentinel ingest examples/alerts/mixed_batch.json
cybersentinel ingest examples/alerts/sysmon_events.jsonl --json
cybersentinel iocs examples/alerts/phishing_defanged.json --show-rejected
cybersentinel report examples/alerts/phishing_defanged.json
```

`mixed_batch.json` and `sysmon_events.jsonl` intentionally exit with code 1
because they contain invalid records.
