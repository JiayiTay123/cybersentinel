# Example alerts

All examples are **synthetic**. They use documentation IP ranges
(RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), private
addresses, and `.example` / `.test` domains, so nothing here refers to a real
organisation or real infrastructure. The hash in `mixed_batch.json` is the
public EICAR test-file MD5.

| File | What it demonstrates |
|---|---|
| `alerts/powershell_encoded.json` | A single, fully populated alert |
| `alerts/mixed_batch.json` | `{"alerts": [...]}` wrapper, field aliases, a naive timestamp, an invalid record and an exact duplicate |
| `alerts/sysmon_events.jsonl` | JSON Lines with Sysmon-style field names, an epoch timestamp, a numeric severity (rejected) and a malformed line |

Try them:

```bash
cybersentinel ingest examples/alerts/powershell_encoded.json
cybersentinel ingest examples/alerts/mixed_batch.json
cybersentinel ingest examples/alerts/sysmon_events.jsonl --json
```

`mixed_batch.json` and `sysmon_events.jsonl` intentionally exit with code 1
because they contain invalid records.
