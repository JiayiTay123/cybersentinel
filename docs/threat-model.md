# CyberSentinel Threat Model

A security tool processes attacker-influenced data by design: alert fields such
as command lines, file names and URLs are often written by the attacker being
investigated. This threat model treats **all alert content as untrusted input**.

This is a living document. It is reviewed at each milestone; the
"Status" column states whether a mitigation exists today or is planned.

## Assets

| Asset | Why it matters |
|---|---|
| Alert data and original events | Evidence; may contain hostnames, usernames, internal IPs |
| Investigation conclusions and reports | Drive analyst decisions; integrity is critical |
| Threat-intelligence API keys | Abuse could exhaust quotas or leak query history |
| Enrichment cache / database | Poisoning it would mislead future investigations |
| Detection rules and ATT&CK mappings | Tampering could hide real activity |

## Trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted
        AF[Alert files / SIEM exports]
        TI[Threat-intel provider responses]
        U[API / browser clients]
    end
    subgraph CyberSentinel process
        ING[ingestion]
        CORE[ioc · detection · correlation · reporting]
        DB[(SQLite)]
    end
    ENV[Environment variables<br/>secrets]
    AF -->|TB1| ING --> CORE
    TI -->|TB2| CORE
    U -->|TB3| CORE
    ENV -->|TB4| CORE
    CORE --> DB
```

- **TB1** alert input → ingestion
- **TB2** external provider responses → enrichment
- **TB3** HTTP clients (dashboard, scripts) → API
- **TB4** environment/configuration → application

## Threats and mitigations

| ID | Threat (STRIDE) | Boundary | Mitigation | Status |
|---|---|---|---|---|
| T1 | Oversized file exhausts memory (DoS) | TB1 | Configurable max input size checked before reading | Implemented |
| T2 | Deeply nested JSON triggers recursion errors (DoS) | TB1 | Explicit 64-level nesting limit, plus `RecursionError` caught and reported as invalid input | Implemented |
| T3 | Duplicate JSON keys hide a value from one parser but not another (Tampering) | TB1 | Duplicate keys rejected | Implemented |
| T4 | `NaN`/`Infinity` literals produce non-standard data | TB1 | Non-standard constants rejected | Implemented |
| T5 | Malformed or oversized fields corrupt downstream processing | TB1 | Pydantic validation, length limits, unknown-severity rejection | Implemented |
| T6 | Path is a directory/device rather than a file | TB1 | Only regular files are read | Implemented |
| T7 | Bad timestamps reorder a timeline (Tampering) | TB1 | Timezone normalisation, future-timestamp rejection, assumptions recorded | Implemented |
| T8 | Alert content leaks into logs (Information disclosure) | TB1 | Logs record counts and error locations, not field values | Implemented |
| T16 | ANSI/terminal escape sequences in alert text alter what the analyst sees in the CLI (Spoofing) | TB1 | Control characters escaped in all human-readable CLI output | Implemented |
| T17 | Crafted text causes catastrophic regex backtracking during IOC extraction (DoS) | TB1 | Bounded, token-anchored patterns; field length limits; timing tests on pathological input | Implemented |
| T18 | Attacker plants look-alike text so benign values are extracted as IOCs, or hides IOCs by obfuscation (Tampering) | TB1 | Validation with explained rejections; rejected candidates are reported, not silently dropped. Obfuscation beyond common defanging is not handled | Partial |
| T22 | Crafted command line causes catastrophic backtracking in a detection rule's regex (DoS) | TB1 | Bounded patterns in bundled rules; every rule tested against backtracking payloads; field length limits | Implemented for bundled rules; custom rules are the author's responsibility |
| T23 | Malicious rule file executes code or disables detection (Tampering/Elevation) | Rule files | `yaml.safe_load`; strict schema validation; rules loaded only from the package or a directory the user names | Implemented |
| T24 | Secrets in command lines copied into findings (Information disclosure) | TB1 | Evidence records only the matched text, truncated to 200 characters | Implemented |
| T25 | Attacker floods alerts that share a host, user or common indicator to merge unrelated activity into one group, or to hide an alert in noise (Tampering) | TB1 | Contextual reasons are only `potential`; confirmed-only grouping option; ignore lists for noisy entities; every link lists its reasons for review | Partial |
| T26 | Tampered or outdated ATT&CK data mislabels findings (Tampering) | Package data | Extract built from an official release with recorded SHA-256; deterministic builder; tests reject deprecated/revoked or missing techniques | Implemented |
| T27 | Report written over an existing file or to an attacker-chosen path (Tampering) | Reports | UUID-based file names only; exclusive create, never overwrite | Implemented |
| T28 | Report misrepresents which evidence was analysed (Repudiation) | Reports | SHA-256 of the exact bytes parsed; per-alert fingerprints and source IDs; options and versions recorded | Implemented |
| T29 | Oversized or endless request bodies exhaust memory (DoS) | TB3 | Body limit on declared length and on bytes actually received (chunked uploads) | Implemented |
| T30 | Sensitive alert data leaks through logs or browser caches (Information disclosure) | TB3 | Logs record method, path, status, duration only (uvicorn access log disabled); `Cache-Control: no-store`; report downloads as attachments | Implemented |
| T31 | XSS in the dashboard from alert text or report Markdown (Tampering/Elevation) | Browser | React escaping only (no `dangerouslySetInnerHTML`); report Markdown rendered with raw HTML skipped, images dropped and links restricted to attack.mitre.org; tests with script, onerror and javascript: payloads | Implemented |
| T32 | API key exposed from the browser (Information disclosure) | Browser | Kept in sessionStorage (cleared on tab close), sent only as a header to the same origin, never in URLs; no-referrer policy | Partial: readable by any script on the page |
| T33 | Vulnerable or malicious npm dependencies (Supply chain) | Build | Few dependencies; lockfile committed; `npm ci`; CI audit fails on high/critical advisories | Implemented |
| T34 | Container escape or tampering after a compromise of the API or nginx (Elevation of privilege) | Containers | Non-root users, read-only root filesystems, all capabilities dropped, `no-new-privileges`, multi-stage images without build tools; checked in CI | Implemented |
| T35 | Secrets or local data baked into images (Information disclosure) | Build | `.dockerignore` excludes `.env*`, databases, caches and `.git`; secrets passed only as runtime environment variables | Implemented |
| T36 | API exposed on the network by the container setup (Spoofing) | Containers | API port never published; only the dashboard, on 127.0.0.1; the unauthenticated container bind requires an explicit `--allow-unauthenticated` flag | Implemented |
| T9 | API keys committed or logged (Information disclosure) | TB4 | Keys only from env vars or a git-ignored `.env`; existing env wins; key redacted from `repr` and never placed in results or logs; HTTPS only | Implemented |
| T10 | Malicious or malformed provider response (Tampering) | TB2 | Responses parsed defensively; malformed data becomes an `error` result; only short identifier-like provider error codes are echoed; provider + timestamps stored; reputation never treated as proof | Implemented |
| T19 | Internal IPs/hostnames leaked to third-party services (Information disclosure) | TB2 | Private/reserved IPs and reserved domains are never sent to external providers | Implemented |
| T20 | Cache poisoning or stale intelligence misleads later investigations (Tampering) | TB2 | Only definitive results cached; TTL expiry; cached results flagged `from_cache` with the original lookup time; local file under the user's control | Partial: cache file is not integrity-protected |
| T21 | Quota exhaustion or account suspension from excessive requests (DoS) | TB2 | Client-side rate limiter (4/min, 500/day), cache, per-run lookup budget | Implemented |
| T11 | Injection via alert text into Markdown reports (links, HTML, fake sections) | TB1→reports | Untrusted text HTML-escaped with link/auto-link/table/block markers neutralised; values in backtick-safe code spans and fences; injection tests | Implemented (Markdown reports and dashboard) |
| T12 | SQL injection | TB3 | SQLAlchemy expressions with bound parameters only; injection-style filter test | Implemented |
| T13 | Unauthenticated API access / overly broad CORS | TB3 | Loopback bind by default; non-loopback refused without an API key; constant-time key check; explicit CORS allow-list (no `*`) | Implemented |
| T14 | Internal errors or rejected input exposed in responses | TB3 | Generic 500s; validation errors list fields without input values; details only in server logs | Implemented |
| T15 | Over-trusting automated verdicts (analyst misled) | All | Evidence-backed explanations; unknown ≠ benign; reputation ≠ malicious | Design principle |

## Security assumptions

- CyberSentinel runs on an analyst-controlled machine or trusted internal host.
- Input data is synthetic, public, or from an environment the user is
  authorised to analyse.
- The operating system and Python runtime are patched and trusted.

## Known limitations

- The API supports one optional shared key: no user accounts, roles or
  per-user audit trail, no TLS (use a reverse proxy), no client rate limiting.
- The SQLite database file is not encrypted; protect it with file-system
  permissions.
- The local process can read any file the user points it at; it does not
  sandbox the filesystem beyond requiring a regular file.
- Duplicate detection only finds exact duplicates of the raw record.
- The enrichment cache is a plain SQLite file. Anyone who can write to it can
  alter cached results.
- Sending a public IP, domain or hash to VirusTotal discloses that it was
  observed. Analysts should consider this before enriching sensitive cases.
