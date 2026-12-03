# Investigation reports

`cybersentinel report` runs the whole pipeline and produces an investigation
report in **JSON** (for tools) and/or **Markdown** (for people). A sample
generated from the synthetic phishing example is in
[`examples/reports/`](../examples/reports/).

```bash
cybersentinel report alerts.json                                   # Markdown to stdout
cybersentinel report a.json b.jsonl --format both --output reports/  # write .json + .md
cybersentinel report alerts.json --provider virustotal --cache ti.sqlite --window 30
```

## Pipeline

```mermaid
flowchart LR
    F[alert files] --> I[ingest<br/>+ SHA-256] --> X[extract IOCs] --> E[enrich] --> D[detect]
    D --> M[ATT&CK mapping]
    X --> C[correlate]
    I & X & E & D & M & C --> R[InvestigationReport]
    R --> J[JSON] & MD[Markdown]
```

`cybersentinel.pipeline.run_pipeline()` chains the stages. The CLI's
`detect` and `report` commands both use it, so identical inputs and options
give identical analyses.

## Structure: facts are kept apart from conclusions

| Section | Contents | Nature |
|---|---|---|
| Summary | Title, severity + its basis, status, observed activity, key conclusions | Facts and conclusions, labelled separately |
| 2. Observed facts | Evidence files with SHA-256, alerts as ingested, invalid records, indicators, threat-intel results | What the input contained and providers returned |
| 3. Analysis | Timeline, detection findings with evidence, correlation with reasons, ATT&CK mappings | Automated conclusions, each with reasoning |
| 4. Recommendations | De-duplicated next steps, each tagged with the rule(s) it came from | Guidance |
| 5. Additional evidence to collect | Gaps reported by the triggered rules | Guidance |
| 6. Limitations | Generated from the run (synthetic data, failed lookups, invalid records, assumed timezones, potential-only correlation) and from the rules | Caveats |
| 7. Evidence references | Alert IDs ↔ source IDs, event fingerprints, enrichment records, rules triggered and evaluated, ATT&CK version | Traceability |
| 8. Reproducibility | Tool version, analysis times, every option used | Re-running the analysis |

### Severity and status

- **Severity** is the highest severity among the triggered rules: the
  potential impact of the most serious finding. It is **not** a likelihood
  of compromise, and the report states its basis. If no rule triggered, no
  severity is assigned.
- **Status** is always `automated analysis complete - pending analyst
  review`. CyberSentinel never closes or confirms an incident.
- The title names the most serious finding (preferring behaviour-based
  findings over reputation-only ones on a tie) and the host involved.

### Evidence integrity

- Each input file's SHA-256 is computed from exactly the bytes that were
  parsed, so the report identifies the precise evidence version analysed.
- Each alert keeps its original-event fingerprint, CyberSentinel ID and
  source system ID, so findings can be traced back to the SIEM.
- Command lines are truncated to 500 characters in reports (flagged when
  truncated); the JSON input remains the authoritative copy.

## Safety of the Markdown output

Alert fields are attacker-influenced, and Markdown viewers render links,
images and often HTML. The renderer therefore:

- HTML-escapes untrusted free text and neutralises link/image brackets,
  table pipes, emphasis, bare-URL/e-mail/`www.` auto-links, and any
  heading, list or quote marker at the start of a value;
- collapses newlines in single-line values, so a value cannot start a new
  section;
- puts short values (hosts, users, indicators) in code spans whose backtick
  fence is longer than any backtick run in the value;
- puts command lines in fenced blocks whose fence is longer than any
  backtick run inside them;
- writes only links it generates itself (ATT&CK technique URLs).

Tests feed `<script>`, `javascript:` links, images, auto-links, fake table
rows, fake headings and backtick-fence escapes through the renderer.

Files are named `cybersentinel-report-<report-id>.{json,md}` from a UUID
CyberSentinel generates. Alert content never influences a path, and files
are created exclusively, so an existing report is never overwritten.

## Limitations

- A report describes one analysis run. Investigations and their reports are
  stored by the API, but there is no case-management workflow (assignment,
  notes, closure).
- PDF output is not implemented.
- Report quality depends on the rules and enrichment used; the limitations
  section lists what each run could not see.
