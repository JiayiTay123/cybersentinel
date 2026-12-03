# Research methodology

## Research question

> Can automated IOC enrichment and evidence correlation improve security
> investigation efficiency while maintaining acceptable detection accuracy?

The question has two parts, and this project can measure them to very
different extents:

| Part | What can be measured here | What cannot |
|---|---|---|
| Detection accuracy | Alert-level precision, recall, F1 and false-positive rate against ground truth, with and without enrichment | Accuracy on real enterprise telemetry |
| Investigation efficiency | Proxies: automation processing time, and how far correlation reduces the number of items to triage, together with how often grouped alerts really belong together | Analyst time saved, decision quality, or workload in a real SOC (that would need a user study) |

The evaluation therefore answers a narrower, testable question:

> On a labelled synthetic dataset, (1) how accurately do the rules flag
> malicious alerts, and how much does threat-intelligence enrichment change
> that; (2) how accurately does correlation group alerts of the same
> incident, and how far does it reduce the number of triage units; and
> (3) at what processing cost?

## Hypotheses

- **H1 (enrichment):** enrichment increases recall at an operating threshold
  of confidence ≥ medium without a large increase in false positives.
- **H2 (correlation):** grouping by *confirmed* links (specific shared facts)
  is more precise than grouping by all links, at the cost of recall, and a
  wider time window trades precision for fewer triage units.
- **H3 (cost):** automated processing adds negligible time per alert compared
  with manual triage.

## Design

A reproducible offline experiment:

1. **Generate** a labelled dataset with a fixed seed
   (`cybersentinel.evaluation.dataset`).
2. **Ingest** it from a JSON Lines file exactly as a user would, including
   malformed records, broken lines and duplicates.
3. **Run** the same pipeline as the CLI and API (`analyze_alerts`):
   extraction, enrichment, detection, ATT&CK mapping, correlation.
4. **Compare** outputs with ground truth (`cybersentinel.evaluation.runner`).
5. **Repeat** for three seeds (42, 7, 2026) to see which results depend on
   the random draw.

### Dataset

The generator builds *scenario families*. All values are synthetic: invented
hosts and users, IPs from RFC 5737 documentation ranges or private space,
domains under `.example`/`.test`, random hashes.

| Family | Per seed | Malicious | Purpose |
|---|---|---|---|
| phishing_chain | 25 incidents × 3 alerts | yes | email → proxy visit → executable from Downloads; ~20% use infrastructure *missing* from threat intelligence |
| office_powershell | 25 × 2 | yes | Office starts hidden encoded PowerShell, then `whoami /all` |
| credential_dump | 15 | yes | ProcDump or comsvcs MiniDump of LSASS |
| malicious_file | 15 | yes | file whose hash is known-bad |
| evasive_powershell | 15 | yes | encoded PowerShell with caret/quote obfuscation, *designed to evade the rules* |
| admin_powershell | 60 | no | `-ExecutionPolicy Bypass -File` scripts |
| managed_encoded_powershell | 20 | no | management agent (CcmExec) legitimately using `-EncodedCommand` |
| installer_download | 40 | no | installers run from Downloads (half with a known-clean hash) |
| interactive_whoami | 30 | no | `whoami /groups` from an interactive shell |
| web_browsing | 150 | no | proxy traffic; some domains with 1–2 detections (noise) |
| shared_hosting | 10 | no | benign site on an IP with 3–6 detections from unrelated tenants |
| dns_lookup | 50 | no | DNS queries to unknown domains |
| malformed | 20 | invalid | missing/invalid timestamp, numeric severity, missing title, invalid IP |

Plus 20 exact duplicate records and 5 broken JSON lines: 575 input lines,
530 valid unique alerts (170 malicious in 95 incidents, 360 benign).

The benign look-alikes and the evasive family exist so that the evaluation can
show false positives and false negatives, not only successes. Events are
spread over seven days across 60 workstations, 8 servers and 80 users, so
unrelated alerts share hosts and users by chance, as background noise does.

### Ground truth

Each alert's label records: malicious or benign; the incident it belongs to
(malicious scenarios only); the rules that *should* flag it (design intent);
the ATT&CK techniques its behaviour demonstrates within the system's mapped
set; techniques it shows that no rule covers (for example T1566.002 for the
phishing email); and whether it is an evasion attempt or uses infrastructure
known to threat intelligence.

### Threat intelligence in the experiment

Enrichment uses the mock provider loaded with the dataset's own synthetic
threat-intelligence records. Malicious indicators get 3–60 detections when
"known"; benign ones get 0, 1–2 (noise), or 3–6 (shared hosting); "unknown"
indicators have no record. This makes enrichment behave like a provider with
good but incomplete coverage. It is an idealisation: real reputation data is
noisier and can be stale or wrong.

## Experiments and metrics

| ID | Experiment | Metrics |
|---|---|---|
| E1 | Detection on the full pipeline | Per alert: flagged if it has any finding / a finding with confidence ≥ medium / ≥ high. Precision, recall, F1, false-positive rate (FPR = FP / (FP + TN)); per family; per rule (precision on malicious alerts, recall against expected) |
| E2 | Enrichment ablation | E1 with enrichment disabled |
| E3 | Robustness to enrichment failure | E1 when 20% / 50% of lookups fail (deterministic simulated errors); enrichment success rate = definitive results / lookups |
| E4 | Correlation | Pair-counting precision, recall, F1 of predicted groups against incident membership, for windows 15/60/240 minutes and both grouping modes; precision of confirmed vs potential links; *triage units* = groups + unrelated alerts, and unit reduction = 1 − units / alerts |
| E5 | ATT&CK mapping | Micro-averaged precision/recall/F1 of technique sets per alert; exact-match rate on malicious alerts; mappings on benign alerts |
| E6 | Ingestion and cost | Valid alerts ingested, invalid and duplicate records reported, wall-clock time of the pipeline (median of 5 runs) |

Undefined ratios (for example precision with no predictions) are reported as
"n/a", never as 0 or 1.

## Reproducibility

```bash
cybersentinel evaluate --seed 42 --repeats 5   # also seeds 7 and 2026
```

The dataset and every metric except timing are deterministic per seed and
version; the committed datasets (`data/evaluation/`) and results
(`evaluation/results/`) can be regenerated and compared with `git diff`.
Timings depend on the machine and are recorded with its platform.

## Validity

See [limitations.md](limitations.md). The main threat is **construct
validity**: the dataset and the rules were written by the same author, so
the evaluation shows whether the implementation behaves as designed on
representative cases, not how well it detects real attacks.
