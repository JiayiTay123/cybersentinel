# CyberSentinel: explainable automation of security alert investigation

*Research report. All experiments use synthetic data; see section 13.*

## 1. Abstract

Security analysts spend much of each investigation on repetitive work:
extracting indicators from alerts, looking them up in threat intelligence,
finding related alerts and writing up evidence. CyberSentinel is an
open-source tool that automates these steps while keeping every conclusion
explainable. Findings cite their evidence, separate severity from
confidence, and state what information is missing. This report asks whether
automated indicator enrichment and evidence correlation can improve
investigation efficiency while keeping acceptable detection accuracy.

On a deterministic, labelled synthetic dataset (530 alerts, 170 malicious,
three seeds), enrichment raised recall at a "confidence ≥ medium" operating
point from 0.382 to 0.806, with precision 0.820 and a false-positive rate of
0.083. Grouping alerts by *confirmed* links (specific shared facts) was
almost always correct (link precision 0.980–1.000), while contextual
*potential* links were right only about half the time. Correlation reduced
the number of triage units by 9–22% at a 60-minute window, and the analysis
cost about 0.11 ms per alert. The evaluation also exposed a real defect,
which was fixed, and quantified known weaknesses such as obfuscated commands
(0 of 15 detected). Analyst efficiency itself was not measured.

## 2. Introduction

Security operations centres receive far more alerts than analysts can
examine in depth. Much triage work is mechanical, but automating it carries
a risk. Opaque scores, or a verdict of "malicious" based on one reputation
lookup, give analysts conclusions they cannot verify. CyberSentinel explores
the opposite design: automate the groundwork, and make every automated
statement traceable to evidence.

## 3. Problem statement

Given security alerts from heterogeneous sources, produce an investigation
that answers: what happened, which hosts and users were involved, which
indicators were observed and what is known about them, which events are
related, which ATT&CK techniques the evidence supports, and what remains
unknown. The answer must separate observed facts from conclusions, and must
never treat an unknown indicator as benign or a reputation hit as proof.

## 4. Background

- **Indicators of compromise (IOCs)** such as IP addresses, domains and file
  hashes appear in alert fields and free text, often *defanged*
  (`evil[.]example`) to prevent accidental clicks.
- **Threat-intelligence reputation** reports how many sources have flagged
  an indicator. It describes the indicator's history, not what happened on a
  given host.
- **Rule-based detection** matches known patterns of behaviour; its
  weaknesses are false positives from legitimate look-alike activity and
  evasion by obfuscation.
- **Correlation** groups alerts that share entities (hosts, users,
  indicators) or a process relationship within a time window.
- **MITRE ATT&CK®** is a public knowledge base of adversary tactics and
  techniques, used here to describe detected behaviour.

## 5. Research question

> Can automated IOC enrichment and evidence correlation improve security
> investigation efficiency while maintaining acceptable detection accuracy?

Operationalised (see [research-methodology.md](research-methodology.md)):

- **H1:** enrichment increases recall at confidence ≥ medium without a large
  rise in false positives.
- **H2:** confirmed-link grouping is more precise than grouping by all links,
  at the cost of recall; wider windows trade precision for fewer triage
  units.
- **H3:** the processing cost per alert is negligible.

## 6. System architecture

A modular Python monolith with a REST API and a web dashboard
([architecture.md](architecture.md)):

```mermaid
flowchart LR
    A[Alert files / API] --> B[Ingestion] --> C[IOC extraction] --> D[Enrichment]
    B --> E[Detection rules]
    D --> E
    C --> F[Correlation]
    E --> G[ATT&CK mapping]
    E & F & G --> H[Reports]
    H --> I[(SQLite)] --> J[REST API] --> K[Dashboard]
```

Key design choices: strict, untrusted-input-safe ingestion; regex candidates
validated by dedicated validators; enrichment status kept separate from
assessment; YAML rules with required and corroborating conditions; a
confidence label derived by a documented step rule; links classified as
*confirmed* or *potential* with reasons; evidence-based ATT&CK mappings using
pinned official data (v20.1); reports separating facts from analysis.

## 7. Methodology

An offline, reproducible experiment: generate a labelled dataset with a
fixed seed, ingest it as a file, run the same pipeline as the CLI and API,
and compare outputs with ground truth. Six experiments cover detection,
enrichment ablation, robustness to enrichment failure, correlation, ATT&CK
mapping, and ingestion and processing time. Three seeds (42, 7, 2026) show
which results depend on the random draw.

## 8. Dataset

A generator produces scenario families (details in
[research-methodology.md](research-methodology.md)):

- **Malicious incidents:** phishing chains (about 20% with infrastructure
  unknown to threat intelligence), Office documents starting encoded
  PowerShell followed by discovery, LSASS credential dumping, known-bad files,
  and obfuscated PowerShell designed to evade the rules.
- **Benign activity, including look-alikes:** administrative scripts, a
  management agent using encoded PowerShell, installers run from Downloads,
  interactive `whoami`, ordinary browsing with reputation noise, shared-hosting
  IPs with unrelated bad reputation, and DNS lookups.
- **Faulty input:** malformed records, broken JSON lines and exact
  duplicates.

Per seed: 575 input lines, 530 valid alerts (170 malicious in 95 incidents,
360 benign). All values are synthetic (RFC 5737 documentation IPs, `.example`
and `.test` domains, random hashes). The datasets are committed in
`data/evaluation/`.

## 9. Implementation

Python 3.12+ with Pydantic, SQLAlchemy and FastAPI; React and TypeScript for
the dashboard; Docker Compose for deployment. About 500 automated backend
tests and 30 frontend tests run in continuous integration on Python 3.12–3.14,
alongside a Docker smoke test. The evaluation harness
(`cybersentinel.evaluation`) reuses the production pipeline and replaces only
the threat-intelligence provider, with one loaded from the dataset's
synthetic records.

## 10. Evaluation metrics

Precision, recall, F1 and false-positive rate at alert level, for three
operating points (any finding; confidence ≥ medium; ≥ high). Per-rule
precision and recall against design intent. Enrichment success rate.
Pair-counting precision, recall and F1 for correlation, and link precision
by strength. Triage units (groups plus unrelated alerts) and their reduction.
Micro-averaged precision and recall of ATT&CK technique sets. Wall-clock time
per alert. Undefined ratios are reported as n/a.

## 11. Results

Seed 42, with the range over three seeds where it differs (full tables in
[evaluation.md](evaluation.md)).

| Experiment | Result |
|---|---|
| Detection, confidence ≥ medium | precision 0.820, recall 0.806, F1 0.813, FPR 0.083 (F1 0.792–0.813 across seeds) |
| Detection, any finding | precision 0.589, recall 0.841, FPR 0.278 |
| Without enrichment (≥ medium) | precision 0.765, recall 0.382, F1 0.510, FPR 0.056 |
| 50% enrichment failures (≥ medium) | recall 0.612 (0.600–0.635) |
| Correlation, 60 min, all links | pair precision 0.709 (0.617–0.709), recall 1.000, 20.6% fewer triage units |
| Correlation, 60 min, confirmed only | pair precision 1.000 (0.926–1.000), recall 0.500, 9.4% fewer triage units |
| Link precision, confirmed vs potential | 1.000 vs 0.588 (0.980–1.000 vs 0.495–0.588) |
| ATT&CK mapping | precision 0.657, recall 0.788; exact match on 149 of 170 malicious alerts |
| Evasive PowerShell | 0 of 15 detected |
| Ingestion | 530 of 530 valid alerts; 25 of 25 invalid inputs and 20 of 20 duplicates reported |
| Processing time | 0.115 ms per alert (0.111–0.116), excluding network and rate limits |

## 12. Discussion

**H1: supported on this dataset.** Enrichment roughly doubled recall at the
medium operating point. The cost was 10 extra false positives, all from IPs
with reputation inherited from unrelated tenants. Phishing showed the
dependence clearly: all alerts were flagged when the infrastructure was known
to threat intelligence, and only the executable-launch alert when it was not.

**H2: supported.** The confirmed/potential distinction carried real
information: confirmed links were almost always right, while about half of
potential links joined unrelated alerts. The trade-off is recall, because by
design some true relationships have only contextual evidence. Wider windows
lowered the number of triage units further but grouped unrelated activity,
so a shorter window or confirmed-only grouping is the safer default.

**H3: supported for computation.** At about 0.1 ms per alert, the automation
itself is negligible. Real-world latency comes from external lookups, which
are rate-limited.

**Confidence as an operating threshold.** The ordinal confidence label,
derived from corroboration, separated weak behavioural matches from
corroborated ones well: moving from "any finding" to "≥ medium" removed 70%
of false positives while keeping 96% of true positives.

**Failures are informative.** The evaluation surfaced a real defect: a dump
file name (`l.bin`) extracted as a domain created a false *confirmed*
correlation between unrelated incidents. It was fixed with a regression test.
It also quantified designed-in weaknesses: obfuscation defeats
command-line rules, and name-only process lineage occasionally links
separate incidents on the same host.

## 13. Limitations

The dataset and the rules share an author, so the results show the system
behaves as designed, not that it detects real attacks. The data is
synthetic, with a far higher malicious base rate than real alert streams
(which would lower precision). The threat intelligence is cleaner than real
feeds, the samples are small, and efficiency was measured only through
proxies, not through analysts. The full discussion is in
[limitations.md](limitations.md).

## 14. Future work

- Evaluate on public, licence-compatible datasets of real or emulated
  attack telemetry, at realistic base rates.
- Add process IDs and parent process IDs to lineage correlation.
- Normalise command lines (de-obfuscation) before rule matching, and measure
  the effect on the evasion family.
- A user study: analysts triaging the same cases with and without
  CyberSentinel, measuring time and decision quality.
- More rules and ATT&CK coverage (for example phishing links, T1566.002), a
  second threat-intelligence provider, and calibration of confidence labels
  against analyst judgement.

## 15. References

- MITRE ATT&CK®, Enterprise ATT&CK v20.1, The MITRE Corporation.
  https://attack.mitre.org/ and the STIX data at
  https://github.com/mitre-attack/attack-stix-data
- J. Arkko, M. Cotton, L. Vegoda. *IPv4 Address Blocks Reserved for
  Documentation*. RFC 5737, IETF, 2010.
- D. Eastlake, A. Panitz. *Reserved Top Level DNS Names*. RFC 2606, IETF,
  1999.
- S. Cheshire, M. Krochmal. *Special-Use Domain Names*. RFC 6761, IETF, 2013.
- VirusTotal API v3 documentation. https://docs.virustotal.com/reference/overview
- National Institute of Standards and Technology. *Secure Hash Standard
  (SHS)*. FIPS PUB 180-4, 2015.

© 2026 The MITRE Corporation for ATT&CK content; this work is reproduced and
distributed with the permission of The MITRE Corporation. CyberSentinel is
not affiliated with or endorsed by MITRE.
