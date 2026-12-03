# Evaluation

Results of the experiments defined in
[research-methodology.md](research-methodology.md), measured with
`cybersentinel evaluate` (CyberSentinel 0.1.0.dev0, 6 rules, ATT&CK v20.1).
Seed 42 is the primary run; "range" columns give the minimum–maximum over
seeds 42, 7 and 2026. Full tables:
[evaluation/results/](../evaluation/results/). All data is synthetic; read
with [limitations.md](limitations.md).

## E1 Detection accuracy

530 valid alerts, 170 malicious.

| Flagged when | Precision | Recall | F1 | FPR | Range (P / R / F1) |
|---|---|---|---|---|---|
| any finding | 0.589 | 0.841 | 0.693 | 0.278 | 0.582–0.589 / 0.818–0.841 / 0.680–0.693 |
| confidence ≥ medium | **0.820** | **0.806** | **0.813** | **0.083** | 0.814–0.820 / 0.771–0.806 / 0.792–0.813 |
| confidence ≥ high | 0.836 | 0.600 | 0.699 | 0.056 | 0.832–0.839 / 0.582–0.612 / 0.685–0.708 |

**Confidence works as an operating threshold.** Counting every finding
flags all benign installers run from Downloads, all interactive `whoami`
commands and all managed encoded PowerShell (100 false positives at seed 42).
Requiring confidence ≥ medium removes 70 of them (installers and `whoami`
only reach *low* confidence without corroboration) for a loss of 6 true
positives. Requiring *high* removes another 10 false positives but loses 35
true positives.

**What is detected and what is missed (seed 42):**

| Family | Malicious | Flagged (any) | Flagged (≥ medium) |
|---|---|---|---|
| credential_dump | yes | 15 / 15 | 15 / 15 |
| office_powershell | yes | 50 / 50 | 50 / 50 |
| malicious_file | yes | 15 / 15 | 15 / 15 |
| phishing_chain | yes | 63 / 75 | 57 / 75 |
| evasive_powershell | yes | **0 / 15** | 0 / 15 |
| managed_encoded_powershell | no | 20 / 20 | **20 / 20** |
| shared_hosting | no | 10 / 10 | **10 / 10** |
| installer_download | no | 40 / 40 | 0 / 40 |
| interactive_whoami | no | 30 / 30 | 0 / 30 |
| admin_powershell, web_browsing, dns_lookup | no | 0 / 260 | 0 / 260 |

- All 15 **evasive** PowerShell commands were missed: caret insertion and
  quoting defeat the command-line pattern. This confirms a documented
  limitation and quantifies it.
- The 30 false positives that survive the medium threshold come from two
  sources the rules cannot tell apart from attacks: a management agent
  running encoded PowerShell (high confidence, because `-NonInteractive`
  and a Base64 payload corroborate it), and shared-hosting IPs with
  reputation from unrelated tenants.
- **Phishing depends on threat-intelligence coverage.** When the
  infrastructure was in threat intelligence, 57 of 57 alerts were flagged.
  When it was not, only 6 of 18 were (the executable run from Downloads,
  at low confidence).

**Per rule (seed 42):** CS-WIN-002 (LSASS) and CS-WIN-003 (Office child
process) were exact (precision and recall 1.000). CS-TI-001 reached precision
0.878 and recall 0.800 against expected (misses are the unknown
infrastructure). The behaviour-only rules CS-WIN-001/004/005 have low
precision on their own (0.556 / 0.455 / 0.385), which is why their base
confidence is low and they rely on corroboration.

## E2 Enrichment ablation (H1)

| Threshold | With enrichment P / R / F1 / FPR | Without enrichment P / R / F1 / FPR |
|---|---|---|
| any finding | 0.589 / 0.841 / 0.693 / 0.278 | 0.500 / 0.529 / 0.514 / 0.250 |
| confidence ≥ medium | 0.820 / **0.806** / 0.813 / 0.083 | 0.765 / **0.382** / 0.510 / 0.056 |
| confidence ≥ high | 0.836 / 0.600 / 0.699 / 0.056 | 0.667 / 0.235 / 0.348 / 0.056 |

At the medium threshold, enrichment more than doubled recall (0.382 → 0.806)
while the false-positive rate rose from 0.056 to 0.083 (20 → 30 of 360 benign
alerts, the extra 10 being the shared-hosting cases). Precision also
increased. The without-enrichment numbers are identical for all three seeds,
because without threat intelligence the outcome no longer depends on the
random coverage draw. **H1 is supported on this dataset**, with the caveat
that the evaluation's threat intelligence is cleaner than real feeds.

## E3 Robustness to enrichment failures

| Simulated lookup error rate | Enrichment success | Recall (any) | Recall (≥ medium) |
|---|---|---|---|
| 0% | 1.000 | 0.841 | 0.806 |
| 20% | 0.810 | 0.806 | 0.747 |
| 50% | 0.495 | 0.724 | 0.612 |

(Seed 42; at 50% failures recall ≥ medium ranged 0.600–0.635 across seeds.)
Failed lookups are reported as *unknown*, never as benign, so detection
degrades gradually rather than failing: behaviour rules keep working without
threat intelligence. Precision barely moved (0.589 → 0.559 at "any").

## E4 Correlation (H2)

Pair-counting scores against incident membership (seed 42):

| Window | Grouping | Pair precision | Pair recall | Pair F1 | Triage units (530 alerts) | Unit reduction |
|---|---|---|---|---|---|---|
| 15 min | all links | 0.849 | 0.560 | 0.675 | 468 | 11.7% |
| 15 min | confirmed only | 1.000 | 0.440 | 0.611 | 486 | 8.3% |
| 60 min | all links | 0.709 | 1.000 | 0.830 | 421 | 20.6% |
| 60 min | confirmed only | 1.000 | 0.500 | 0.667 | 480 | 9.4% |
| 240 min | all links | 0.258 | 1.000 | 0.411 | 334 | 37.0% |
| 240 min | confirmed only | 1.000 | 0.500 | 0.667 | 480 | 9.4% |

Across seeds at 60 minutes: all-links precision 0.617–0.709 (recall 1.000),
confirmed-only precision 0.926–1.000 (recall 0.500).

**Link precision by strength (60 minutes):**

| Strength | Seed 42 | Range over seeds |
|---|---|---|
| confirmed | 50 / 50 = 1.000 | 0.980–1.000 |
| potential | 50 / 85 = 0.588 | 0.495–0.588 |

- The *confirmed* / *potential* distinction is meaningful: confirmed links
  were almost always correct, while about half of potential links (same
  host or user only) joined unrelated alerts. **H2 is supported.**
- Confirmed-only grouping recalls exactly half of true pairs. In each phishing
  chain only the email-to-proxy pair shares a specific fact; the executable
  joins only through host and user, by design a *potential* link.
- **Window size is a real trade-off.** Widening from 60 to 240 minutes with
  all links cut triage units further (−37%), but pair precision collapsed to
  0.258 as background alerts on the same hosts were chained in.
- Every confirmed link joining different incidents (0–3 per seed, more with
  wider windows) came from **process lineage**, which compares process
  *names* only because the alerts carry no parent process IDs. Two Office
  PowerShell incidents on the same host within the window were linked.

## E5 ATT&CK mapping

| Measure | Seed 42 | Range |
|---|---|---|
| Micro precision / recall / F1 | 0.657 / 0.788 / 0.717 | 0.654–0.657 / 0.777–0.788 / 0.710–0.717 |
| Exact technique set on malicious alerts | 149 / 170 (0.876) | 147–149 / 170 |
| Benign alerts given a mapping | 50 | 50 |

- **Misses** (36 techniques at seed 42): the evasive alerts (T1059.001 and
  T1027.010, never detected) and T1204.002 on executables whose hash was
  unknown. That mapping deliberately requires a flagged hash.
- **False mappings** come entirely from benign alerts that the rules flag:
  the management agent's encoded PowerShell (T1059.001, T1027.010) and
  interactive `whoami` (T1033). The *behaviour* is real; it is simply not
  malicious. Mappings describe behaviour, not intent.
- T1566.002 (phishing link) appears in 25 alerts but no rule maps it: a
  measured coverage gap.

## E6 Ingestion and cost (H3)

- All 530 valid alerts were ingested; all 25 invalid inputs (20 malformed
  records, 5 broken JSON lines) were reported and none was ingested; all 20
  duplicates were detected. Identical for all three seeds.
- The analysis pipeline (extraction, enrichment with the in-process mock
  provider, detection, ATT&CK mapping, correlation) took a median of
  **0.058 s for 530 alerts (0.109 ms per alert)** over 5 runs (range over
  seeds 0.109–0.116 ms per alert), on Windows 11 with Python 3.14 and an
  Intel processor; ingestion added about 0.1 s.
- This excludes network latency. With a real provider, enrichment time is
  dominated by API rate limits (4 lookups per minute on VirusTotal's free
  tier), which caching and the per-run budget mitigate but do not remove.
  **H3 holds for the computation**, not for rate-limited external lookups.

## Findings during the evaluation

The evaluation found a defect. In its first run, the file name `l.bin` in
a comsvcs MiniDump command line was extracted as a domain. Two unrelated
credential-dumping incidents shared it and were linked as **confirmed**.
At seed 42 this made confirmed-link precision 0.980 (50/51) and
confirmed-only pair precision 0.909 at 240 minutes. `.bin`/`.raw` were added
to the file-extension list with a regression test (commit "fix: stop
treating .bin dump files as domains"), and the results above are from after
the fix. Without the evaluation, this false link would have stayed hidden.

## Answer to the research question

On this synthetic dataset:

- **Enrichment improved detection.** At the chosen operating point
  (confidence ≥ medium), recall rose from 0.382 to 0.806 with precision
  0.820 and a false-positive rate of 0.083.
- **Correlation can reduce the number of items to triage,** by 9–22% at a
  60-minute window across the three seeds. That ranges from about 9.5% using
  only confirmed links, which were essentially always correct, to about 21%
  when potential links are included, at a pair precision of about 0.6–0.7. Wider windows reduce the count further
  but group unrelated alerts.
- **The automation cost per alert is negligible** compared with any manual
  step.

Whether this improves *investigation efficiency* in practice was not
measured: that needs analysts working real cases. The results support the
mechanisms the question relies on, under the limitations listed in
[limitations.md](limitations.md).
