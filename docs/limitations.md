# Limitations

This page collects the limitations of CyberSentinel's evaluation and of the
system itself. Numbers quoted are from [evaluation.md](evaluation.md).

## Limitations of the evaluation

### Construct validity: the same author wrote the data and the rules

The scenarios, their labels and the detection rules were all designed by the
project author. The dataset therefore tests whether the implementation
behaves as *designed* on representative cases. It does not establish how
well it detects real attacks. Benign look-alikes, unknown infrastructure and
deliberately evasive commands were included to avoid a trivially perfect
score, but they are still the author's idea of what is hard.

### External validity: synthetic data does not generalise automatically

- Real telemetry is noisier, more varied and far larger. The base rate here
  (170 malicious of 530 alerts, about 32%) is much higher than in a real SOC,
  where malicious alerts are rare. Precision would be **lower** at a realistic
  base rate with the same false-positive rate.
- Real threat intelligence is less clean than the evaluation's provider:
  coverage gaps exist here (about 20% of phishing infrastructure), but there
  is no stale, contradictory or wrong reputation beyond the shared-hosting
  case.
- No real attacker adapted to the rules. The evasion family uses three
  simple obfuscations; real evasion is more varied.

### Statistical limitations

- 170 malicious alerts in 95 incidents per seed: small samples, so
  differences of a few alerts move the metrics noticeably. No confidence
  intervals are reported.
- Three seeds show which results depend on the random draw, but they do not
  form a statistical sample of datasets. Detection outcomes vary across seeds
  only through how many phishing incidents use unknown infrastructure; every
  other family behaves identically by construction.
- Confidence thresholds were compared on the same data used to report
  results; there is no held-out tuning set.

### Measuring "efficiency"

Investigation efficiency was not measured directly. The proxies are
automation time per alert and the reduction in triage units from
correlation. Whether analysts would work faster or decide better was not
studied; that would need a user study with real cases.

### Timing

Processing times come from one Windows 11 machine with Python 3.14 and use
an in-process mock provider. They exclude network latency and the API rate
limits that dominate real enrichment (VirusTotal's free tier allows 4
lookups per minute).

## Limitations of the system (shown by the evaluation)

| Limitation | Evidence |
|---|---|
| Command-line obfuscation evades the PowerShell rule | 0 of 15 evasive commands detected |
| Behaviour-only rules cannot tell administration from attack | 20 of 20 managed encoded PowerShell flagged at high confidence; installers and interactive `whoami` flagged at low confidence |
| Reputation rules inherit threat-intelligence errors | 10 of 10 shared-hosting alerts flagged |
| Detection of phishing depends on threat-intelligence coverage | 57 of 57 alerts flagged when the infrastructure was known, 6 of 18 when not |
| Process lineage compares names, not process IDs | 0–3 wrong confirmed links per seed, all from lineage |
| Contextual correlation (same host or user) is noisy | about half of potential links join unrelated alerts |
| ATT&CK mapping describes behaviour, not intent | 50 benign alerts received technique mappings |
| Coverage gaps | T1566.002 appears in 25 alerts, but no rule maps it; 5 techniques mapped in total |

## Other limitations of the system

- Six detection rules, all hand-written; no learning from feedback.
- One real threat-intelligence provider (VirusTotal), limited to
  non-commercial use on its free tier. Its client is tested against mock
  HTTP responses in the API's documented format, not against the live
  service.
- Correlation is pairwise within one time window. Groups can chain alerts
  that are only indirectly related.
- The REST API supports at most one shared key: no user accounts, roles or
  audit trail; no TLS of its own; no rate limiting of clients.
- The SQLite database is not encrypted, and there are no schema migrations
  yet.
- IPv6, URLs, e-mail addresses and SHA-512 are not extracted as indicators.
- Timezone-naive timestamps are assumed to be UTC (and flagged).
- The Docker images are verified in CI; they have not been run on the
  author's machine.
