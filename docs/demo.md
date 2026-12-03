# Demonstration guide

A walkthrough for presenting CyberSentinel in about 8 minutes, with the
points each step demonstrates. Everything runs locally on synthetic data.

## Before you start (5 minutes, once)

```bash
pip install -e ".[dev]"                          # Python 3.12+
cybersentinel import examples/alerts/phishing_defanged.json examples/alerts/powershell_encoded.json \
                     examples/alerts/mixed_batch.json examples/alerts/sysmon_events.jsonl
cybersentinel serve                              # terminal 1: API on 127.0.0.1:8000
cd frontend && npm ci && npm run dev             # terminal 2: dashboard on 127.0.0.1:5173
```

Or, with Docker: `docker compose up --build` and open `http://127.0.0.1:8080`,
then import the examples with
`docker compose exec api cybersentinel import examples/alerts/phishing_defanged.json`.

## 1. The problem (30 seconds)

Analysts repeat the same groundwork for every alert: pull out indicators,
look them up, find related alerts, write it up. Automating that is easy;
automating it *so an analyst can trust and check it* is the point of
CyberSentinel.

## 2. Ingestion and IOCs on the command line (1.5 minutes)

```bash
cybersentinel ingest examples/alerts/mixed_batch.json
cybersentinel iocs examples/alerts/phishing_defanged.json --show-rejected
```

Show:

- The invalid record is reported with *which field* failed, and the exact
  duplicate is skipped. One bad record never stops the batch.
- A timestamp without a timezone is assumed UTC **and the assumption is
  recorded**.
- `login[.]pay-portal[.]example` is refanged and marked "defanged in
  source"; `invoice-8812.exe` is rejected as a file name, *with the reason*.

Talking point: alert content is attacker-controlled, so it is treated as
untrusted input (size limits, strict JSON, duplicate-key rejection, no
input echoed in errors, terminal escape sequences neutralised).

## 3. Explainable detection (1.5 minutes)

```bash
cybersentinel detect examples/alerts/powershell_encoded.json
```

Show one finding top to bottom: the rule, **why it matters**, the **evidence**
(required vs corroborating), how **confidence** was derived, what is
**missing**, the **next steps**, and the ATT&CK technique with *why this
evidence demonstrates it*.

Talking points: severity (impact if malicious) and confidence (how well this
alert supports the rule) are separate, and neither is a probability.
"No findings" is never presented as "benign".

## 4. The dashboard (2 minutes)

- **Dashboard:** totals and severity bar lists (every bar labelled with name
  and count).
- **Investigations → Phishing chain:** run the analysis, then show
  *Related activity*. The email→proxy link is **confirmed** (shared domain),
  the others are **potential** (same host or user), and the page says neither
  means "malicious".
- **ATT&CK:** T1204.002 is mapped only because the file hash was flagged;
  the rationale is on screen.
- **Report:** generate a Markdown report; the viewer re-hashes it and shows
  "verified".

## 5. Evaluation (1.5 minutes)

Open [evaluation.md](evaluation.md) or `evaluation/results/seed-42/results.md`.

- At confidence ≥ medium: precision 0.820, recall 0.806. Without threat
  intelligence, recall drops to 0.382.
- Confirmed links were essentially always right; potential links were right
  only about half the time. The design distinction is backed by data.
- **What it misses:** 0 of 15 obfuscated PowerShell commands; benign admin
  tools that use encoded commands are flagged.
- **What it found:** a real bug (`l.bin` extracted as a domain created a false
  "confirmed" link), fixed with a regression test.
- **Caveat, stated up front:** synthetic data written by the same author as
  the rules, so this shows the system behaves as designed, not that it catches
  real attacks.

## 6. Engineering quality (30 seconds)

CI on every push: about 500 Python tests on 3.12–3.14, strict typing, lint
with security rules, dependency audits (pip-audit, npm audit), 31 dashboard
tests, and a Docker job that builds and smoke-tests the hardened containers.

## Likely questions

| Question | Where the answer is |
|---|---|
| Why not a machine-learning model? | Explainability is the goal; every conclusion must cite evidence an analyst can check ([detection-rules.md](detection-rules.md)) |
| How do you avoid false positives? | Corroboration raises confidence; the evaluation measures the false positives that remain ([evaluation.md](evaluation.md)) |
| How is the API secured? | Loopback by default, optional key, size limits, no input echoed, CSP ([api.md](api.md), [threat-model.md](threat-model.md)) |
| What would you do next? | Real/public datasets, process IDs in lineage, command-line de-obfuscation, a user study ([research-report.md](research-report.md) §14) |
| What are the limitations? | [limitations.md](limitations.md) |
