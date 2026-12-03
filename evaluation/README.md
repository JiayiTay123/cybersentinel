# Evaluation results

Measured results of `cybersentinel evaluate` on the synthetic, labelled
datasets in [`../data/evaluation/`](../data/evaluation/). The method is in
[`docs/research-methodology.md`](../docs/research-methodology.md), the
analysis in [`docs/evaluation.md`](../docs/evaluation.md) and the caveats in
[`docs/limitations.md`](../docs/limitations.md).

| Seed | Results | Dataset |
|---|---|---|
| 42 (primary) | [results.md](results/seed-42/results.md) · [results.json](results/seed-42/results.json) | [data/evaluation/seed-42](../data/evaluation/seed-42/) |
| 7 | [results.md](results/seed-7/results.md) · [results.json](results/seed-7/results.json) | [data/evaluation/seed-7](../data/evaluation/seed-7/) |
| 2026 | [results.md](results/seed-2026/results.md) · [results.json](results/seed-2026/results.json) | [data/evaluation/seed-2026](../data/evaluation/seed-2026/) |

## Reproducing

```bash
pip install -e ".[dev]"
cybersentinel evaluate --seed 42 --repeats 5
cybersentinel evaluate --seed 7 --repeats 5
cybersentinel evaluate --seed 2026 --repeats 5
```

The dataset files and every metric except processing time are
deterministic for a given seed and CyberSentinel version: re-running
reproduces them byte for byte (`git diff` shows only the timing fields and
the environment description). Processing times depend on the machine and are
reported with its platform.

Each dataset directory contains:

- `alerts.jsonl`: the input, including malformed records, broken JSON lines
  and exact duplicates;
- `labels.json`: ground truth per alert (malicious or not, incident,
  expected rules and ATT&CK techniques, out-of-coverage techniques,
  evasion, whether malicious infrastructure is in threat intelligence);
- `threat_intel.json`: the synthetic threat-intelligence records the
  evaluation's mock provider answers from.

All data is synthetic: hosts and users are invented, IP addresses are in
RFC 5737 documentation ranges or private space, domains end in `.example`
or `.test`, and hashes are random.
