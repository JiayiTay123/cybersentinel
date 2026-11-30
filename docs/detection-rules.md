# Detection rules

CyberSentinel's detections are **rules as data**: YAML files in
[`src/cybersentinel/detection/rules/`](../src/cybersentinel/detection/rules/),
validated when loaded. Adding or changing a rule never requires changing the
engine. Each rule ships with its own test cases, which the test suite runs.

## How a rule is evaluated

```mermaid
flowchart TD
    A[Alert + its enrichment results] --> R{all required<br/>conditions met?}
    R -->|no| N[no finding]
    R -->|yes| C[check corroborating conditions]
    C -->|matched| UP[confidence +1 step, evidence recorded]
    C -->|field absent| MISS[reported as missing information]
    C -->|present but no match| NOTHING[no effect]
    UP & MISS & NOTHING --> F[DetectionResult]
```

A **finding** (`DetectionResult`) contains:

| Field | Meaning |
|---|---|
| `rule_id`, `title` | Which rule triggered |
| `evidence` | Each observation that satisfied a condition: field, observed value (matched text only, max 200 chars), the condition, whether it was required or corroborating, and its source (alert ID, or provider and lookup time) |
| `reason` | The rule's rationale: why this evidence is relevant |
| `severity` | Impact *if* the behaviour is malicious, fixed per rule |
| `confidence`, `confidence_reason` | How strongly this alert supports the rule, and how that level was reached |
| `missing_information` | Data the rule could not check for this alert |
| `recommendations` | What an analyst should investigate next |
| `limitations` | Known false-positive and false-negative sources |
| `attack_techniques` | MITRE ATT&CK® technique IDs whose mapping evidence was observed (details via the `attack` module) |

## Severity, confidence and evidence are separate

- **Severity** answers *how bad would this be?* An LSASS dump is `high` even
  when the evidence is thin.
- **Confidence** answers *how well does this alert support the hypothesis?*
  It starts at the rule's `confidence.base` and rises **one step per matched
  corroborating condition**, never above `confidence.max`. The levels are
  `low < medium < high`.
- **Evidence** is the list of concrete observations. Nothing is asserted
  without it.

Confidence is an **ordinal label, not a probability**. "High confidence" does
not mean "90% likely to be malicious". The step rule is deliberately simple,
so an analyst can check any confidence value by reading the evidence list.
Whether these labels agree with analyst judgement is a question for the
evaluation milestone; it has not been measured yet.

## Rule format

```yaml
id: CS-WIN-001                 # CS-<AREA>-<NNN>, unique
title: Short name
description: What the rule looks for.
rationale: Why the behaviour is relevant, including benign explanations.
severity: medium               # informational | low | medium | high | critical
confidence:
  base: low                    # starting level when only required conditions match
  max: high                    # ceiling after corroboration
attack:                        # evidence-based ATT&CK mappings (see attack-mapping.md)
  - technique: T1059.001
    fit: high                  # how directly the evidence demonstrates the technique
    rationale: Why this evidence shows the technique.
    requires: []               # corroborating condition descriptions that must match

required:                      # ALL must match for the rule to trigger
  - field: process_name
    op: basename_any           # basename_any | equals_any | contains_any | regex | exists
    values: [powershell.exe]
    description: Process is PowerShell

corroborating:                 # each match raises confidence one step
  - field: parent_process_name
    op: basename_any
    values: [winword.exe]
    description: Launched by Word
    missing: Shown when the alert has no parent process recorded.
  - source: threat_intel       # uses enrichment results for the alert's indicators
    min_detections: 3
    indicator_types: [md5, sha256]   # optional filter
    description: File hash reported malicious by 3+ sources

always_missing:                # data no alert contains, e.g. decoded payloads
  - ...
recommendations: [...]         # at least one
limitations: [...]

tests:                         # at least one trigger and one no_trigger case
  - name: Describes the case
    expect: trigger            # or no_trigger
    expect_confidence: high    # optional
    alert: {timestamp: "...", source: ..., severity: ..., title: ..., process_name: ...}
    threat_intel:              # optional synthetic enrichment for the case
      - {type: md5, value: ..., detections: 60, total_sources: 72}
```

Fields a condition may inspect: `title`, `description`, `source`, `host`,
`user`, `process_name`, `parent_process_name`, `command_line`, `domain`,
`file_hash`, `source_ip`, `destination_ip`, `destination_port`, `tags`.
String comparisons are case-insensitive. `basename_any` strips any directory
path, so `C:\Windows\...\powershell.exe` matches `powershell.exe`.

Validation at load time rejects unknown keys, misspelled field names,
invalid regular expressions, malformed ATT&CK IDs, a `max` confidence below
`base`, rules without recommendations, and rules whose tests do not cover
both outcomes. Files are parsed with `yaml.safe_load`, so a rule file cannot
create Python objects.

### Writing safe regular expressions

Command lines are attacker-controlled and up to 32 KB long, and Python's `re`
module has no timeout. Avoid unbounded `.*` between two literals, and never
nest quantifiers (`(a+)+`). Bound gaps instead, for example `.{0,300}?`. The
test suite runs every bundled rule against crafted backtracking payloads and
fails if evaluation is slow.

## Rule catalogue

| ID | Title | Severity | Confidence (base → max) | ATT&CK |
|---|---|---|---|---|
| CS-WIN-001 | PowerShell started with an encoded command | medium | low → high | T1059.001; T1027.010 if a payload is present |
| CS-WIN-002 | Possible LSASS memory dump (credential access) | high | medium → high | T1003.001 |
| CS-WIN-003 | Office application started a script interpreter or system utility | high | medium → high | T1204.002 |
| CS-WIN-004 | User and privilege discovery with whoami | low | low → medium | T1033 |
| CS-WIN-005 | Executable run from a user's Downloads or Temp folder | medium | low → high | T1204.002 if the hash is flagged |
| CS-TI-001 | Indicator reported malicious by multiple threat-intelligence sources | medium | medium → high | none (reputation is not a behaviour) |

Mappings are validated against the official ATT&CK v20.1 data and applied
only when their evidence is observed; see [attack-mapping.md](attack-mapping.md).

### Threshold choices

`CS-TI-001` requires **3** sources and treats **10** as broad agreement.
`CS-WIN-003` and `CS-WIN-005` reuse these values. They are explicit
judgements, intended to keep one or two engines' false positives from
triggering a finding. They have **not** been empirically calibrated, and
detection counts from different providers are not comparable.

## Adding a rule

1. Copy an existing file in `src/cybersentinel/detection/rules/` and give it
   a new unique ID.
2. Write the rationale and limitations first: what makes the behaviour
   suspicious, and when it is legitimate.
3. Declare ATT&CK mappings with a fit and rationale, then regenerate the
   ATT&CK extract (`scripts/build_attack_subset.py`) if you used a new technique.
4. Add `tests` covering a clear trigger, a near-miss that must not trigger,
   and (if relevant) the expected confidence.
5. Run `pytest tests/unit/test_detection_rules.py tests/unit/test_attack_mapping.py`.
6. Check the rule with `cybersentinel rules` and an example alert using
   `cybersentinel detect`.

Rules can also be loaded from another directory:
`cybersentinel detect alerts.json --rules path/to/rules`.
