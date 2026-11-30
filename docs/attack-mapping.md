# MITRE ATT&CK® mapping

CyberSentinel links detection findings to techniques in
[MITRE ATT&CK®](https://attack.mitre.org/), the public knowledge base of
adversary tactics and techniques. A mapping is attached only when the
evidence behind a finding supports it.

## Data source and version

| | |
|---|---|
| Dataset | Enterprise ATT&CK **v20.1** (collection modified 2026-11-05) |
| Source | `enterprise-attack-20.1.json` from [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) |
| Source SHA-256 | `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5` |
| Shipped extract | [`src/cybersentinel/attack/data/enterprise-attack-subset.json`](../src/cybersentinel/attack/data/enterprise-attack-subset.json) |
| Builder | [`scripts/build_attack_subset.py`](../scripts/build_attack_subset.py) |

The full bundle is 55 MB, so CyberSentinel ships only the techniques its
rules reference, plus their parent techniques. For each one it keeps the
name, first description paragraph, tactics, platforms, URL, technique version
and deprecation/revocation status. Tactic names come from the dataset's own
tactic objects. That matters because ATT&CK changes between releases: in
v20, T1027 *Obfuscated Files or Information* belongs to the **Stealth**
tactic.

To regenerate the extract (e.g. after adding a rule or moving to a new
release):

```bash
# download enterprise-attack-<version>.json from mitre-attack/attack-stix-data, then
python scripts/build_attack_subset.py path/to/enterprise-attack-<version>.json
pytest tests/unit/test_attack_catalog.py tests/unit/test_attack_mapping.py
```

The build is deterministic, and it fails if a rule references a technique
missing from the bundle. The tests fail if a mapped technique is
deprecated or revoked, or if the shipped extract no longer matches the
rules.

## How a mapping is decided

```mermaid
flowchart LR
    F[finding from rule R] --> M{R declares mapping<br/>to technique T?}
    M -->|no| N[no mapping]
    M -->|yes| E{evidence that mapping<br/>requires was observed?}
    E -->|no| N
    E -->|yes| C["TechniqueMapping<br/>confidence = min(finding, fit)"]
```

Each rule declares its mappings in YAML:

```yaml
attack:
  - technique: T1027.010
    fit: medium                       # how directly the evidence demonstrates T
    requires: [The parameter is followed by a Base64-like payload]
    rationale: The command passed to PowerShell is Base64-encoded ...
```

- **Mappings come from behaviour, not names.** Rule conditions describe
  behaviour (a parent/child process relationship, a command-line technique,
  a reputation result). Nothing is mapped from a process name or alert title
  alone.
- **Extra evidence can be required.** `requires` lists corroborating
  conditions that must have matched. The mapping is skipped otherwise.
- **Fit vs confidence.** `fit` describes the rule design: how directly this
  kind of evidence demonstrates the technique. The mapping's confidence is
  the *lower* of the finding's confidence and the fit. A weak finding cannot
  produce a strong mapping, and a strong finding cannot make a loose fit look
  precise.

Each `TechniqueMapping` records the technique ID, name, tactics,
description, reference URL, ATT&CK version, detection rule, finding and alert
IDs, the supporting evidence, the confidence and how it was derived, and the
rationale.

## Current mappings

| Rule | Technique | Fit | Condition |
|---|---|---|---|
| CS-WIN-001 | T1059.001 Command and Scripting Interpreter: PowerShell | high | always |
| CS-WIN-001 | T1027.010 Obfuscated Files or Information: Command Obfuscation | medium | only if a Base64-like payload follows the flag |
| CS-WIN-002 | T1003.001 OS Credential Dumping: LSASS Memory | high | always |
| CS-WIN-003 | T1204.002 User Execution: Malicious File | medium | always (the document itself is not observed) |
| CS-WIN-004 | T1033 System Owner/User Discovery | high | always |
| CS-WIN-005 | T1204.002 User Execution: Malicious File | medium | only if the file hash is reported malicious by 3+ sources |
| CS-TI-001 | none | | reputation describes an indicator, not a behaviour |

`cybersentinel attack` prints this coverage grouped by tactic. Coverage
shows what the rules are *designed* to detect. It is not a measured
detection rate, and ATT&CK does not claim to list all adversary behaviour.

## Limitations

- Only 5 techniques across 4 tactics are covered; most of ATT&CK is not.
- `fit` values are the rule author's judgement, recorded with a rationale.
  They have not been validated against expert labels; the evaluation
  milestone measures mapping accuracy on a labelled dataset.
- A rule can only map techniques its evidence can show. For example,
  T1566.001 (Spearphishing Attachment) is not mapped from CS-WIN-003 because
  the alert does not show that the document arrived by email.

## Licence and trademarks

The extract is © 2026 The MITRE Corporation. This work is reproduced and
distributed with the permission of The MITRE Corporation. The licence terms
are reproduced in
[`ATTACK-LICENSE.txt`](../src/cybersentinel/attack/data/ATTACK-LICENSE.txt);
see also [`NOTICE`](../NOTICE). MITRE ATT&CK® and ATT&CK® are registered
trademarks of The MITRE Corporation. CyberSentinel is not affiliated with,
sponsored by or endorsed by MITRE.
