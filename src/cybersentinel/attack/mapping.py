"""Evidence-based MITRE ATT&CK® mapping of detection findings.

A technique is attached to a finding only when:

1. the rule that produced the finding declares a mapping to it, and
2. the evidence that mapping requires was actually observed (checked by the
   detection engine, which lists applicable techniques on the finding).

Process names or alert titles alone never produce a mapping; mappings come
from rule conditions that describe behaviour.

Mapping confidence is the *lower* of the finding's confidence and the
mapping's ``fit`` (how directly that evidence demonstrates the technique). A
weakly supported finding cannot yield a strongly supported technique, and a
strong finding cannot make a loose technique fit look precise.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict

from cybersentinel.attack.catalog import AttackCatalog, Tactic
from cybersentinel.detection.models import (
    Confidence,
    DetectionResult,
    DetectionRule,
    Evidence,
)

logger = logging.getLogger(__name__)


class TechniqueMapping(BaseModel):
    """One ATT&CK technique supported by one detection finding."""

    model_config = ConfigDict(frozen=True)

    technique_id: str
    technique_name: str
    tactics: tuple[Tactic, ...]
    description: str
    reference: str  # attack.mitre.org URL
    attack_version: str
    rule_id: str
    result_id: uuid.UUID
    alert_id: uuid.UUID
    confidence: Confidence
    confidence_reason: str
    rationale: str  # why this evidence demonstrates the technique
    evidence: tuple[Evidence, ...]


class CoverageEntry(BaseModel):
    """Which rules can produce a mapping to a technique (detection coverage)."""

    model_config = ConfigDict(frozen=True)

    technique_id: str
    technique_name: str
    tactics: tuple[Tactic, ...]
    rules: tuple[str, ...]
    best_fit: Confidence
    conditional: bool  # True if every mapping needs corroborating evidence


def map_finding(
    finding: DetectionResult, rule: DetectionRule, catalog: AttackCatalog
) -> list[TechniqueMapping]:
    if finding.rule_id != rule.id:
        raise ValueError(f"finding is from {finding.rule_id}, not {rule.id}")
    mappings = []
    for mapping in rule.attack:
        if mapping.technique not in finding.attack_techniques:
            continue  # required evidence was not observed for this finding
        technique = catalog.get(mapping.technique)
        if technique is None or not technique.usable:
            logger.warning(
                "rule %s maps %s, which is not a usable technique in ATT&CK v%s",
                rule.id,
                mapping.technique,
                catalog.attack_version,
            )
            continue
        confidence = min(finding.confidence, mapping.fit, key=lambda c: c.rank)
        evidence = tuple(
            e for e in finding.evidence if e.role == "required" or e.condition in mapping.requires
        )
        mappings.append(
            TechniqueMapping(
                technique_id=technique.id,
                technique_name=catalog.display_name(technique),
                tactics=technique.tactics,
                description=technique.description,
                reference=technique.url,
                attack_version=catalog.attack_version,
                rule_id=rule.id,
                result_id=finding.result_id,
                alert_id=finding.alert_id,
                confidence=confidence,
                confidence_reason=(
                    f"lower of finding confidence ({finding.confidence.value}) and "
                    f"mapping fit ({mapping.fit.value})"
                ),
                rationale=mapping.rationale,
                evidence=evidence,
            )
        )
    return mappings


def map_findings(
    findings: Iterable[DetectionResult], rules: Iterable[DetectionRule], catalog: AttackCatalog
) -> list[TechniqueMapping]:
    by_id = {rule.id: rule for rule in rules}
    return [m for f in findings for m in map_finding(f, by_id[f.rule_id], catalog)]


def coverage(rules: Iterable[DetectionRule], catalog: AttackCatalog) -> list[CoverageEntry]:
    """Techniques the loaded rules *can* map to: a statement of detection
    design, not proof that these techniques would be detected in practice."""
    by_technique: dict[str, list[tuple[str, Confidence, bool]]] = {}
    for rule in rules:
        for mapping in rule.attack:
            by_technique.setdefault(mapping.technique, []).append(
                (rule.id, mapping.fit, bool(mapping.requires))
            )
    entries = []
    for technique_id, uses in sorted(by_technique.items()):
        technique = catalog.get(technique_id)
        if technique is None:
            continue
        entries.append(
            CoverageEntry(
                technique_id=technique_id,
                technique_name=catalog.display_name(technique),
                tactics=technique.tactics,
                rules=tuple(sorted(rule_id for rule_id, _, _ in uses)),
                best_fit=max((fit for _, fit, _ in uses), key=lambda c: c.rank),
                conditional=all(conditional for _, _, conditional in uses),
            )
        )
    return entries
