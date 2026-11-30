"""Evaluate detection rules against an alert and its enrichment results.

A rule triggers only when **every** required condition is satisfied. Each
satisfied condition contributes ``Evidence`` describing exactly what was
observed. Corroborating conditions do not decide whether a rule triggers;
they raise confidence when present and are reported as missing information
when the alert lacks the data to check them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from functools import cache
from typing import Literal

from cybersentinel.detection.models import (
    Condition,
    DetectionResult,
    DetectionRule,
    Evidence,
    FieldCondition,
    ThreatIntelCondition,
)
from cybersentinel.enrichment.models import EnrichmentResult, LookupStatus
from cybersentinel.ingestion.models import Alert

MAX_OBSERVED_LENGTH = 200


@cache
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _truncate(text: str) -> str:
    """Shorten evidence text. Command lines can be long and may contain
    secrets, so reports carry only the relevant excerpt."""
    if len(text) <= MAX_OBSERVED_LENGTH:
        return text
    return text[: MAX_OBSERVED_LENGTH - 3] + "..."


def _basename(value: str) -> str:
    return re.split(r"[\\/]", value)[-1]


def _field_text(alert: Alert, field: str) -> str | None:
    value = getattr(alert, field)
    if value is None:
        return None
    if isinstance(value, tuple):  # tags
        return " ".join(value) if value else None
    return str(value)


def _match_field(alert: Alert, cond: FieldCondition) -> tuple[bool | None, str | None]:
    """Return ``(matched, observed)``. ``matched`` is ``None`` when the field
    is absent, meaning the condition could not be evaluated."""
    text = _field_text(alert, cond.field)
    if text is None:
        return None, None
    lowered = text.casefold()
    wanted = [v.casefold() for v in cond.values]

    if cond.op == "exists":
        return True, text
    if cond.op == "basename_any":
        return _basename(lowered) in wanted, _basename(text)
    if cond.op == "equals_any":
        return lowered in wanted, text
    if cond.op == "contains_any":
        hit = next((v for v in wanted if v in lowered), None)
        return hit is not None, hit
    # regex: report the matched text, not the whole field
    if cond.pattern is None:  # prevented by rule validation; never assume it
        raise ValueError(f"regex condition {cond.description!r} has no pattern")
    match = _compiled(cond.pattern).search(text)
    return (True, match.group(0).strip()) if match else (False, None)


def _match_threat_intel(
    cond: ThreatIntelCondition, enrichment: Sequence[EnrichmentResult]
) -> list[EnrichmentResult]:
    return [
        r
        for r in enrichment
        if r.status is LookupStatus.FOUND
        and r.detections is not None
        and r.detections >= cond.min_detections
        and (not cond.indicator_types or r.indicator.type in cond.indicator_types)
    ]


def _evaluate(
    cond: Condition,
    role: Literal["required", "corroborating"],
    alert: Alert,
    enrichment: Sequence[EnrichmentResult],
) -> tuple[bool | None, list[Evidence]]:
    if isinstance(cond, ThreatIntelCondition):
        hits = _match_threat_intel(cond, enrichment)
        evidence = [
            Evidence(
                kind="threat_intel",
                condition=cond.description,
                role=role,
                field=f"{r.indicator.type.value}:{r.indicator.value}",
                observed=_truncate(r.summary),
                reference=f"{r.provider} lookup at {r.looked_up_at:%Y-%m-%dT%H:%M:%SZ}",
            )
            for r in hits
        ]
        # No enrichment at all means the condition could not be checked.
        matched: bool | None = bool(hits) if enrichment else None
        return matched, evidence

    matched, observed = _match_field(alert, cond)
    if not matched:
        return matched, []
    return True, [
        Evidence(
            kind="alert_field",
            condition=cond.description,
            role=role,
            field=cond.field,
            observed=_truncate(observed or ""),
            reference=f"alert {alert.alert_id}",
        )
    ]


class DetectionEngine:
    def __init__(self, rules: Iterable[DetectionRule]) -> None:
        self.rules = list(rules)
        ids = [r.id for r in self.rules]
        duplicates = {i for i in ids if ids.count(i) > 1}
        if duplicates:
            raise ValueError(f"duplicate rule IDs: {sorted(duplicates)}")

    def evaluate_rule(
        self,
        rule: DetectionRule,
        alert: Alert,
        enrichment: Sequence[EnrichmentResult] = (),
    ) -> DetectionResult | None:
        evidence: list[Evidence] = []
        for cond in rule.required:
            matched, found = _evaluate(cond, "required", alert, enrichment)
            if not matched:
                return None
            evidence.extend(found)

        corroborated: list[str] = []
        missing: list[str] = []
        for cond in rule.corroborating:
            matched, found = _evaluate(cond, "corroborating", alert, enrichment)
            if matched:
                corroborated.append(cond.description)
                evidence.extend(found)
            elif matched is None and cond.missing:
                missing.append(cond.missing)
        missing.extend(rule.always_missing)

        policy = rule.confidence
        confidence = policy.base.raised(len(corroborated), policy.max)
        if corroborated:
            reason = (
                f"base {policy.base.value}; raised to {confidence.value} by "
                f"{len(corroborated)} corroborating observation(s): " + "; ".join(corroborated)
            )
        else:
            reason = f"base {policy.base.value}; no corroborating observations"

        # A technique applies only if the evidence its mapping requires was seen.
        observed = set(corroborated)
        techniques = tuple(m.technique for m in rule.attack if set(m.requires) <= observed)

        return DetectionResult(
            rule_id=rule.id,
            title=rule.title,
            alert_id=alert.alert_id,
            severity=rule.severity,
            confidence=confidence,
            confidence_reason=reason,
            reason=rule.rationale,
            evidence=tuple(evidence),
            missing_information=tuple(missing),
            recommendations=rule.recommendations,
            limitations=rule.limitations,
            attack_techniques=techniques,
        )

    def evaluate(
        self, alert: Alert, enrichment: Sequence[EnrichmentResult] = ()
    ) -> list[DetectionResult]:
        """Run every rule; return a result for each rule that triggered."""
        results = []
        for rule in self.rules:
            result = self.evaluate_rule(rule, alert, enrichment)
            if result is not None:
                results.append(result)
        return results
