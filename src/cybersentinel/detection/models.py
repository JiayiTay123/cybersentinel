"""Detection rule definitions and detection results.

Rules are *data* (YAML files validated by these models), not code. Adding a
rule never requires changing the engine, and every rule carries the metadata
needed to explain a finding: why the behaviour matters, what corroborates it,
what is missing, and what to do next.

Severity, confidence and evidence are deliberately separate:

* **Severity** - how serious the behaviour would be if it is malicious. Fixed
  per rule.
* **Confidence** - how strongly *this* alert supports the rule's hypothesis.
  Starts at the rule's base level and rises one step for each corroborating
  condition observed, up to the rule's maximum. It is an ordinal label, not a
  probability.
* **Evidence** - the concrete observations that satisfied each condition.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Discriminator,
    Field,
    Tag,
    field_validator,
    model_validator,
)

from cybersentinel.ingestion.models import Severity
from cybersentinel.ioc.models import IndicatorType

RULE_ID_PATTERN = r"^CS-[A-Z]{2,6}-\d{3}$"
ATTACK_ID_PATTERN = r"^T\d{4}(\.\d{3})?$"

# Alert fields a rule may inspect. Restricting this list catches typos in
# rule files at load time instead of producing rules that silently never fire.
ALERT_FIELDS = frozenset(
    {
        "title",
        "description",
        "source",
        "host",
        "user",
        "process_name",
        "parent_process_name",
        "command_line",
        "domain",
        "file_hash",
        "source_ip",
        "destination_ip",
        "destination_port",
        "tags",
    }
)


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return _CONFIDENCE_ORDER.index(self)

    def raised(self, steps: int, ceiling: Confidence) -> Confidence:
        index = min(self.rank + steps, ceiling.rank)
        return _CONFIDENCE_ORDER[max(index, self.rank)]


_CONFIDENCE_ORDER = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)


# --- conditions --------------------------------------------------------------


class _ConditionBase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    description: str = Field(min_length=1)
    # Shown as "missing information" when a corroborating condition cannot be
    # checked because the alert does not contain the data it needs.
    missing: str | None = None


class FieldCondition(_ConditionBase):
    """A test on one alert field.

    Operators:
        ``basename_any`` - file name (path stripped) equals one of ``values``,
            case-insensitively. For process fields that may hold full paths.
        ``equals_any``   - whole value equals one of ``values``, case-insensitive.
        ``contains_any`` - value contains one of ``values``, case-insensitive.
        ``regex``        - ``pattern`` matches (Python ``re.search``).
        ``exists``       - the field has a value.
    """

    source: Literal["alert"] = "alert"
    field: str
    op: Literal["basename_any", "equals_any", "contains_any", "regex", "exists"]
    values: tuple[str, ...] = ()
    pattern: str | None = None

    @field_validator("field")
    @classmethod
    def _known_field(cls, value: str) -> str:
        if value not in ALERT_FIELDS:
            raise ValueError(f"unknown alert field {value!r}")
        return value

    @model_validator(mode="after")
    def _operator_arguments(self) -> FieldCondition:
        if self.op == "regex":
            if not self.pattern:
                raise ValueError("regex condition needs 'pattern'")
            try:
                re.compile(self.pattern)
            except re.error as exc:
                raise ValueError(f"invalid regex: {exc}") from exc
        elif self.op in {"basename_any", "equals_any", "contains_any"} and not self.values:
            raise ValueError(f"{self.op} condition needs 'values'")
        return self


class ThreatIntelCondition(_ConditionBase):
    """Satisfied when any indicator from the alert was reported malicious by at
    least ``min_detections`` sources of one provider lookup.

    The threshold is an explicit, adjustable rule parameter. It is a judgement
    about how much agreement to require, not a calibrated probability.
    """

    source: Literal["threat_intel"]
    min_detections: int = Field(ge=1)
    indicator_types: tuple[IndicatorType, ...] = ()


def _condition_kind(value: Any) -> str:
    """Alert-field conditions may omit ``source``; it defaults to ``alert``."""
    if isinstance(value, dict):
        return str(value.get("source", "alert"))
    return str(getattr(value, "source", "alert"))


Condition = Annotated[
    Annotated[FieldCondition, Tag("alert")] | Annotated[ThreatIntelCondition, Tag("threat_intel")],
    Discriminator(_condition_kind),
]


# --- rules -------------------------------------------------------------------


class ConfidencePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    base: Confidence
    max: Confidence = Confidence.HIGH

    @model_validator(mode="after")
    def _ordered(self) -> ConfidencePolicy:
        if self.max.rank < self.base.rank:
            raise ValueError("confidence max must not be below base")
        return self


class AttackMapping(BaseModel):
    """How a rule's evidence relates to one MITRE ATT&CK® technique.

    A mapping applies to a finding only when the evidence it ``requires`` was
    observed. Required conditions are always evidenced when a rule triggers;
    ``requires`` names corroborating conditions (by description) that must
    also have matched. ``fit`` states how directly that evidence demonstrates
    the technique, independent of how confident the finding itself is.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    technique: str = Field(pattern=ATTACK_ID_PATTERN)
    fit: Confidence
    rationale: str = Field(min_length=1)
    requires: tuple[str, ...] = ()


class RuleTestCase(BaseModel):
    """An example alert stored with the rule, run by the test suite."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    expect: Literal["trigger", "no_trigger"]
    alert: dict[str, Any]
    threat_intel: tuple[dict[str, Any], ...] = ()
    expect_confidence: Confidence | None = None


class DetectionRule(BaseModel):
    # YAML folded text (">") ends with a newline; strip it from all rule text.
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    id: str = Field(pattern=RULE_ID_PATTERN)
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    rationale: str = Field(min_length=1)  # why the evidence is relevant
    severity: Severity
    confidence: ConfidencePolicy
    attack: tuple[AttackMapping, ...] = ()
    required: tuple[Condition, ...] = Field(min_length=1)
    corroborating: tuple[Condition, ...] = ()
    always_missing: tuple[str, ...] = ()  # data the rule can never see in an alert
    recommendations: tuple[str, ...] = Field(min_length=1)
    limitations: tuple[str, ...] = ()
    tests: tuple[RuleTestCase, ...] = ()

    @model_validator(mode="after")
    def _tests_cover_both_outcomes(self) -> DetectionRule:
        outcomes = {case.expect for case in self.tests}
        if outcomes != {"trigger", "no_trigger"}:
            raise ValueError("rule needs at least one 'trigger' and one 'no_trigger' test case")
        return self

    @model_validator(mode="after")
    def _mapping_requirements_exist(self) -> DetectionRule:
        corroborating = {c.description for c in self.corroborating}
        techniques = [m.technique for m in self.attack]
        if len(techniques) != len(set(techniques)):
            raise ValueError("a technique may be mapped only once per rule")
        for mapping in self.attack:
            unknown = set(mapping.requires) - corroborating
            if unknown:
                raise ValueError(
                    f"ATT&CK mapping {mapping.technique} requires unknown corroborating "
                    f"condition(s): {sorted(unknown)}"
                )
        return self


# --- results -----------------------------------------------------------------


class Evidence(BaseModel):
    """One observation that satisfied one rule condition."""

    model_config = ConfigDict(frozen=True)

    kind: Literal["alert_field", "threat_intel"]
    condition: str  # the condition's description
    role: Literal["required", "corroborating"]
    field: str | None = None
    observed: str  # what was seen (truncated); for regex, the matched text
    reference: str  # where it came from: alert ID, or provider + lookup time


class DetectionResult(BaseModel):
    """An explainable finding produced when a rule triggers on an alert."""

    model_config = ConfigDict(frozen=True)

    result_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    rule_id: str
    title: str
    alert_id: uuid.UUID
    severity: Severity
    confidence: Confidence
    confidence_reason: str
    reason: str
    evidence: tuple[Evidence, ...]
    missing_information: tuple[str, ...]
    recommendations: tuple[str, ...]
    limitations: tuple[str, ...]
    attack_techniques: tuple[str, ...]
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
