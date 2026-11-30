"""Run the test cases embedded in every bundled detection rule.

Each rule file carries examples that must and must not trigger it, so the
rule and its expected behaviour are reviewed and versioned together.
"""

import time
from datetime import UTC, datetime
from typing import Any

import pytest

from cybersentinel.detection import DetectionEngine, DetectionRule, load_rules
from cybersentinel.detection.models import RuleTestCase
from cybersentinel.enrichment.base import make_result
from cybersentinel.enrichment.models import Assessment, EnrichmentResult, LookupStatus
from cybersentinel.ingestion import normalise_alert
from cybersentinel.ioc import Indicator, IndicatorType

RULES = load_rules()
CASES = [(rule, case) for rule in RULES for case in rule.tests]
# Rule examples use fixed past dates; evaluate them against a fixed "now".
NOW = datetime(2026, 12, 1, tzinfo=UTC)


def enrichment_from(entries: tuple[dict[str, Any], ...]) -> list[EnrichmentResult]:
    return [
        make_result(
            Indicator(type=IndicatorType(e["type"]), value=e["value"]),
            "rule-test",
            LookupStatus.FOUND,
            "rule test fixture",
            assessment=Assessment.FLAGGED if e["detections"] else Assessment.NOT_FLAGGED,
            detections=e["detections"],
            total_sources=e["total_sources"],
        )
        for e in entries
    ]


def test_bundled_rules_load() -> None:
    assert len(RULES) >= 6
    assert len({r.id for r in RULES}) == len(RULES)


@pytest.mark.parametrize(("rule", "case"), CASES, ids=[f"{r.id}: {c.name}" for r, c in CASES])
def test_rule_example(rule: DetectionRule, case: RuleTestCase) -> None:
    alert = normalise_alert(case.alert, now=NOW)
    result = DetectionEngine([rule]).evaluate_rule(rule, alert, enrichment_from(case.threat_intel))
    if case.expect == "no_trigger":
        assert result is None
        return
    assert result is not None
    assert result.rule_id == rule.id
    assert result.evidence, "a triggered rule must cite evidence"
    assert {e.role for e in result.evidence} >= {"required"}
    if case.expect_confidence is not None:
        assert result.confidence is case.expect_confidence, result.confidence_reason


# Command lines are attacker-controlled. Each payload repeats a fragment of a
# bundled rule pattern to provoke heavy regex backtracking.
PATHOLOGICAL_COMMAND_LINES = {
    "repeated procdump": "procdump " * 3600,
    "repeated comsvcs": "comsvcs, " * 3600,
    "repeated encoded flag": " -e" * 10000,
    "repeated user folder": r"\users\a\downloads" * 1800,
    "repeated whoami": "whoami /" * 4000,
    "huge base64 argument": "-e " + "A" * 32000,
}


@pytest.mark.parametrize(
    "payload", PATHOLOGICAL_COMMAND_LINES.values(), ids=list(PATHOLOGICAL_COMMAND_LINES)
)
def test_bundled_rules_resist_regex_backtracking(payload: str) -> None:
    alert = normalise_alert(
        {
            "timestamp": "2026-11-28T00:00:00Z",
            "source": "test",
            "severity": "low",
            "title": "t",
            "process_name": "powershell.exe",
            "parent_process_name": "winword.exe",
            "command_line": payload[:32_768],
        },
        now=NOW,
    )
    start = time.perf_counter()
    DetectionEngine(RULES).evaluate(alert)
    assert time.perf_counter() - start < 0.25
