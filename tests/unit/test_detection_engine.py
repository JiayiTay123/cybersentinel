from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from cybersentinel.detection import (
    Confidence,
    DetectionEngine,
    DetectionRule,
    RuleLoadError,
    load_rule,
    load_rules,
)
from cybersentinel.enrichment.base import make_result
from cybersentinel.enrichment.models import LookupStatus
from cybersentinel.ingestion import Alert, Severity, normalise_alert
from cybersentinel.ioc import validate_domain, validate_hash

NOW = datetime(2026, 12, 1, tzinfo=UTC)


def alert(**fields: Any) -> Alert:
    record: dict[str, Any] = {
        "timestamp": "2026-11-28T09:00:00Z",
        "source": "test",
        "severity": "low",
        "title": "Test",
    }
    record.update(fields)
    return normalise_alert(record, now=NOW)


def rule(**overrides: Any) -> DetectionRule:
    definition: dict[str, Any] = {
        "id": "CS-TEST-001",
        "title": "Test rule",
        "description": "d",
        "rationale": "why it matters",
        "severity": "medium",
        "confidence": {"base": "low", "max": "medium"},
        "attack": [{"technique": "T1059.001", "fit": "high", "rationale": "r"}],
        "required": [
            {
                "field": "process_name",
                "op": "basename_any",
                "values": ["powershell.exe"],
                "description": "Process is PowerShell",
            }
        ],
        "corroborating": [
            {
                "field": "parent_process_name",
                "op": "equals_any",
                "values": ["winword.exe"],
                "description": "Parent is Word",
                "missing": "Parent not recorded",
            },
            {
                "field": "command_line",
                "op": "contains_any",
                "values": ["hidden"],
                "description": "Hidden window",
            },
        ],
        "always_missing": ["Script content unavailable"],
        "recommendations": ["Do the thing"],
        "tests": [
            {"name": "t", "expect": "trigger", "alert": {}},
            {"name": "n", "expect": "no_trigger", "alert": {}},
        ],
    }
    definition.update(overrides)
    return DetectionRule.model_validate(definition)


# --- results ---------------------------------------------------------------


def test_result_explains_itself() -> None:
    a = alert(
        process_name="C:\\Windows\\System32\\PowerShell.exe", parent_process_name="WINWORD.exe"
    )
    [result] = DetectionEngine([rule()]).evaluate(a)
    assert result.rule_id == "CS-TEST-001"
    assert result.alert_id == a.alert_id
    assert result.severity is Severity.MEDIUM
    assert result.reason == "why it matters"
    assert result.attack_techniques == ("T1059.001",)
    assert result.recommendations == ("Do the thing",)
    required, corroborating = result.evidence
    assert (required.role, required.field, required.observed) == (
        "required",
        "process_name",
        "PowerShell.exe",
    )
    assert required.reference == f"alert {a.alert_id}"
    assert corroborating.role == "corroborating"
    # Parent was present (so not missing); command line absent, but that
    # condition has no 'missing' hint. The rule-level gap is always listed.
    assert result.missing_information == ("Script content unavailable",)


def test_no_result_when_required_condition_fails_or_field_absent() -> None:
    engine = DetectionEngine([rule()])
    assert engine.evaluate(alert(process_name="cmd.exe")) == []
    assert engine.evaluate(alert()) == []


def test_missing_corroborating_data_is_reported() -> None:
    [result] = DetectionEngine([rule()]).evaluate(alert(process_name="powershell.exe"))
    assert "Parent not recorded" in result.missing_information
    assert result.confidence is Confidence.LOW
    assert "no corroborating observations" in result.confidence_reason


def test_present_but_unmatched_field_is_not_missing() -> None:
    [result] = DetectionEngine([rule()]).evaluate(
        alert(process_name="powershell.exe", parent_process_name="explorer.exe")
    )
    assert "Parent not recorded" not in result.missing_information


def test_confidence_rises_with_corroboration_but_respects_max() -> None:
    [result] = DetectionEngine([rule()]).evaluate(
        alert(
            process_name="powershell.exe",
            parent_process_name="winword.exe",
            command_line="powershell -w hidden",
        )
    )
    # base low + 2 corroborations would be high, but the rule caps at medium.
    assert result.confidence is Confidence.MEDIUM
    assert "Parent is Word" in result.confidence_reason
    assert "Hidden window" in result.confidence_reason


def test_regex_evidence_shows_matched_text_only() -> None:
    r = rule(
        required=[
            {
                "field": "command_line",
                "op": "regex",
                "pattern": r"(?i)-enc\s+\S+",
                "description": "Encoded",
            }
        ],
        corroborating=[],
    )
    sensitive_arg = "--password=Hunter2"
    [result] = DetectionEngine([r]).evaluate(alert(command_line=f"tool {sensitive_arg} -enc QUJD"))
    assert result.evidence[0].observed == "-enc QUJD"
    assert sensitive_arg not in result.model_dump_json()


def test_long_evidence_is_truncated() -> None:
    r = rule(
        required=[{"field": "command_line", "op": "exists", "description": "Has command line"}],
        corroborating=[],
    )
    [result] = DetectionEngine([r]).evaluate(alert(command_line="x" * 5000))
    assert len(result.evidence[0].observed) == 200


def test_threat_intel_condition_uses_found_results_over_threshold() -> None:
    r = rule(
        required=[{"source": "threat_intel", "min_detections": 3, "description": "Flagged by 3+"}],
        corroborating=[],
    )
    flagged = make_result(
        validate_domain("bad.example"), "mock", LookupStatus.FOUND, "s", detections=5
    )
    weak = make_result(
        validate_domain("meh.example"), "mock", LookupStatus.FOUND, "s", detections=2
    )
    failed = make_result(validate_hash("a1" * 16), "virustotal", LookupStatus.ERROR, "s")
    [result] = DetectionEngine([r]).evaluate(alert(), [weak, flagged, failed])
    [evidence] = result.evidence
    assert evidence.kind == "threat_intel"
    assert evidence.field == "domain:bad.example"
    assert evidence.reference.startswith("mock lookup at ")
    assert DetectionEngine([r]).evaluate(alert(), [weak, failed]) == []


def test_tags_field_can_be_matched() -> None:
    r = rule(
        required=[
            {"field": "tags", "op": "contains_any", "values": ["phishing"], "description": "Tag"}
        ],
        corroborating=[],
    )
    assert DetectionEngine([r]).evaluate(alert(tags=["email", "Phishing"]))


def test_duplicate_rule_ids_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate"):
        DetectionEngine([rule(), rule()])


def test_confidence_raised_helper() -> None:
    assert Confidence.LOW.raised(1, Confidence.HIGH) is Confidence.MEDIUM
    assert Confidence.LOW.raised(5, Confidence.HIGH) is Confidence.HIGH
    assert Confidence.MEDIUM.raised(0, Confidence.HIGH) is Confidence.MEDIUM


# --- rule validation and loading -------------------------------------------


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"id": "WIN-1"}, "id"),
        ({"attack": [{"technique": "T59", "fit": "high", "rationale": "r"}]}, "technique"),
        ({"required": []}, "required"),
        ({"recommendations": []}, "recommendations"),
        ({"confidence": {"base": "high", "max": "low"}}, "below base"),
        (
            {"required": [{"field": "cmdline", "op": "exists", "description": "x"}]},
            "unknown alert field",
        ),
        (
            {"required": [{"field": "title", "op": "regex", "pattern": "(", "description": "x"}]},
            "invalid regex",
        ),
        (
            {"required": [{"field": "title", "op": "equals_any", "description": "x"}]},
            "needs 'values'",
        ),
        ({"tests": [{"name": "t", "expect": "trigger", "alert": {}}]}, "no_trigger"),
        ({"surprise": True}, "surprise"),
    ],
)
def test_invalid_rules_rejected(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        rule(**overrides)


def test_load_rule_rejects_unsafe_yaml(tmp_path: Path) -> None:
    path = tmp_path / "evil.yml"
    path.write_text("!!python/object/apply:os.system ['echo pwned']\n", encoding="utf-8")
    with pytest.raises(RuleLoadError, match=r"evil.yml"):
        load_rule(path)


def test_load_rule_reports_validation_errors_with_file_name(tmp_path: Path) -> None:
    path = tmp_path / "broken.yml"
    path.write_text("id: CS-X-001\ntitle: incomplete\n", encoding="utf-8")
    with pytest.raises(RuleLoadError, match=r"broken.yml"):
        load_rule(path)


def test_load_rules_from_custom_directory(tmp_path: Path) -> None:
    for rule_id in ("CS-TEST-002", "CS-TEST-001"):
        document = rule(id=rule_id).model_dump(mode="json")
        (tmp_path / f"{rule_id}.yml").write_text(yaml.safe_dump(document), encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    assert [r.id for r in load_rules(tmp_path)] == ["CS-TEST-001", "CS-TEST-002"]
