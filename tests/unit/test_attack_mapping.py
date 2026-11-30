from datetime import UTC, datetime
from typing import Any

import pytest

from cybersentinel.attack import default_catalog
from cybersentinel.attack.mapping import coverage, map_finding, map_findings
from cybersentinel.detection import Confidence, DetectionEngine, DetectionRule, load_rules
from cybersentinel.enrichment.base import make_result
from cybersentinel.enrichment.models import LookupStatus
from cybersentinel.ingestion import Alert, normalise_alert
from cybersentinel.ioc import validate_hash

NOW = datetime(2026, 12, 1, tzinfo=UTC)
RULES = {rule.id: rule for rule in load_rules()}
CATALOG = default_catalog()
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"


def alert(**fields: Any) -> Alert:
    record: dict[str, Any] = {
        "timestamp": "2026-11-28T09:00:00Z",
        "source": "test",
        "severity": "low",
        "title": "t",
    }
    record.update(fields)
    return normalise_alert(record, now=NOW)


def mappings_for(rule_id: str, a: Alert, enrichment: Any = ()) -> dict[str, Any]:
    rule = RULES[rule_id]
    finding = DetectionEngine([rule]).evaluate_rule(rule, a, enrichment)
    assert finding is not None
    return {m.technique_id: m for m in map_finding(finding, rule, CATALOG)}


# --- rule mappings validated against the official data ---------------------


def test_every_mapped_technique_exists_and_is_current() -> None:
    for rule in RULES.values():
        for mapping in rule.attack:
            technique = CATALOG.get(mapping.technique)
            assert technique is not None, f"{rule.id}: {mapping.technique} not in ATT&CK data"
            assert technique.usable, f"{rule.id}: {mapping.technique} is deprecated or revoked"


def test_catalog_is_not_stale() -> None:
    """The bundled extract must match the rules (regenerate it if this fails)."""
    referenced = {m.technique for r in RULES.values() for m in r.attack}
    expected = referenced | {t.split(".")[0] for t in referenced}
    assert {t.id for t in CATALOG.techniques} == expected


# --- evidence-based mapping ------------------------------------------------


def test_encoded_payload_is_required_for_command_obfuscation() -> None:
    with_payload = alert(
        process_name="powershell.exe",
        command_line="powershell -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA",
    )
    assert set(mappings_for("CS-WIN-001", with_payload)) == {"T1059.001", "T1027.010"}

    flag_only = alert(process_name="pwsh.exe", command_line="pwsh /e $payload")
    assert set(mappings_for("CS-WIN-001", flag_only)) == {"T1059.001"}


def test_download_execution_maps_only_with_bad_reputation() -> None:
    a = alert(command_line="C:\\Users\\dave\\Downloads\\setup.exe", file_hash=EICAR_MD5)
    assert mappings_for("CS-WIN-005", a) == {}

    flagged = make_result(validate_hash(EICAR_MD5), "mock", LookupStatus.FOUND, "s", detections=60)
    mapped = mappings_for("CS-WIN-005", a, [flagged])
    mapping = mapped["T1204.002"]
    assert {e.kind for e in mapping.evidence} == {"alert_field", "threat_intel"}


def test_mapping_records_technique_metadata() -> None:
    a = alert(
        command_line="procdump64.exe -ma lsass.exe C:\\t\\o.dmp", process_name="procdump64.exe"
    )
    mapping = mappings_for("CS-WIN-002", a)["T1003.001"]
    assert mapping.technique_name == "OS Credential Dumping: LSASS Memory"
    assert [t.name for t in mapping.tactics] == ["Credential Access"]
    assert mapping.reference == "https://attack.mitre.org/techniques/T1003/001"
    assert mapping.attack_version == "20.1"
    assert mapping.rule_id == "CS-WIN-002"
    assert mapping.rationale
    assert mapping.description.startswith("Adversaries may")


def test_mapping_confidence_is_lower_of_finding_and_fit() -> None:
    # Finding confidence low (no corroboration), fit high -> low.
    whoami = mappings_for("CS-WIN-004", alert(command_line="whoami /all"))["T1033"]
    assert whoami.confidence is Confidence.LOW
    assert "finding confidence (low)" in whoami.confidence_reason

    # Finding confidence high, T1027.010 fit medium -> medium.
    encoded = alert(
        process_name="powershell.exe",
        parent_process_name="winword.exe",
        command_line="powershell -nop -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA",
    )
    mapped = mappings_for("CS-WIN-001", encoded)
    assert mapped["T1059.001"].confidence is Confidence.HIGH
    assert mapped["T1027.010"].confidence is Confidence.MEDIUM


def test_mapping_evidence_excludes_unrelated_corroboration() -> None:
    encoded = alert(
        process_name="powershell.exe",
        parent_process_name="winword.exe",
        command_line="powershell -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA",
    )
    mapping = mappings_for("CS-WIN-001", encoded)["T1059.001"]
    assert {e.role for e in mapping.evidence} == {"required"}


def test_map_findings_across_rules_and_wrong_rule_rejected() -> None:
    a = alert(
        process_name="powershell.exe",
        parent_process_name="excel.exe",
        command_line="powershell -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA",
    )
    rules = list(RULES.values())
    findings = DetectionEngine(rules).evaluate(a)
    ids = {m.technique_id for m in map_findings(findings, rules, CATALOG)}
    assert ids == {"T1059.001", "T1027.010", "T1204.002"}
    with pytest.raises(ValueError, match="not CS-WIN-002"):
        map_finding(findings[0], RULES["CS-WIN-002"], CATALOG)


def test_technique_missing_from_catalog_is_skipped(caplog: pytest.LogCaptureFixture) -> None:
    rule = RULES["CS-WIN-004"].model_copy(
        update={
            "attack": (RULES["CS-WIN-004"].attack[0].model_copy(update={"technique": "T1566.001"}),)
        }
    )
    finding = DetectionEngine([rule]).evaluate_rule(rule, alert(command_line="whoami /all"))
    assert finding is not None
    assert map_finding(finding, rule, CATALOG) == []
    assert "T1566.001" in caplog.text


# --- coverage --------------------------------------------------------------


def test_coverage_lists_rules_per_technique() -> None:
    entries = {e.technique_id: e for e in coverage(RULES.values(), CATALOG)}
    assert set(entries) == {"T1003.001", "T1027.010", "T1033", "T1059.001", "T1204.002"}
    user_exec = entries["T1204.002"]
    assert user_exec.rules == ("CS-WIN-003", "CS-WIN-005")
    assert user_exec.best_fit is Confidence.MEDIUM
    assert not user_exec.conditional  # CS-WIN-003 maps without extra evidence
    assert entries["T1027.010"].conditional
    assert [t.name for t in entries["T1027.010"].tactics] == ["Stealth"]


# --- rule validation -------------------------------------------------------


def _rule_with(attack: list[dict[str, Any]]) -> DetectionRule:
    data = RULES["CS-WIN-001"].model_dump(mode="json")
    data["attack"] = attack
    return DetectionRule.model_validate(data)


def test_mapping_requiring_unknown_condition_rejected() -> None:
    with pytest.raises(ValueError, match="unknown corroborating"):
        _rule_with(
            [{"technique": "T1027.010", "fit": "low", "rationale": "r", "requires": ["nope"]}]
        )


def test_duplicate_technique_mapping_rejected() -> None:
    entry = {"technique": "T1059.001", "fit": "low", "rationale": "r"}
    with pytest.raises(ValueError, match="only once"):
        _rule_with([entry, entry])
