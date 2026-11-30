import json
from pathlib import Path
from typing import Any

import pytest

from cybersentinel.cli import EXIT_INVALID_RECORDS, EXIT_OK, EXIT_UNUSABLE_INPUT, main

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"


def run_json(capsys: pytest.CaptureFixture[str], *args: str) -> dict[str, Any]:
    main(["detect", *args, "--json"], env_file=None)
    payload: dict[str, Any] = json.loads(capsys.readouterr().out)
    return payload


def test_detect_powershell_example(capsys: pytest.CaptureFixture[str]) -> None:
    payload = run_json(capsys, str(EXAMPLES / "powershell_encoded.json"))
    by_rule = {f["rule_id"]: f for f in payload["findings"]}
    assert set(by_rule) == {"CS-WIN-001", "CS-WIN-003"}
    encoded = by_rule["CS-WIN-001"]
    assert encoded["confidence"] == "high"
    assert encoded["severity"] == "medium"
    assert encoded["attack_techniques"] == ["T1059.001", "T1027.010"]
    assert {e["field"] for e in encoded["evidence"]} >= {"process_name", "parent_process_name"}
    assert payload["alerts_evaluated"] == 1
    assert payload["enrichment_providers"] == ["mock"]


def test_detect_findings_sorted_by_severity_then_confidence(
    capsys: pytest.CaptureFixture[str],
) -> None:
    payload = run_json(capsys, str(EXAMPLES / "powershell_encoded.json"))
    assert [f["rule_id"] for f in payload["findings"]] == ["CS-WIN-003", "CS-WIN-001"]


def test_threat_intel_evidence_is_limited_to_each_alerts_own_indicators(
    capsys: pytest.CaptureFixture[str],
) -> None:
    payload = run_json(capsys, str(EXAMPLES / "phishing_defanged.json"))
    ti = [f for f in payload["findings"] if f["rule_id"] == "CS-TI-001"]
    assert len(ti) == 3  # email alert, proxy alert, EDR alert
    email = next(f for f in ti if f["confidence"] == "medium" and len(f["evidence"]) == 1)
    assert email["evidence"][0]["field"] == "domain:login.pay-portal.example"
    for finding in ti:
        for evidence in finding["evidence"]:
            assert evidence["reference"].startswith("mock lookup at ")


def test_no_enrich_removes_threat_intel_findings(capsys: pytest.CaptureFixture[str]) -> None:
    payload = run_json(capsys, str(EXAMPLES / "phishing_defanged.json"), "--no-enrich")
    assert payload["enrichment_providers"] == []
    rules = {f["rule_id"] for f in payload["findings"]}
    assert rules == {"CS-WIN-005"}
    [finding] = payload["findings"]
    assert finding["confidence"] == "low"
    assert any("reputation is unknown" in m for m in finding["missing_information"])


def test_detect_text_output_explains_findings(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["detect", str(EXAMPLES / "mixed_batch.json")], env_file=None)
    out = capsys.readouterr().out
    assert code == EXIT_INVALID_RECORDS  # the example contains an invalid record
    assert "CS-WIN-002" in out
    for label in ("Why:", "Evidence:", "Confidence:", "Next step:", "ATT&CK:"):
        assert label in out
    assert "Neither is a probability of compromise." in out


def test_detect_reports_when_nothing_triggers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "quiet.json"
    path.write_text(
        json.dumps(
            {"timestamp": "2026-11-28T09:00:00Z", "source": "t", "severity": "low", "title": "ok"}
        ),
        encoding="utf-8",
    )
    assert main(["detect", str(path)], env_file=None) == EXIT_OK
    assert "does not mean the activity is benign" in capsys.readouterr().out


def test_custom_rules_directory(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = Path(__file__).resolve().parents[2] / "src/cybersentinel/detection/rules"
    rule_file = source / "cs-win-004-whoami-discovery.yml"
    (tmp_path / rule_file.name).write_text(rule_file.read_text(encoding="utf-8"), encoding="utf-8")
    assert main(["rules", "--rules", str(tmp_path)], env_file=None) == EXIT_OK
    out = capsys.readouterr().out
    assert "CS-WIN-004" in out
    assert "CS-WIN-001" not in out


def test_invalid_rules_directory_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "bad.yml").write_text("id: nope\n", encoding="utf-8")
    code = main(
        ["detect", str(EXAMPLES / "powershell_encoded.json"), "--rules", str(tmp_path)],
        env_file=None,
    )
    assert code == EXIT_UNUSABLE_INPUT
    assert "rule error" in capsys.readouterr().err


def test_rules_lists_bundled_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"], env_file=None) == EXIT_OK
    out = capsys.readouterr().out
    for rule_id in ("CS-WIN-001", "CS-WIN-002", "CS-WIN-003", "CS-WIN-004", "CS-WIN-005"):
        assert rule_id in out
    assert "T1003.001" in out


# --- ATT&CK output ------------------------------------------------------------


def test_detect_json_includes_attack_mappings(capsys: pytest.CaptureFixture[str]) -> None:
    payload = run_json(capsys, str(EXAMPLES / "powershell_encoded.json"))
    assert payload["attack_version"] == "20.1"
    assert "The MITRE Corporation" in payload["attack_notice"]
    by_id = {m["technique_id"]: m for m in payload["attack_mappings"]}
    assert set(by_id) == {"T1059.001", "T1027.010", "T1204.002"}
    obfuscation = by_id["T1027.010"]
    assert obfuscation["confidence"] == "medium"
    assert obfuscation["tactics"][0]["name"] == "Stealth"
    assert obfuscation["reference"] == "https://attack.mitre.org/techniques/T1027/010"
    assert obfuscation["evidence"]


def test_detect_text_shows_mapping_rationale(capsys: pytest.CaptureFixture[str]) -> None:
    main(["detect", str(EXAMPLES / "powershell_encoded.json")], env_file=None)
    out = capsys.readouterr().out
    assert "T1027.010 Obfuscated Files or Information: Command Obfuscation [Stealth]" in out
    assert "lower of finding confidence" in out
    assert "MITRE ATT&CK v20.1" in out


def test_attack_coverage_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["attack"], env_file=None) == EXIT_OK
    out = capsys.readouterr().out
    assert "MITRE ATT&CK v20.1" in out
    assert "T1003.001" in out
    assert "CS-WIN-001 *" in out  # conditional mapping marker
    assert "not a measured detection" in out


def test_attack_coverage_json(capsys: pytest.CaptureFixture[str]) -> None:
    main(["attack", "--json"], env_file=None)
    payload = json.loads(capsys.readouterr().out)
    techniques = {e["technique_id"]: e for e in payload["coverage"]}
    assert techniques["T1204.002"]["rules"] == ["CS-WIN-003", "CS-WIN-005"]
    assert payload["attack_version"] == "20.1"
