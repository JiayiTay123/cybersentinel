import json
from pathlib import Path
from typing import Any

import pytest

from cybersentinel.cli import EXIT_INVALID_RECORDS, EXIT_OK, EXIT_UNUSABLE_INPUT, main

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"
PHISHING = str(EXAMPLES / "phishing_defanged.json")


def run_json(capsys: pytest.CaptureFixture[str], *args: str) -> dict[str, Any]:
    main(["correlate", *args, "--json"], env_file=None)
    payload: dict[str, Any] = json.loads(capsys.readouterr().out)
    return payload


def test_correlate_text_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["correlate", PHISHING], env_file=None) == EXIT_OK
    out = capsys.readouterr().out
    assert "Group 1 [POTENTIAL] 3 alerts over 14m 51s" in out
    assert "shared_indicator: both contain domain login.pay-portal.example" in out
    assert "Neither establishes that the alerts are malicious" in out


def test_correlate_json_includes_settings(capsys: pytest.CaptureFixture[str]) -> None:
    payload = run_json(capsys, PHISHING, "--window", "15")
    assert payload["settings"]["window"] == "PT15M"
    assert payload["alerts_considered"] == 3
    assert len(payload["groups"]) == 1


def test_small_window_splits_the_chain(capsys: pytest.CaptureFixture[str]) -> None:
    payload = run_json(capsys, PHISHING, "--window", "5")
    # Only proxy -> EDR (2m 16s apart) remains linked.
    [group] = payload["groups"]
    assert len(group["alert_ids"]) == 2
    assert len(payload["unrelated_alert_ids"]) == 1


def test_confirmed_only_grouping(capsys: pytest.CaptureFixture[str]) -> None:
    payload = run_json(capsys, PHISHING, "--confirmed-only")
    [group] = payload["groups"]
    assert group["strength"] == "confirmed"
    assert len(group["alert_ids"]) == 2
    assert len(payload["links"]) == 3  # potential links are still reported


def test_ignored_indicator(capsys: pytest.CaptureFixture[str]) -> None:
    payload = run_json(
        capsys,
        PHISHING,
        "--confirmed-only",
        "--ignore-indicator",
        "domain:login.pay-portal.example",
    )
    assert payload["groups"] == []


def test_duplicates_across_files_are_linked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record = {"timestamp": "2026-11-28T09:00:00Z", "source": "t", "severity": "low", "title": "x"}
    for name in ("a.json", "b.json"):
        (tmp_path / name).write_text(json.dumps(record), encoding="utf-8")
    payload = run_json(capsys, str(tmp_path / "a.json"), str(tmp_path / "b.json"))
    [link] = payload["links"]
    assert link["reasons"][0]["kind"] == "duplicate"


def test_invalid_records_in_any_file_give_exit_code_1(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["correlate", PHISHING, str(EXAMPLES / "mixed_batch.json")], env_file=None)
    assert code == EXIT_INVALID_RECORDS


def test_unreadable_file_and_bad_window(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["correlate", str(tmp_path / "missing.json")], env_file=None) == EXIT_UNUSABLE_INPUT
    assert main(["correlate", PHISHING, "--window", "-1"], env_file=None) == EXIT_UNUSABLE_INPUT
