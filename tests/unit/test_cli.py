import json
from pathlib import Path

import pytest

from cybersentinel.cli import EXIT_INVALID_RECORDS, EXIT_OK, EXIT_UNUSABLE_INPUT, main, safe

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"


def test_ingest_summary_for_valid_file(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["ingest", str(EXAMPLES / "powershell_encoded.json")])
    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert "Ingested:    1" in out
    assert "PowerShell launched with encoded command" in out


def test_ingest_json_output_is_parseable(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["ingest", str(EXAMPLES / "powershell_encoded.json"), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == EXIT_OK
    assert payload["alerts"][0]["host"] == "ws-042.corp.example"
    assert payload["alerts"][0]["severity"] == "medium"


def test_invalid_records_give_exit_code_1(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["ingest", str(EXAMPLES / "mixed_batch.json")])
    out = capsys.readouterr().out
    assert code == EXIT_INVALID_RECORDS
    assert "record 2: severity:" in out
    assert "Duplicates (skipped):" in out


def test_unreadable_file_gives_exit_code_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["ingest", str(tmp_path / "nope.json")])
    assert code == EXIT_UNUSABLE_INPUT
    assert "error:" in capsys.readouterr().err


def test_bad_configuration_gives_exit_code_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CYBERSENTINEL_MAX_INPUT_BYTES", "lots")
    code = main(["ingest", str(EXAMPLES / "powershell_encoded.json")])
    assert code == EXIT_UNUSABLE_INPUT
    assert "configuration error" in capsys.readouterr().err


def test_iocs_summary_lists_indicators(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["iocs", str(EXAMPLES / "phishing_defanged.json")])
    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert "login.pay-portal.example" in out
    assert "(defanged)" in out
    assert "198.51.100.77" in out
    assert "invoice-8812.exe" not in out  # rejected, and not shown by default


def test_iocs_show_rejected_explains_why(capsys: pytest.CaptureFixture[str]) -> None:
    main(["iocs", str(EXAMPLES / "phishing_defanged.json"), "--show-rejected"])
    out = capsys.readouterr().out
    assert "invoice-8812.exe" in out
    assert "file extension" in out


def test_iocs_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    main(["iocs", str(EXAMPLES / "phishing_defanged.json"), "--json"])
    payload = json.loads(capsys.readouterr().out)
    values = {item["indicator"]["value"] for item in payload["indicators"]}
    assert {
        "pay-portal.example",
        "login.pay-portal.example",
        "198.51.100.77",
        "10.20.30.31",
        "44d88612fea8a8f36de82e1278abb02f",
    } <= values


def test_iocs_unreadable_file(tmp_path: Path) -> None:
    assert main(["iocs", str(tmp_path / "nope.json")]) == EXIT_UNUSABLE_INPUT


def test_terminal_control_characters_are_escaped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    record = {
        "timestamp": "2026-11-28T08:00:00Z",
        "source": "test",
        "severity": "low",
        "title": "evil \x1b[2J\x1b[31mtitle",
    }
    path = tmp_path / "a.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    main(["ingest", str(path)])
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert r"\x1b[2J" in out


def test_safe_leaves_ordinary_text_alone() -> None:
    assert safe(r"CORP\alice café 203.0.113.9") == r"CORP\alice café 203.0.113.9"
