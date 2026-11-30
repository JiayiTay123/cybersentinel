import json
from pathlib import Path

import pytest

from cybersentinel.cli import EXIT_INVALID_RECORDS, EXIT_OK, EXIT_UNUSABLE_INPUT, main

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
