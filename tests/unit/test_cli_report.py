import json
from pathlib import Path

import pytest

from cybersentinel.cli import EXIT_INVALID_RECORDS, EXIT_OK, EXIT_UNUSABLE_INPUT, main

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"
PHISHING = str(EXAMPLES / "phishing_defanged.json")


def test_report_markdown_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["report", PHISHING], env_file=None) == EXIT_OK
    out = capsys.readouterr().out
    assert out.startswith("# Investigation report: ")
    assert "## 2. Observed facts" in out


def test_report_json_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    main(["report", PHISHING, "--format", "json", "--no-enrich"], env_file=None)
    payload = json.loads(capsys.readouterr().out)
    assert payload["report_format_version"] == "1.0"
    assert payload["facts"]["threat_intelligence"] == []
    assert payload["reproducibility"]["options"]["enrich"] is False


def test_report_both_formats_to_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        ["report", PHISHING, "--format", "both", "--output", str(tmp_path / "out")], env_file=None
    )
    assert code == EXIT_OK
    written = sorted(p.suffix for p in (tmp_path / "out").iterdir())
    assert written == [".json", ".md"]
    assert capsys.readouterr().out.count("wrote ") == 2


def test_report_window_option(capsys: pytest.CaptureFixture[str]) -> None:
    main(["report", PHISHING, "--format", "json", "--window", "5"], env_file=None)
    payload = json.loads(capsys.readouterr().out)
    assert payload["analysis"]["correlation"]["settings"]["window"] == "PT5M"


def test_report_over_several_files_reports_invalid_records(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(
        ["report", PHISHING, str(EXAMPLES / "mixed_batch.json"), "--format", "json"],
        env_file=None,
    )
    assert code == EXIT_INVALID_RECORDS
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["facts"]["inputs"]) == 2
    assert len(payload["facts"]["invalid_records"]) == 1


@pytest.mark.parametrize(
    "extra",
    [["--format", "both"], ["--window", "-1"], ["--max-lookups", "-1"]],
)
def test_report_usage_errors(extra: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["report", PHISHING, *extra], env_file=None) == EXIT_UNUSABLE_INPUT
    assert "error" in capsys.readouterr().err


def test_report_output_path_that_is_a_file(tmp_path: Path) -> None:
    target = tmp_path / "file.txt"
    target.write_text("x", encoding="utf-8")
    code = main(["report", PHISHING, "--output", str(target)], env_file=None)
    assert code == EXIT_UNUSABLE_INPUT
