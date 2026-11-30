import json
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from cybersentinel.cli import EXIT_INVALID_RECORDS, EXIT_OK, EXIT_UNUSABLE_INPUT, main, safe
from cybersentinel.enrichment.virustotal import VirusTotalProvider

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


# --- enrich ------------------------------------------------------------------

PHISHING = str(EXAMPLES / "phishing_defanged.json")


def test_enrich_with_mock_provider(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["enrich", PHISHING], env_file=None)
    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert "SYNTHETIC" in out
    assert "login.pay-portal.example" in out
    assert "flagged" in out
    assert "not the same as benign" in out  # 10.20.30.31 has no mock record


def test_enrich_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    main(["enrich", PHISHING, "--json"], env_file=None)
    results = json.loads(capsys.readouterr().out)
    assert len(results) == 6
    assert {r["provider"] for r in results} == {"mock"}
    assert all("looked_up_at" in r for r in results)


def test_enrich_cache_file_is_reused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache = str(tmp_path / "cache.sqlite")
    main(["enrich", PHISHING, "--cache", cache], env_file=None)
    capsys.readouterr()
    main(["enrich", PHISHING, "--cache", cache, "--json"], env_file=None)
    results = json.loads(capsys.readouterr().out)
    # Found/not-found results are all cacheable, so the second run is free.
    assert all(r["from_cache"] for r in results)


def test_enrich_lookup_budget(capsys: pytest.CaptureFixture[str]) -> None:
    main(["enrich", PHISHING, "--max-lookups", "2", "--json"], env_file=None)
    statuses = [r["status"] for r in json.loads(capsys.readouterr().out)]
    assert statuses.count("skipped") == 4


def test_enrich_negative_budget_rejected() -> None:
    assert main(["enrich", PHISHING, "--max-lookups", "-1"], env_file=None) == EXIT_UNUSABLE_INPUT


def test_enrich_virustotal_without_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    code = main(["enrich", PHISHING, "--provider", "virustotal"], env_file=None)
    assert code == EXIT_UNUSABLE_INPUT
    assert "VIRUSTOTAL_API_KEY is not set" in capsys.readouterr().err


def test_enrich_virustotal_end_to_end_without_network(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every indicator in the example is either private, a reserved test
    domain/documentation IP, or a hash, so only the hashes may be sent."""
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.path)
        return httpx.Response(404, json={"error": {"code": "NotFoundError", "message": ""}})

    def fake_from_env(**kwargs: object) -> VirusTotalProvider:
        return VirusTotalProvider(
            "test-key-not-real", client=httpx.Client(transport=httpx.MockTransport(handler))
        )

    monkeypatch.setattr(VirusTotalProvider, "from_env", staticmethod(fake_from_env))
    main(["enrich", PHISHING, "--provider", "virustotal", "--json"], env_file=None)
    results = json.loads(capsys.readouterr().out)
    assert sorted(sent) == [
        "/api/v3/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "/api/v3/files/44d88612fea8a8f36de82e1278abb02f",
    ]
    skipped = {r["indicator"]["value"] for r in results if r["status"] == "skipped"}
    assert skipped == {
        "10.20.30.31",
        "198.51.100.77",
        "login.pay-portal.example",
        "pay-portal.example",
    }


def test_unencodable_characters_do_not_crash_output(tmp_path: Path) -> None:
    """A legacy console code page (cp1252) cannot encode emoji or CJK text."""
    record = {
        "timestamp": "2026-11-28T08:00:00Z",
        "source": "test",
        "severity": "low",
        "title": "emoji \U0001f600 and 中文",
    }
    path = tmp_path / "unicode.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "CYBERSENTINEL_LOG_LEVEL": "WARNING"}
    completed = subprocess.run(  # noqa: S603 - fixed interpreter and module, test input only
        [sys.executable, "-m", "cybersentinel.cli", "ingest", str(path)],
        capture_output=True,
        env=env,
        check=False,
    )
    assert completed.returncode == EXIT_OK, completed.stderr.decode("cp1252", "replace")
    assert rb"\U0001f600" in completed.stdout  # escaped, not crashed
