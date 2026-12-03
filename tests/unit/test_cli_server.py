from pathlib import Path
from typing import Any

import pytest

from cybersentinel import cli
from cybersentinel.cli import EXIT_INVALID_RECORDS, EXIT_OK, EXIT_UNUSABLE_INPUT, main
from cybersentinel.config import Settings
from cybersentinel.storage import init_database, make_engine
from cybersentinel.storage import repository as repo

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"


def test_import_stores_alerts_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "cs.db"
    monkeypatch.setenv("CYBERSENTINEL_DATABASE_URL", f"sqlite:///{db.as_posix()}")
    phishing = str(EXAMPLES / "phishing_defanged.json")
    assert main(["import", phishing], env_file=None) == EXIT_OK
    assert "3 stored, 0 already present" in capsys.readouterr().out
    assert main(["import", phishing], env_file=None) == EXIT_OK
    assert "0 stored, 3 already present" in capsys.readouterr().out

    with init_database(make_engine(f"sqlite:///{db.as_posix()}"))() as session:
        assert repo.list_alerts(session, limit=10, offset=0)[1] == 3
        assert repo.list_indicators(session, limit=10, offset=0)[1] == 6


def test_import_keeps_default_source_and_reports_invalid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = tmp_path / "cs.db"
    monkeypatch.setenv("CYBERSENTINEL_DATABASE_URL", f"sqlite:///{db.as_posix()}")
    record = '{"timestamp": "2026-11-28T09:00:00Z", "severity": "low", "title": "no source"}'
    path = tmp_path / "a.json"
    path.write_text(record, encoding="utf-8")
    assert main(["import", str(path), "--source", "splunk"], env_file=None) == EXIT_OK
    code = main(["import", str(EXAMPLES / "mixed_batch.json")], env_file=None)
    assert code == EXIT_INVALID_RECORDS
    with init_database(make_engine(f"sqlite:///{db.as_posix()}"))() as session:
        sources = {r.source for r in repo.list_alerts(session, limit=10, offset=0)[0]}
    assert "splunk" in sources


def test_serve_binds_loopback_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict[str, Any] = {}

    def fake_run(app: Any, **kwargs: Any) -> None:
        calls.update(kwargs, app=app)

    monkeypatch.setattr("uvicorn.run", fake_run)
    monkeypatch.setattr(cli.Settings, "from_env", classmethod(lambda cls: Settings()))
    assert main(["serve"], env_file=None) == EXIT_OK
    assert (calls["host"], calls["port"]) == ("127.0.0.1", 8000)
    assert calls["access_log"] is False


def test_serve_refuses_network_bind_without_api_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: pytest.fail("server must not start"))
    monkeypatch.setattr(cli.Settings, "from_env", classmethod(lambda cls: Settings()))
    assert main(["serve", "--host", "0.0.0.0"], env_file=None) == EXIT_UNUSABLE_INPUT
    assert "refusing to listen" in capsys.readouterr().err


def test_serve_allows_network_bind_with_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict[str, Any] = {}
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: calls.update(kwargs))
    monkeypatch.setattr(
        cli.Settings, "from_env", classmethod(lambda cls: Settings(api_key="k" * 32))
    )
    assert main(["serve", "--host", "0.0.0.0", "--port", "9000"], env_file=None) == EXIT_OK
    assert calls["port"] == 9000


def test_serve_unauthenticated_network_bind_requires_explicit_opt_in(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: dict[str, Any] = {}
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: calls.update(kwargs))
    monkeypatch.setattr(cli.Settings, "from_env", classmethod(lambda cls: Settings()))
    code = main(["serve", "--host", "0.0.0.0", "--allow-unauthenticated"], env_file=None)
    assert code == EXIT_OK
    assert calls["host"] == "0.0.0.0"
    assert "WARNING: listening on 0.0.0.0 without an API key" in capsys.readouterr().err
