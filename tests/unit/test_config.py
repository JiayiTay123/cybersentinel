import os
from pathlib import Path

import pytest

from cybersentinel.config import ConfigError, Settings, load_env_file


def test_defaults_when_env_is_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "LOG_LEVEL",
        "MAX_INPUT_BYTES",
        "FUTURE_TOLERANCE_SECONDS",
        "DATABASE_URL",
        "CORS_ORIGINS",
        "ENRICHMENT_PROVIDERS",
        "API_KEY",
    ):
        monkeypatch.delenv(f"CYBERSENTINEL_{name}", raising=False)
    settings = Settings.from_env()
    assert settings == Settings()


def test_reads_values_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CYBERSENTINEL_LOG_LEVEL", "debug")
    monkeypatch.setenv("CYBERSENTINEL_MAX_INPUT_BYTES", "2048")
    monkeypatch.setenv("CYBERSENTINEL_FUTURE_TOLERANCE_SECONDS", "0")
    settings = Settings.from_env()
    assert settings.log_level == "DEBUG"
    assert settings.max_input_bytes == 2048
    assert settings.future_tolerance_seconds == 0


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("MAX_INPUT_BYTES", "ten"),
        ("MAX_INPUT_BYTES", "0"),
        ("FUTURE_TOLERANCE_SECONDS", "-1"),
        ("LOG_LEVEL", "LOUD"),
    ],
)
def test_rejects_bad_values(monkeypatch: pytest.MonkeyPatch, name: str, value: str) -> None:
    monkeypatch.setenv(f"CYBERSENTINEL_{name}", value)
    with pytest.raises(ConfigError):
        Settings.from_env()


def test_load_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("CS_TEST_A", "CS_TEST_B", "CS_TEST_C"):
        # setenv-then-delenv makes monkeypatch remove the variable afterwards.
        monkeypatch.setenv(name, "placeholder")
        monkeypatch.delenv(name)
    monkeypatch.setenv("CS_TEST_KEEP", "from-environment")
    env = tmp_path / ".env"
    env.write_text(
        "# comment\n"
        "\n"
        "CS_TEST_A=plain\n"
        'export CS_TEST_B="quoted value"\n'
        "CS_TEST_C = 'single'\n"
        "CS_TEST_KEEP=from-file\n"
        "not a valid line\n",
        encoding="utf-8",
    )
    loaded = load_env_file(env)
    assert loaded == ["CS_TEST_A", "CS_TEST_B", "CS_TEST_C"]
    assert os.environ["CS_TEST_A"] == "plain"
    assert os.environ["CS_TEST_B"] == "quoted value"
    assert os.environ["CS_TEST_C"] == "single"
    assert os.environ["CS_TEST_KEEP"] == "from-environment"  # real env wins


def test_missing_env_file_is_ignored(tmp_path: Path) -> None:
    assert load_env_file(tmp_path / "absent.env") == []


def test_api_and_database_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CYBERSENTINEL_DATABASE_URL", "sqlite:///test.db")
    monkeypatch.setenv("CYBERSENTINEL_CORS_ORIGINS", "http://a.test, http://b.test")
    monkeypatch.setenv("CYBERSENTINEL_ENRICHMENT_PROVIDERS", "mock,virustotal")
    monkeypatch.setenv("CYBERSENTINEL_API_KEY", "k" * 32)
    settings = Settings.from_env()
    assert settings.database_url == "sqlite:///test.db"
    assert settings.cors_origins == ("http://a.test", "http://b.test")
    assert settings.enrichment_providers == ("mock", "virustotal")
    assert settings.api_key == "k" * 32
    assert "k" * 32 not in repr(settings)


@pytest.mark.parametrize(("name", "value"), [("CORS_ORIGINS", "*"), ("API_KEY", "short")])
def test_unsafe_api_settings_rejected(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(f"CYBERSENTINEL_{name}", value)
    with pytest.raises(ConfigError):
        Settings.from_env()
