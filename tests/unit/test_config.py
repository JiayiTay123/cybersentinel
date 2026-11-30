import pytest

from cybersentinel.config import ConfigError, Settings


def test_defaults_when_env_is_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("LOG_LEVEL", "MAX_INPUT_BYTES", "FUTURE_TOLERANCE_SECONDS"):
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
