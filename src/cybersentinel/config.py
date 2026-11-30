"""Environment-based configuration.

Settings are read from environment variables. The CLI can also load a local
``.env`` file (see ``load_env_file``). Secrets such as API keys are never given
defaults and are never written to logs.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

_PREFIX = "CYBERSENTINEL_"
_DEFAULT_LOG_LEVEL = "INFO"
_DEFAULT_MAX_INPUT_BYTES = 10 * 1024 * 1024
_DEFAULT_FUTURE_TOLERANCE_SECONDS = 300


class ConfigError(ValueError):
    """Raised when an environment variable holds an unusable value."""


_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def load_env_file(path: str | Path = ".env") -> list[str]:
    """Load ``KEY=VALUE`` lines from ``path`` into ``os.environ``.

    Variables that are already set are never overridden, so the real
    environment always wins. Blank lines and ``#`` comments are ignored, and
    matching surrounding quotes are removed. Returns the names (never the
    values) of variables that were set. A missing file is not an error.
    """
    path = Path(path)
    if not path.is_file():
        return []
    loaded: list[str] = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = _ENV_LINE.match(line)
        if not match:
            continue
        name, value = match.groups()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if name not in os.environ:
            os.environ[name] = value
            loaded.append(name)
    return loaded


def _int_env(name: str, default: int, *, minimum: int = 0) -> int:
    raw = os.environ.get(_PREFIX + name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{_PREFIX}{name} must be an integer") from exc
    if value < minimum:
        raise ConfigError(f"{_PREFIX}{name} must be >= {minimum}")
    return value


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime settings with safe defaults."""

    log_level: str = _DEFAULT_LOG_LEVEL
    max_input_bytes: int = _DEFAULT_MAX_INPUT_BYTES
    future_tolerance_seconds: int = _DEFAULT_FUTURE_TOLERANCE_SECONDS

    @classmethod
    def from_env(cls) -> Settings:
        level = os.environ.get(_PREFIX + "LOG_LEVEL", _DEFAULT_LOG_LEVEL).strip().upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ConfigError(f"{_PREFIX}LOG_LEVEL has unknown level {level!r}")
        return cls(
            log_level=level,
            max_input_bytes=_int_env("MAX_INPUT_BYTES", _DEFAULT_MAX_INPUT_BYTES, minimum=1),
            future_tolerance_seconds=_int_env(
                "FUTURE_TOLERANCE_SECONDS", _DEFAULT_FUTURE_TOLERANCE_SECONDS
            ),
        )
