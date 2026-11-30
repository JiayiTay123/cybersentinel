"""Load detection rules from YAML files.

``yaml.safe_load`` is used, never ``yaml.load``: the full loader can construct
arbitrary Python objects, which would turn a malicious rule file into code
execution.
"""

from __future__ import annotations

from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path

import yaml
from pydantic import ValidationError

from cybersentinel.detection.models import DetectionRule


class RuleLoadError(ValueError):
    """A rule file could not be parsed or failed validation."""


def load_rule(source: Traversable | Path) -> DetectionRule:
    try:
        document = yaml.safe_load(source.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RuleLoadError(f"{source.name}: could not read YAML ({exc})") from exc
    try:
        return DetectionRule.model_validate(document)
    except ValidationError as exc:
        raise RuleLoadError(f"{source.name}: invalid rule\n{exc}") from exc


def load_rules(directory: Traversable | Path | None = None) -> list[DetectionRule]:
    """Load every ``*.yml`` rule in ``directory`` (default: the bundled rules),
    sorted by rule ID."""
    folder = directory or resources.files("cybersentinel.detection") / "rules"
    rules = [load_rule(item) for item in folder.iterdir() if item.name.endswith(".yml")]
    return sorted(rules, key=lambda r: r.id)
