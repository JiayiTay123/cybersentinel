"""The pinned MITRE ATT&CK® technique catalogue.

CyberSentinel ships a small extract of one official Enterprise ATT&CK release
(see ``scripts/build_attack_subset.py``), so technique names, tactics and
descriptions come from MITRE's published data rather than from memory, and
results always state which ATT&CK version they refer to.

© 2026 The MITRE Corporation. This work is reproduced and distributed with
the permission of The MITRE Corporation.
"""

from __future__ import annotations

import json
from functools import cache
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

TECHNIQUE_DATA = "data/enterprise-attack-subset.json"


class Tactic(BaseModel):
    model_config = ConfigDict(frozen=True)

    shortname: str
    name: str


class Technique(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    description: str
    tactics: tuple[Tactic, ...]
    is_subtechnique: bool
    parent: str | None
    platforms: tuple[str, ...]
    url: str
    deprecated: bool
    revoked: bool
    technique_version: str | None
    modified: str | None

    @property
    def usable(self) -> bool:
        return not (self.deprecated or self.revoked)


class AttackCatalog(BaseModel):
    model_config = ConfigDict(frozen=True)

    notice: str
    attack_domain: str
    attack_version: str
    collection_modified: str
    source: str
    source_sha256: str
    tactics: dict[str, str]
    techniques: tuple[Technique, ...]

    def get(self, technique_id: str) -> Technique | None:
        return next((t for t in self.techniques if t.id == technique_id), None)

    def display_name(self, technique: Technique) -> str:
        """``PowerShell`` -> ``Command and Scripting Interpreter: PowerShell``."""
        if technique.parent:
            parent = self.get(technique.parent)
            if parent:
                return f"{parent.name}: {technique.name}"
        return technique.name


class CatalogError(ValueError):
    """The technique data file is missing or malformed."""


def load_catalog(path: Traversable | Path | None = None) -> AttackCatalog:
    source = path or resources.files("cybersentinel.attack") / TECHNIQUE_DATA
    try:
        return AttackCatalog.model_validate(json.loads(source.read_text(encoding="utf-8")))
    except (OSError, ValueError, ValidationError) as exc:
        raise CatalogError(f"could not load ATT&CK data from {source.name}: {exc}") from exc


@cache
def default_catalog() -> AttackCatalog:
    """The bundled catalogue, loaded once."""
    return load_catalog()
