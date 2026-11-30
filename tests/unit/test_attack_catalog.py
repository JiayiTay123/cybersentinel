import json
from pathlib import Path

import pytest

from cybersentinel.attack import CatalogError, default_catalog, load_catalog

DATA_DIR = Path(__file__).resolve().parents[2] / "src" / "cybersentinel" / "attack" / "data"


def test_catalog_records_its_provenance() -> None:
    catalog = default_catalog()
    assert catalog.attack_domain == "enterprise-attack"
    assert catalog.attack_version == "20.1"
    assert len(catalog.source_sha256) == 64
    assert "The MITRE Corporation" in catalog.notice


def test_techniques_have_official_metadata() -> None:
    catalog = default_catalog()
    lsass = catalog.get("T1003.001")
    assert lsass is not None
    assert lsass.name == "LSASS Memory"
    assert lsass.is_subtechnique
    assert lsass.parent == "T1003"
    assert [t.name for t in lsass.tactics] == ["Credential Access"]
    assert lsass.url == "https://attack.mitre.org/techniques/T1003/001"
    assert lsass.usable
    assert "(Citation:" not in lsass.description


def test_display_name_includes_parent() -> None:
    catalog = default_catalog()
    technique = catalog.get("T1059.001")
    assert technique is not None
    assert catalog.display_name(technique) == "Command and Scripting Interpreter: PowerShell"


def test_unknown_technique_is_none() -> None:
    assert default_catalog().get("T9999") is None


def test_licence_text_ships_with_the_data() -> None:
    licence = (DATA_DIR / "ATTACK-LICENSE.txt").read_text(encoding="utf-8")
    assert "reproduced and distributed with the permission of The MITRE Corporation" in licence


def test_malformed_catalog_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"techniques": []}), encoding="utf-8")
    with pytest.raises(CatalogError, match=r"bad\.json"):
        load_catalog(bad)
