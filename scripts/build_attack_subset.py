"""Build CyberSentinel's pinned MITRE ATT&CK® technique subset.

CyberSentinel does not ship the full ATT&CK dataset (55 MB). It ships only
the techniques its detection rules reference (plus their parent techniques),
extracted from an official Enterprise ATT&CK STIX bundle published at
https://github.com/mitre-attack/attack-stix-data.

Usage (download the bundle yourself first):

    python scripts/build_attack_subset.py path/to/enterprise-attack-20.1.json

The output is deterministic for a given bundle and rule set, so re-running it
produces an identical file unless the inputs changed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[1]
DEFAULT_RULES = REPO / "src" / "cybersentinel" / "detection" / "rules"
DEFAULT_OUTPUT = (
    REPO / "src" / "cybersentinel" / "attack" / "data" / "enterprise-attack-subset.json"
)
NOTICE = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed "
    "with the permission of The MITRE Corporation."
)

_CITATION = re.compile(r"\(Citation: [^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")


def _attack_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return str(ref["external_id"])
    return None


def _first_paragraph(description: str) -> str:
    """First paragraph, with citation markers removed and links flattened."""
    paragraph = description.strip().split("\n\n", 1)[0]
    paragraph = _CITATION.sub("", paragraph)
    paragraph = _MD_LINK.sub(r"\1", paragraph)
    return re.sub(r"\s+", " ", paragraph).strip()


def referenced_techniques(rules_dir: Path) -> set[str]:
    ids: set[str] = set()
    for path in sorted(rules_dir.glob("*.yml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        for entry in rule.get("attack", []):
            ids.add(entry["technique"] if isinstance(entry, dict) else entry)
    # Include parents so sub-techniques can be shown in context.
    ids |= {i.split(".")[0] for i in ids}
    return ids


def build(bundle_path: Path, rules_dir: Path) -> dict[str, Any]:
    raw = bundle_path.read_bytes()
    bundle = json.loads(raw)
    objects = bundle["objects"]

    collection = next(o for o in objects if o["type"] == "x-mitre-collection")
    tactics = {
        o["x_mitre_shortname"]: o["name"]
        for o in objects
        if o["type"] == "x-mitre-tactic" and not o.get("x_mitre_deprecated")
    }

    wanted = referenced_techniques(rules_dir)
    techniques: dict[str, dict[str, Any]] = {}
    for obj in objects:
        if obj["type"] != "attack-pattern":
            continue
        technique_id = _attack_id(obj)
        if technique_id not in wanted:
            continue
        url = next(
            r.get("url")
            for r in obj["external_references"]
            if r.get("source_name") == "mitre-attack"
        )
        phases = [
            p["phase_name"]
            for p in obj.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        techniques[technique_id] = {
            "id": technique_id,
            "name": obj["name"],
            "description": _first_paragraph(obj.get("description", "")),
            "tactics": [{"shortname": p, "name": tactics.get(p, p)} for p in sorted(phases)],
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "parent": technique_id.split(".")[0] if "." in technique_id else None,
            "platforms": sorted(obj.get("x_mitre_platforms", [])),
            "url": url,
            "deprecated": bool(obj.get("x_mitre_deprecated")),
            "revoked": bool(obj.get("revoked")),
            "technique_version": obj.get("x_mitre_version"),
            "modified": obj.get("modified"),
        }

    missing = sorted(wanted - techniques.keys())
    if missing:
        raise SystemExit(f"techniques referenced by rules but absent from the bundle: {missing}")

    return {
        "notice": NOTICE,
        "attack_domain": "enterprise-attack",
        "attack_version": collection["x_mitre_version"],
        "collection_modified": collection["modified"],
        "source": f"https://github.com/mitre-attack/attack-stix-data ({bundle_path.name})",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "tactics": dict(sorted(tactics.items())),
        "techniques": [techniques[k] for k in sorted(techniques)],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("bundle", type=Path, help="official enterprise-attack-<version>.json")
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)

    subset = build(args.bundle, args.rules)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(subset, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    print(
        f"wrote {len(subset['techniques'])} techniques from ATT&CK v{subset['attack_version']} "
        f"to {args.output.relative_to(REPO) if args.output.is_relative_to(REPO) else args.output}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
