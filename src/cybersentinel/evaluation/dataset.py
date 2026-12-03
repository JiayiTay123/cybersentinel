"""Deterministic generator for a labelled, synthetic evaluation dataset.

Every value comes from one seeded ``random.Random``, so the same seed always
produces the same dataset. Nothing is drawn from real environments:
hosts and users are invented, IP addresses are from the RFC 5737
documentation ranges or private space, domains end in ``.example``/``.test``
and file hashes are random hex.

The dataset is built from *scenario families*. Each malicious family is one
incident (one or more related alerts); benign families include deliberate
look-alikes of malicious behaviour, so that detection is not trivially
perfect. Ground truth records, per alert, whether it is malicious, which
incident it belongs to, which rules *should* flag it (design intent), which
ATT&CK techniques its behaviour demonstrates, and which techniques it shows
that CyberSentinel has no rule for (``out_of_coverage_techniques``).

Important: the scenarios were written by the same author as the rules, so
the dataset measures whether the implementation behaves as designed on
representative cases - not how it would perform on real enterprise data.
"""

from __future__ import annotations

import base64
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

BASE_TIME = datetime(2026, 11, 2, 0, 0, tzinfo=UTC)
SPAN = timedelta(days=7)

# Number of scenarios per family at scale 1.
MALICIOUS_FAMILIES = {
    "phishing_chain": 25,
    "office_powershell": 25,
    "credential_dump": 15,
    "malicious_file": 15,
    "evasive_powershell": 15,
}
BENIGN_FAMILIES = {
    "admin_powershell": 60,
    "managed_encoded_powershell": 20,
    "installer_download": 40,
    "interactive_whoami": 30,
    "web_browsing": 150,
    "shared_hosting": 10,
    "dns_lookup": 50,
}
MALFORMED_RECORDS = 20
BROKEN_JSON_LINES = 5
DUPLICATE_RECORDS = 20

_WORDS = (
    "alpha", "bravo", "cobalt", "delta", "ember", "falcon", "garnet", "harbor", "indigo",
    "juniper", "kepler", "lumen", "maple", "nimbus", "onyx", "pixel", "quartz", "raven",
    "sierra", "tundra", "umber", "vertex", "willow", "xenon", "yonder", "zephyr",
)  # fmt: skip


class AlertLabel(BaseModel):
    """Ground truth for one alert record, keyed by its source ID."""

    source_id: str
    family: str
    malicious: bool
    valid: bool = True
    incident: str | None = None  # alerts of one malicious scenario share it
    expected_rules: list[str] = Field(default_factory=list)
    expected_techniques: list[str] = Field(default_factory=list)
    out_of_coverage_techniques: list[str] = Field(default_factory=list)
    evasion: bool = False  # deliberately crafted to evade the rules
    indicators_known: bool | None = None  # malicious infrastructure present in threat intel?


class DatasetMeta(BaseModel):
    seed: int
    scale: int
    generator_version: str = "1"
    base_time: datetime = BASE_TIME
    span_days: int = SPAN.days
    families: dict[str, int]
    alert_records: int
    malformed_records: int
    broken_json_lines: int
    duplicate_records: int


class Dataset(BaseModel):
    meta: DatasetMeta
    lines: list[str]  # the JSONL file, line by line, in order
    labels: dict[str, AlertLabel]
    duplicates: list[str]  # source IDs that appear twice
    threat_intel: list[dict[str, Any]]  # records for the evaluation mock provider


class _Builder:
    def __init__(self, seed: int) -> None:
        # Not security-sensitive: reproducible synthetic data needs a seeded PRNG.
        self.rng = random.Random(seed)  # noqa: S311
        self.counter = 0
        self.records: list[dict[str, Any]] = []
        self.labels: dict[str, AlertLabel] = {}
        self.threat_intel: dict[tuple[str, str], dict[str, Any]] = {}
        self.used_values: set[str] = set()
        self.hosts = [f"ws-{n:03d}.corp.example" for n in range(1, 61)]
        self.servers = [f"srv-{n:02d}.corp.example" for n in range(1, 9)]
        self.users = [f"CORP\\user{n:03d}" for n in range(1, 81)]

    # -- random values ------------------------------------------------------

    def time(self) -> datetime:
        seconds = self.rng.randint(0, int(SPAN.total_seconds()) - 3600)
        return BASE_TIME + timedelta(seconds=seconds)

    def _unique(self, make: Any) -> str:
        while True:
            value = str(make())
            if value not in self.used_values:
                self.used_values.add(value)
                return value

    def domain(self, tld: str = "example") -> str:
        return self._unique(lambda: f"{self.rng.choice(_WORDS)}{self.rng.randint(10, 9999)}.{tld}")

    def external_ip(self) -> str:
        prefix = self.rng.choice(("192.0.2.", "198.51.100.", "203.0.113."))
        return self._unique(lambda: f"{prefix}{self.rng.randint(1, 254)}")

    def internal_ip(self) -> str:
        return f"10.{self.rng.randint(1, 30)}.{self.rng.randint(0, 255)}.{self.rng.randint(1, 254)}"

    def sha256(self) -> str:
        return self._unique(lambda: f"{self.rng.getrandbits(256):064x}")

    def payload(self) -> str:
        text = f"Write-Output 'evaluation {self.rng.getrandbits(32):08x}'"
        return base64.b64encode(text.encode("utf-16-le")).decode()

    # -- threat intelligence ------------------------------------------------

    def intel(self, kind: str, value: str, detections: int, total: int = 90) -> None:
        self.threat_intel[(kind, value)] = {
            "type": kind,
            "value": value,
            "detections": detections,
            "suspicious": 0,
            "total_sources": total,
        }

    def bad_intel(self, kind: str, value: str) -> None:
        self.intel(kind, value, self.rng.randint(3, 60))

    # -- records ------------------------------------------------------------

    def add(self, record: dict[str, Any], label: dict[str, Any]) -> None:
        self.counter += 1
        source_id = f"EVAL-{self.counter:05d}"
        when: datetime = record.pop("when")
        base = {
            "id": source_id,
            "timestamp": when.isoformat().replace("+00:00", "Z"),
        }
        self.records.append({**base, **record})
        self.labels[source_id] = AlertLabel(source_id=source_id, **label)


def _incident(builder: _Builder, family: str, number: int) -> str:
    return f"{family}-{number:03d}"


def _phishing_chain(b: _Builder, n: int) -> None:
    incident = _incident(b, "phishing_chain", n)
    user, host = b.rng.choice(b.users), b.rng.choice(b.hosts)
    domain, ip, file_hash = b.domain(), b.external_ip(), b.sha256()
    known = b.rng.random() < 0.8  # 20%: fresh infrastructure unknown to threat intel
    if known:
        b.bad_intel("domain", domain)
        b.bad_intel("ipv4", ip)
        b.bad_intel("sha256", file_hash)
    start = b.time()
    name = f"invoice-{b.rng.randint(1000, 9999)}.exe"
    common = {"malicious": True, "incident": incident, "indicators_known": known}
    ti_rules = ["CS-TI-001"]
    b.add(
        {
            "when": start,
            "source": "email-gateway",
            "severity": "medium",
            "title": "Suspicious link in inbound email",
            "user": user,
            "domain": domain,
            "description": f"Link to https://{domain}/verify in a message from billing@{domain}",
        },
        {"family": "phishing_chain", "expected_rules": ti_rules,
         "out_of_coverage_techniques": ["T1566.002"], **common},
    )  # fmt: skip
    b.add(
        {
            "when": start + timedelta(minutes=b.rng.randint(2, 20)),
            "source": "proxy",
            "severity": "medium",
            "title": "User visited newly observed domain",
            "host": host,
            "user": user,
            "source_ip": b.internal_ip(),
            "destination_ip": ip,
            "destination_port": 443,
            "description": f"GET https://{domain}/verify",
        },
        {"family": "phishing_chain", "expected_rules": ti_rules, **common},
    )
    b.add(
        {
            "when": start + timedelta(minutes=b.rng.randint(21, 40)),
            "source": "edr",
            "severity": "high",
            "title": "Downloaded file executed from user profile",
            "host": host,
            "user": user,
            "process_name": name,
            "command_line": f"C:\\Users\\{user.split(chr(92))[1]}\\Downloads\\{name} /silent",
            "file_hash": f"SHA256={file_hash}",
        },
        {"family": "phishing_chain", "expected_rules": ["CS-WIN-005", *ti_rules],
         "expected_techniques": ["T1204.002"], **common},
    )  # fmt: skip


def _office_powershell(b: _Builder, n: int) -> None:
    incident = _incident(b, "office_powershell", n)
    user, host = b.rng.choice(b.users), b.rng.choice(b.hosts)
    parent = b.rng.choice(("WINWORD.EXE", "EXCEL.EXE"))
    start = b.time()
    common = {"family": "office_powershell", "malicious": True, "incident": incident}
    b.add(
        {
            "when": start,
            "source": "sysmon",
            "severity": "medium",
            "title": "Process creation",
            "host": host,
            "user": user,
            "process_name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "parent_process_name": f"C:\\Program Files\\Microsoft Office\\root\\Office16\\{parent}",
            "command_line": f"powershell.exe -NoProfile -w hidden -enc {b.payload()}",
        },
        {"expected_rules": ["CS-WIN-001", "CS-WIN-003"],
         "expected_techniques": ["T1059.001", "T1027.010", "T1204.002"], **common},
    )  # fmt: skip
    b.add(
        {
            "when": start + timedelta(minutes=b.rng.randint(1, 10)),
            "source": "sysmon",
            "severity": "informational",
            "title": "Process creation",
            "host": host,
            "user": user,
            "process_name": "whoami.exe",
            "parent_process_name": "powershell.exe",
            "command_line": "whoami.exe /all",
        },
        {"expected_rules": ["CS-WIN-004"], "expected_techniques": ["T1033"], **common},
    )


def _credential_dump(b: _Builder, n: int) -> None:
    host, user = b.rng.choice(b.servers), b.rng.choice(b.users)
    if b.rng.random() < 0.5:
        process = "procdump64.exe"
        command = "procdump64.exe -accepteula -ma lsass.exe C:\\Windows\\Temp\\lsass.dmp"
    else:
        process = "rundll32.exe"
        command = (
            "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 712 C:\\Temp\\l.bin full"
        )
    b.add(
        {
            "when": b.time(),
            "source": "edr",
            "severity": "high",
            "title": "Suspicious process accessing credentials",
            "host": host,
            "user": user,
            "process_name": process,
            "command_line": command,
        },
        {"family": "credential_dump", "malicious": True,
         "incident": _incident(b, "credential_dump", n),
         "expected_rules": ["CS-WIN-002"], "expected_techniques": ["T1003.001"]},
    )  # fmt: skip


def _malicious_file(b: _Builder, n: int) -> None:
    file_hash = b.sha256()
    b.bad_intel("sha256", file_hash)
    b.add(
        {
            "when": b.time(),
            "source": "edr",
            "severity": "medium",
            "title": "File written to disk",
            "host": b.rng.choice(b.hosts),
            "user": b.rng.choice(b.users),
            "file_hash": file_hash,
        },
        {"family": "malicious_file", "malicious": True,
         "incident": _incident(b, "malicious_file", n),
         "expected_rules": ["CS-TI-001"], "indicators_known": True},
    )  # fmt: skip


def _evasive_powershell(b: _Builder, n: int) -> None:
    # Caret insertion and quoting break up the flag; cmd.exe removes them
    # before PowerShell sees the command, so the behaviour is identical.
    flag = b.rng.choice(("-e^n^c", '-"enc"', "-^E^n^c^o^d^e^d^C^o^m^m^a^n^d"))
    b.add(
        {
            "when": b.time(),
            "source": "sysmon",
            "severity": "medium",
            "title": "Process creation",
            "host": b.rng.choice(b.hosts),
            "user": b.rng.choice(b.users),
            "process_name": "powershell.exe",
            "parent_process_name": "cmd.exe",
            "command_line": f"powershell.exe {flag} {b.payload()}",
        },
        {"family": "evasive_powershell", "malicious": True, "evasion": True,
         "incident": _incident(b, "evasive_powershell", n),
         "expected_rules": ["CS-WIN-001"], "expected_techniques": ["T1059.001", "T1027.010"]},
    )  # fmt: skip


def _benign(b: _Builder, family: str) -> None:
    host, user = b.rng.choice(b.hosts), b.rng.choice(b.users)
    when = b.time()
    record: dict[str, Any]
    if family == "admin_powershell":
        script = b.rng.choice(("backup.ps1", "inventory.ps1", "cleanup.ps1"))
        record = {"source": "sysmon", "severity": "low", "title": "Process creation",
                  "process_name": "powershell.exe", "parent_process_name": "explorer.exe",
                  "command_line": "powershell.exe -ExecutionPolicy Bypass -File "
                                  f"C:\\Scripts\\{script}"}  # fmt: skip
    elif family == "managed_encoded_powershell":
        record = {"source": "sysmon", "severity": "low", "title": "Process creation",
                  "process_name": "powershell.exe", "parent_process_name": "CcmExec.exe",
                  "command_line": "powershell.exe -NonInteractive -EncodedCommand "
                                  f"{b.payload()}"}  # fmt: skip
    elif family == "installer_download":
        name = b.rng.choice(("setup-editor.exe", "zoom-installer.exe", "printer-driver.exe"))
        file_hash = b.sha256()
        if b.rng.random() < 0.5:
            b.intel("sha256", file_hash, 0, 72)  # known clean
        record = {"source": "edr", "severity": "low", "title": "Process creation",
                  "process_name": name,
                  "command_line": f"C:\\Users\\{user.split(chr(92))[1]}\\Downloads\\{name}",
                  "file_hash": f"SHA256={file_hash}"}  # fmt: skip
    elif family == "interactive_whoami":
        record = {"source": "sysmon", "severity": "informational", "title": "Process creation",
                  "process_name": "whoami.exe", "parent_process_name": "cmd.exe",
                  "command_line": "whoami /groups"}  # fmt: skip
    elif family == "web_browsing":
        domain, ip = b.domain(), b.external_ip()
        roll = b.rng.random()
        if roll < 0.5:
            b.intel("domain", domain, 0)
        elif roll < 0.7:
            b.intel("domain", domain, b.rng.randint(1, 2))  # single-engine noise
        record = {"source": "proxy", "severity": "informational", "title": "Web request",
                  "source_ip": b.internal_ip(), "destination_ip": ip, "destination_port": 443,
                  "description": f"GET https://{domain}/"}  # fmt: skip
    elif family == "shared_hosting":
        domain, ip = b.domain(), b.external_ip()
        b.intel("domain", domain, 0)
        b.intel("ipv4", ip, b.rng.randint(3, 6))  # reputation from unrelated tenants
        record = {"source": "proxy", "severity": "informational", "title": "Web request",
                  "source_ip": b.internal_ip(), "destination_ip": ip, "destination_port": 443,
                  "description": f"GET https://{domain}/"}  # fmt: skip
    elif family == "dns_lookup":
        record = {"source": "sysmon", "severity": "informational", "title": "DNS query",
                  "process_name": "chrome.exe", "domain": b.domain("test")}  # fmt: skip
    else:  # pragma: no cover - families are fixed above
        raise ValueError(family)
    b.add(
        {"when": when, "host": host, "user": user, **record}, {"family": family, "malicious": False}
    )


_MALFORMED = (
    {"source": "edr", "severity": "high", "title": "Missing timestamp"},
    {"timestamp": "yesterday", "source": "edr", "severity": "high", "title": "Bad timestamp"},
    {"timestamp": "2026-11-03T10:00:00Z", "source": "edr", "severity": 4,
     "title": "Numeric severity"},
    {"timestamp": "2026-11-03T10:00:00Z", "source": "edr", "severity": "high"},
    {"timestamp": "2026-11-03T10:00:00Z", "source": "edr", "severity": "high", "title": "Bad IP",
     "source_ip": "999.10.10.10"},
)  # fmt: skip


def generate(seed: int = 42, scale: int = 1) -> Dataset:
    """Build the dataset. ``scale`` multiplies every family's count."""
    if scale < 1:
        raise ValueError("scale must be at least 1")
    b = _Builder(seed)
    generators = {
        "phishing_chain": _phishing_chain,
        "office_powershell": _office_powershell,
        "credential_dump": _credential_dump,
        "malicious_file": _malicious_file,
        "evasive_powershell": _evasive_powershell,
    }
    for family, count in MALICIOUS_FAMILIES.items():
        for n in range(1, count * scale + 1):
            generators[family](b, n)
    for family, count in BENIGN_FAMILIES.items():
        for _ in range(count * scale):
            _benign(b, family)

    for n in range(MALFORMED_RECORDS * scale):
        b.counter += 1
        source_id = f"EVAL-{b.counter:05d}"
        b.records.append({"id": source_id, **_MALFORMED[n % len(_MALFORMED)]})
        b.labels[source_id] = AlertLabel(
            source_id=source_id, family="malformed", malicious=False, valid=False
        )

    valid = [r for r in b.records if b.labels[r["id"]].valid]
    duplicated = [dict(r) for r in b.rng.sample(valid, DUPLICATE_RECORDS * scale)]
    records = b.records + duplicated
    b.rng.shuffle(records)
    lines = [json.dumps(r, sort_keys=True) for r in records]
    for n in range(BROKEN_JSON_LINES * scale):
        position = b.rng.randint(0, len(lines))
        lines.insert(position, f'{{"id": "BROKEN-{n:03d}", "title": "unterminated')

    families = {**MALICIOUS_FAMILIES, **BENIGN_FAMILIES}
    return Dataset(
        meta=DatasetMeta(
            seed=seed,
            scale=scale,
            families={k: v * scale for k, v in families.items()},
            alert_records=len(b.records),
            malformed_records=MALFORMED_RECORDS * scale,
            broken_json_lines=BROKEN_JSON_LINES * scale,
            duplicate_records=DUPLICATE_RECORDS * scale,
        ),
        lines=lines,
        labels=b.labels,
        duplicates=sorted(r["id"] for r in duplicated),
        threat_intel=sorted(b.threat_intel.values(), key=lambda r: (r["type"], r["value"])),
    )


def write(dataset: Dataset, directory: Path) -> dict[str, Path]:
    """Write alerts.jsonl, labels.json and threat_intel.json to ``directory``."""
    directory.mkdir(parents=True, exist_ok=True)
    paths = {
        "alerts": directory / "alerts.jsonl",
        "labels": directory / "labels.json",
        "threat_intel": directory / "threat_intel.json",
    }
    paths["alerts"].write_text("\n".join(dataset.lines) + "\n", encoding="utf-8", newline="\n")
    labels = {
        "meta": dataset.meta.model_dump(mode="json"),
        "duplicates": dataset.duplicates,
        "labels": [label.model_dump(mode="json") for label in dataset.labels.values()],
    }
    paths["labels"].write_text(
        json.dumps(labels, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    intel = {
        "_comment": "SYNTHETIC threat intelligence generated for the evaluation dataset.",
        "records": dataset.threat_intel,
    }
    paths["threat_intel"].write_text(
        json.dumps(intel, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    return paths
