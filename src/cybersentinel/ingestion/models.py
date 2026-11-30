"""Normalised security alert schema.

``Alert`` is the single internal representation every alert source is converted
into. Downstream modules (IOC extraction, detection, correlation, reporting)
only ever see this model, never source-specific field names.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_TITLE_LENGTH = 512
MAX_DESCRIPTION_LENGTH = 10_000
MAX_COMMAND_LINE_LENGTH = 32_768
MAX_SHORT_FIELD_LENGTH = 1_024


class Severity(StrEnum):
    """Analyst-facing alert severity.

    This is the severity *reported by the alert source*, not a CyberSentinel
    verdict. Detection confidence is tracked separately in later milestones.
    """

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Common spellings seen across SIEM/EDR products. Numeric severities are
# deliberately absent: vendors disagree on whether 1 is "low" or "critical".
SEVERITY_ALIASES: dict[str, Severity] = {
    "info": Severity.INFORMATIONAL,
    "information": Severity.INFORMATIONAL,
    "informational": Severity.INFORMATIONAL,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "med": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
}


def _blank_to_none(value: Any) -> Any:
    if isinstance(value, str) and value.strip() == "":
        return None
    return value


class Alert(BaseModel):
    """A validated, normalised security alert."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    alert_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    source_alert_id: str | None = Field(default=None, max_length=MAX_SHORT_FIELD_LENGTH)
    timestamp: datetime
    source: str = Field(min_length=1, max_length=128)
    severity: Severity
    title: str = Field(min_length=1, max_length=MAX_TITLE_LENGTH)
    description: str | None = Field(default=None, max_length=MAX_DESCRIPTION_LENGTH)

    host: str | None = Field(default=None, max_length=255)
    user: str | None = Field(default=None, max_length=MAX_SHORT_FIELD_LENGTH)

    process_name: str | None = Field(default=None, max_length=MAX_SHORT_FIELD_LENGTH)
    process_id: int | None = Field(default=None, ge=0)
    parent_process_name: str | None = Field(default=None, max_length=MAX_SHORT_FIELD_LENGTH)
    command_line: str | None = Field(default=None, max_length=MAX_COMMAND_LINE_LENGTH)

    source_ip: IPv4Address | IPv6Address | None = None
    destination_ip: IPv4Address | IPv6Address | None = None
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    # Domain and hash values are validated properly by the IOC module; here we
    # only keep them as evidence strings.
    domain: str | None = Field(default=None, max_length=253)
    file_hash: str | None = Field(default=None, max_length=128)

    tags: tuple[str, ...] = ()

    raw: dict[str, Any]
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    ingestion_notes: tuple[str, ...] = ()

    @field_validator(
        "source_alert_id",
        "description",
        "host",
        "user",
        "process_name",
        "parent_process_name",
        "command_line",
        "domain",
        "file_hash",
        "source_ip",
        "destination_ip",
        mode="before",
    )
    @classmethod
    def _empty_optional_is_missing(cls, value: Any) -> Any:
        return _blank_to_none(value)

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def _parse_ip(cls, value: Any) -> Any:
        # Use the standard library parser rather than a regex: it rejects
        # out-of-range octets and handles IPv6 compression correctly.
        if value is None or isinstance(value, IPv4Address | IPv6Address):
            return value
        if not isinstance(value, str):
            raise ValueError("IP address must be a string")
        try:
            return ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError("not a valid IPv4 or IPv6 address") from exc

    @field_validator("source_alert_id", mode="before")
    @classmethod
    def _id_as_string(cls, value: Any) -> Any:
        # Source IDs are identifiers, not quantities: keep 1234 as "1234".
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        return value

    @field_validator("source", "host", "domain", "file_hash")
    @classmethod
    def _lowercase(cls, value: str | None) -> str | None:
        return value.lower() if value is not None else None

    @field_validator("severity", mode="before")
    @classmethod
    def _parse_severity(cls, value: Any) -> Severity:
        if not isinstance(value, str):
            raise ValueError(
                "severity must be a text label (informational, low, medium, high, critical)"
            )
        key = value.strip().lower()
        if key not in SEVERITY_ALIASES:
            allowed = ", ".join(s.value for s in Severity)
            raise ValueError(f"unknown severity label; expected one of: {allowed}")
        return SEVERITY_ALIASES[key]

    @field_validator("timestamp", "ingested_at")
    @classmethod
    def _require_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return value.astimezone(UTC)

    @field_validator("tags", mode="before")
    @classmethod
    def _clean_tags(cls, value: Any) -> Any:
        if value is None:
            return ()
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list | tuple):
            raise ValueError("tags must be a list of strings")
        cleaned: list[str] = []
        for tag in value:
            if not isinstance(tag, str):
                raise ValueError("tags must be a list of strings")
            tag = tag.strip()
            if tag and tag not in cleaned:
                cleaned.append(tag)
        return tuple(cleaned)
