"""Indicator of compromise (IOC) data structures."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class IndicatorType(StrEnum):
    IPV4 = "ipv4"
    DOMAIN = "domain"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


class IPScope(StrEnum):
    """Where an IPv4 address lives. Only ``global`` addresses are meaningful to
    look up in public threat intelligence; the others still matter for
    correlation (e.g. two alerts involving the same internal host)."""

    GLOBAL = "global"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link_local"
    MULTICAST = "multicast"
    DOCUMENTATION = "documentation"
    RESERVED = "reserved"


class Indicator(BaseModel):
    """A validated indicator value. Equal values compare equal."""

    model_config = ConfigDict(frozen=True)

    type: IndicatorType
    value: str
    ip_scope: IPScope | None = None


class Observation(BaseModel):
    """One indicator seen in one alert, with where and how it was found."""

    model_config = ConfigDict(frozen=True)

    indicator: Indicator
    alert_id: uuid.UUID
    observed_at: datetime  # the alert's timestamp
    fields: tuple[str, ...]  # alert fields the indicator appeared in
    defanged: bool  # True if any occurrence was written in defanged form


class RejectedCandidate(BaseModel):
    """Text that looked like an indicator but failed validation, and why.

    Kept so analysts can see what was *not* extracted, not only what was.
    """

    model_config = ConfigDict(frozen=True)

    alert_id: uuid.UUID
    field: str
    candidate: str
    reason: str


class IndicatorSummary(BaseModel):
    """An indicator aggregated across every alert it appeared in."""

    indicator: Indicator
    alert_ids: list[uuid.UUID]
    first_observed: datetime
    last_observed: datetime
    fields: list[str]
    defanged: bool


class ExtractionResult(BaseModel):
    """Everything IOC extraction found (and declined) for a set of alerts."""

    indicators: list[IndicatorSummary]
    observations: list[Observation]
    rejected: list[RejectedCandidate]
