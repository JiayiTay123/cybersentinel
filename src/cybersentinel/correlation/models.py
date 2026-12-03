"""Correlation results: why alerts are linked, and how strongly.

Vocabulary used throughout CyberSentinel:

* A **link** connects two alerts and lists every **reason** found.
* A link is **confirmed** when at least one reason is a *specific, verifiable
  shared fact*: the same file hash, the same external domain or IP, identical
  event content, or a parent/child process relationship on the same host.
* A link is **potential** when the only reasons are *contextual*: the same
  host, the same user or the same internal IP within the time window. Busy
  hosts and users produce many unrelated alerts, so these links are leads.
* Alerts with no link to any other alert are **unrelated**.

"Confirmed" describes the *relationship*, not the verdict: two alerts sharing
a file hash are certainly related, but whether that activity is malicious,
or part of one incident, remains the analyst's judgement.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_serializer


class LinkStrength(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"


class ReasonKind(StrEnum):
    DUPLICATE = "duplicate"  # identical original event content
    SHARED_INDICATOR = "shared_indicator"
    PROCESS_LINEAGE = "process_lineage"  # A's process is B's parent, same host
    SHARED_HOST = "shared_host"
    SHARED_USER = "shared_user"


class LinkReason(BaseModel):
    model_config = ConfigDict(frozen=True)

    kind: ReasonKind
    strength: LinkStrength
    value: str  # the shared entity, e.g. "ws-031" or "md5:44d8..."
    detail: str  # human-readable explanation


class AlertLink(BaseModel):
    """A relationship between two alerts (``earlier`` precedes or equals ``later``)."""

    model_config = ConfigDict(frozen=True)

    earlier: uuid.UUID
    later: uuid.UUID
    strength: LinkStrength
    reasons: tuple[LinkReason, ...]
    time_gap_seconds: float
    notes: tuple[str, ...] = ()  # caveats, e.g. assumed timezones


class TimelineEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    alert_id: uuid.UUID
    timestamp: datetime
    title: str
    source: str
    host: str | None
    user: str | None
    process_name: str | None


class CorrelationGroup(BaseModel):
    """Alerts connected (directly or through other alerts) by links."""

    group_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    strength: LinkStrength  # confirmed only if confirmed links alone connect every member
    summary: str
    alert_ids: list[uuid.UUID]  # in time order
    first_seen: datetime
    last_seen: datetime
    hosts: list[str]
    users: list[str]
    shared_indicators: list[str]
    timeline: list[TimelineEntry]
    links: list[AlertLink]


class CorrelationSettings(BaseModel):
    """Parameters recorded with every result so it can be reproduced."""

    model_config = ConfigDict(frozen=True)

    window: timedelta = timedelta(hours=1)
    group_potential_links: bool = True
    ignored_users: frozenset[str] = frozenset(
        {"system", "local service", "network service", "nt authority\\system", "-", "n/a"}
    )
    ignored_hosts: frozenset[str] = frozenset({"localhost", "-", "n/a", "unknown"})
    ignored_indicators: frozenset[str] = frozenset()  # e.g. "domain:windowsupdate.com"

    @field_serializer("ignored_users", "ignored_hosts", "ignored_indicators")
    def _sorted(self, values: frozenset[str]) -> list[str]:
        # Sets have no stable order; sorting keeps reports reproducible.
        return sorted(values)


class CorrelationResult(BaseModel):
    settings: CorrelationSettings
    alerts_considered: int
    groups: list[CorrelationGroup]
    unrelated_alert_ids: list[uuid.UUID]
    links: list[AlertLink]
