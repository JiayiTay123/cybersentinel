"""Explainable correlation of alerts.

Algorithm:

1. Sort alerts by timestamp.
2. Compare each alert with the following alerts until the time gap exceeds
   the window. Sorting means the comparison stops early, so the cost is
   roughly *alerts x alerts-per-window* rather than all pairs.
3. For each pair within the window, collect every reason that links them.
   Time proximity alone never creates a link: on a busy network, many
   unrelated alerts happen within any hour.
4. Group linked alerts into connected components (union-find), and label a
   group *confirmed* only if its confirmed links alone connect every member.
"""

from __future__ import annotations

import re
import uuid
from collections import defaultdict
from collections.abc import Iterable, Sequence

from cybersentinel.correlation.models import (
    AlertLink,
    CorrelationGroup,
    CorrelationResult,
    CorrelationSettings,
    LinkReason,
    LinkStrength,
    ReasonKind,
    TimelineEntry,
)
from cybersentinel.ingestion.models import Alert
from cybersentinel.ioc.models import IndicatorType, IPScope, Observation

# IP scopes that identify something outside the organisation. Documentation
# ranges appear only in synthetic data, where they stand in for internet hosts.
_EXTERNAL_SCOPES = frozenset({IPScope.GLOBAL, IPScope.DOCUMENTATION})
_ASSUMED_TZ_NOTE = "timestamp had no timezone; assumed UTC"


def normalise_user(user: str) -> str:
    """Reduce ``CORP\\alice``, ``alice@corp.example`` and ``Alice`` to ``alice``.

    This lets alerts from different sources match, at the cost of treating
    same-named accounts in different domains as one (a documented limitation;
    such links are only ever *potential*).
    """
    name = user.strip().casefold()
    name = name.rsplit("\\", 1)[-1]
    return name.split("@", 1)[0]


def normalise_host(host: str) -> str:
    """Compare hosts by short name: ``WS-031.corp.example`` -> ``ws-031``."""
    return host.strip().casefold().split(".", 1)[0]


def _basename(path: str) -> str:
    return re.split(r"[\\/]", path.strip())[-1].casefold()


def _format_gap(seconds: float) -> str:
    minutes, secs = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


class Correlator:
    def __init__(self, settings: CorrelationSettings | None = None) -> None:
        self.settings = settings or CorrelationSettings()
        if self.settings.window.total_seconds() < 0:
            raise ValueError("correlation window must not be negative")

    # -- pairwise reasons ----------------------------------------------------

    def _host(self, alert: Alert) -> str | None:
        if not alert.host:
            return None
        host = normalise_host(alert.host)
        return None if host in self.settings.ignored_hosts else host

    def _user(self, alert: Alert) -> str | None:
        if not alert.user:
            return None
        full = alert.user.strip().casefold()
        user = normalise_user(alert.user)
        ignored = self.settings.ignored_users
        return None if (full in ignored or user in ignored) else user

    def _indicator_reasons(
        self, a: Alert, b: Alert, indicators: dict[uuid.UUID, dict[str, Observation]]
    ) -> list[LinkReason]:
        reasons = []
        shared = indicators.get(a.alert_id, {}).keys() & indicators.get(b.alert_id, {}).keys()
        for key in sorted(shared):
            if key in self.settings.ignored_indicators:
                continue
            indicator = indicators[a.alert_id][key].indicator
            internal = (
                indicator.type is IndicatorType.IPV4 and indicator.ip_scope not in _EXTERNAL_SCOPES
            )
            if internal:
                reasons.append(
                    LinkReason(
                        kind=ReasonKind.SHARED_INDICATOR,
                        strength=LinkStrength.POTENTIAL,
                        value=key,
                        detail=f"both involve internal address {indicator.value}, which may be "
                        "reassigned (DHCP) or shared",
                    )
                )
            else:
                reasons.append(
                    LinkReason(
                        kind=ReasonKind.SHARED_INDICATOR,
                        strength=LinkStrength.CONFIRMED,
                        value=key,
                        detail=f"both contain {indicator.type.value} {indicator.value}",
                    )
                )
        return reasons

    def _lineage_reason(self, earlier: Alert, later: Alert, host: str) -> LinkReason | None:
        if not (earlier.process_name and later.parent_process_name):
            return None
        if _basename(earlier.process_name) != _basename(later.parent_process_name):
            return None
        child = _basename(later.process_name) if later.process_name else "a child process"
        return LinkReason(
            kind=ReasonKind.PROCESS_LINEAGE,
            strength=LinkStrength.CONFIRMED,
            value=f"{_basename(earlier.process_name)} -> {child}",
            detail=f"on host {host}, the later alert's parent process "
            f"({_basename(later.parent_process_name)}) matches the earlier alert's process; "
            "names only, process IDs are not compared",
        )

    def link(
        self,
        earlier: Alert,
        later: Alert,
        indicators: dict[uuid.UUID, dict[str, Observation]],
    ) -> AlertLink | None:
        """Return the link between two alerts, or ``None`` if they are unrelated."""
        gap = (later.timestamp - earlier.timestamp).total_seconds()
        if abs(gap) > self.settings.window.total_seconds():
            return None

        reasons: list[LinkReason] = []
        if earlier.fingerprint == later.fingerprint:
            reasons.append(
                LinkReason(
                    kind=ReasonKind.DUPLICATE,
                    strength=LinkStrength.CONFIRMED,
                    value=earlier.fingerprint[:16],
                    detail="identical original event content (same SHA-256 fingerprint); "
                    "likely the same event reported twice",
                )
            )
        reasons.extend(self._indicator_reasons(earlier, later, indicators))

        host_a, host_b = self._host(earlier), self._host(later)
        if host_a and host_a == host_b:
            reasons.append(
                LinkReason(
                    kind=ReasonKind.SHARED_HOST,
                    strength=LinkStrength.POTENTIAL,
                    value=host_a,
                    detail=f"both on host {host_a}",
                )
            )
            lineage = self._lineage_reason(earlier, later, host_a)
            if lineage:
                reasons.append(lineage)

        user_a, user_b = self._user(earlier), self._user(later)
        if user_a and user_a == user_b:
            reasons.append(
                LinkReason(
                    kind=ReasonKind.SHARED_USER,
                    strength=LinkStrength.POTENTIAL,
                    value=user_a,
                    detail=f"both involve user {user_a}",
                )
            )

        if not reasons:
            return None

        notes = []
        for alert in (earlier, later):
            if _ASSUMED_TZ_NOTE in alert.ingestion_notes:
                notes.append(
                    f"alert {alert.alert_id} had no timezone (assumed UTC); "
                    "the time gap may be wrong by hours"
                )
        strength = (
            LinkStrength.CONFIRMED
            if any(r.strength is LinkStrength.CONFIRMED for r in reasons)
            else LinkStrength.POTENTIAL
        )
        return AlertLink(
            earlier=earlier.alert_id,
            later=later.alert_id,
            strength=strength,
            reasons=tuple(reasons),
            time_gap_seconds=gap,
            notes=tuple(notes),
        )

    # -- whole-set correlation -----------------------------------------------

    def correlate(
        self, alerts: Sequence[Alert], observations: Iterable[Observation] = ()
    ) -> CorrelationResult:
        ordered = sorted(alerts, key=lambda a: (a.timestamp, str(a.alert_id)))
        indicators: dict[uuid.UUID, dict[str, Observation]] = defaultdict(dict)
        for obs in observations:
            key = f"{obs.indicator.type.value}:{obs.indicator.value}"
            indicators[obs.alert_id][key] = obs

        window = self.settings.window.total_seconds()
        links: list[AlertLink] = []
        for i, earlier in enumerate(ordered):
            for later in ordered[i + 1 :]:
                if (later.timestamp - earlier.timestamp).total_seconds() > window:
                    break  # sorted: every later alert is further away
                link = self.link(earlier, later, indicators)
                if link:
                    links.append(link)

        groups = self._group(ordered, links)
        grouped = {alert_id for g in groups for alert_id in g.alert_ids}
        return CorrelationResult(
            settings=self.settings,
            alerts_considered=len(ordered),
            groups=groups,
            unrelated_alert_ids=[a.alert_id for a in ordered if a.alert_id not in grouped],
            links=links,
        )

    def _group(self, ordered: list[Alert], links: list[AlertLink]) -> list[CorrelationGroup]:
        usable = [
            link
            for link in links
            if self.settings.group_potential_links or link.strength is LinkStrength.CONFIRMED
        ]
        components = _components([a.alert_id for a in ordered], usable)
        by_id = {a.alert_id: a for a in ordered}
        groups = []
        for members in components:
            if len(members) < 2:
                continue
            member_set = set(members)
            group_links = [link for link in usable if link.earlier in member_set]
            confirmed = [link for link in group_links if link.strength is LinkStrength.CONFIRMED]
            fully_confirmed = len(_components(members, confirmed)) == 1
            groups.append(self._build_group(members, by_id, group_links, fully_confirmed))
        groups.sort(key=lambda g: g.first_seen)
        return groups

    @staticmethod
    def _build_group(
        members: list[uuid.UUID],
        by_id: dict[uuid.UUID, Alert],
        links: list[AlertLink],
        fully_confirmed: bool,
    ) -> CorrelationGroup:
        alerts = sorted((by_id[m] for m in members), key=lambda a: a.timestamp)
        hosts = sorted({normalise_host(a.host) for a in alerts if a.host})
        users = sorted({normalise_user(a.user) for a in alerts if a.user})
        shared = sorted(
            {
                r.value
                for link in links
                for r in link.reasons
                if r.kind is ReasonKind.SHARED_INDICATOR
            }
        )
        first, last = alerts[0].timestamp, alerts[-1].timestamp
        strength = LinkStrength.CONFIRMED if fully_confirmed else LinkStrength.POTENTIAL
        scope = []
        if hosts:
            scope.append(f"host(s) {', '.join(hosts)}")
        if users:
            scope.append(f"user(s) {', '.join(users)}")
        summary = (
            f"{len(alerts)} alerts over {_format_gap((last - first).total_seconds())}"
            + (f" involving {' and '.join(scope)}" if scope else "")
            + (f"; shared indicators: {', '.join(shared)}" if shared else "")
        )
        return CorrelationGroup(
            strength=strength,
            summary=summary,
            alert_ids=[a.alert_id for a in alerts],
            first_seen=first,
            last_seen=last,
            hosts=hosts,
            users=users,
            shared_indicators=shared,
            timeline=[
                TimelineEntry(
                    alert_id=a.alert_id,
                    timestamp=a.timestamp,
                    title=a.title,
                    source=a.source,
                    host=a.host,
                    user=a.user,
                    process_name=a.process_name,
                )
                for a in alerts
            ],
            links=links,
        )


def _components(nodes: list[uuid.UUID], links: Iterable[AlertLink]) -> list[list[uuid.UUID]]:
    """Connected components via union-find, preserving the input node order."""
    parent = {node: node for node in nodes}

    def find(node: uuid.UUID) -> uuid.UUID:
        while parent[node] != node:
            parent[node] = parent[parent[node]]  # path halving
            node = parent[node]
        return node

    for link in links:
        if link.earlier in parent and link.later in parent:
            parent[find(link.earlier)] = find(link.later)

    components: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    for node in nodes:
        components[find(node)].append(node)
    return list(components.values())
