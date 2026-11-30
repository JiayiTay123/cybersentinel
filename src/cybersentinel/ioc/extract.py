"""Find indicators in alerts and link each one to the alert it came from.

Extraction is a two-step process:

1. **Candidate search** with deliberately permissive regular expressions.
2. **Validation** of every candidate by ``cybersentinel.ioc.validate``.

Splitting the steps keeps the regexes simple and puts the real decisions in
testable functions that explain *why* a candidate was rejected.

Two kinds of alert field are handled differently:

* **Structured fields** (``source_ip``, ``destination_ip``, ``domain``,
  ``file_hash``) already claim a type, so the value is validated as that type.
* **Free-text fields** (``title``, ``description``, ``command_line``) are
  refanged and then searched for every indicator type.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from ipaddress import IPv4Address

from cybersentinel.ingestion.models import Alert
from cybersentinel.ioc.models import (
    ExtractionResult,
    Indicator,
    IndicatorSummary,
    Observation,
    RejectedCandidate,
)
from cybersentinel.ioc.refang import refang
from cybersentinel.ioc.validate import (
    InvalidIndicator,
    validate_domain,
    validate_hash,
    validate_ipv4,
)

TEXT_FIELDS: tuple[str, ...] = ("title", "description", "command_line")

# Four dotted groups of 1-3 digits, not part of a longer dotted-number run
# (so the version string "10.0.19041.1" and "1.2.3.4.5" are not matched).
_IPV4_CANDIDATE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")

# Dot-separated labels ending in a label that starts with a letter. Not
# preceded by a word character, dot or hyphen so we start at a token boundary.
_DOMAIN_CANDIDATE = re.compile(
    r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?(?![\w-])",
    re.IGNORECASE,
)

# A run of 32-64 hex characters that is not part of a longer alphanumeric
# token (e.g. inside base64). Exact lengths are checked by validate_hash().
_HASH_CANDIDATE = re.compile(r"(?<![0-9a-z])[0-9a-f]{32,64}(?![0-9a-z])", re.IGNORECASE)

_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], Callable[[str], Indicator]], ...] = (
    (_IPV4_CANDIDATE, validate_ipv4),
    (_DOMAIN_CANDIDATE, validate_domain),
    (_HASH_CANDIDATE, validate_hash),
)


class _AlertCollector:
    """Accumulates observations and rejections for one alert, de-duplicated."""

    def __init__(self, alert: Alert) -> None:
        self.alert = alert
        self._found: dict[Indicator, tuple[list[str], bool]] = {}
        self._rejected: dict[tuple[str, str], str] = {}

    def add(self, indicator: Indicator, field: str, defanged: bool) -> None:
        fields, was_defanged = self._found.get(indicator, ([], False))
        if field not in fields:
            fields.append(field)
        self._found[indicator] = (fields, was_defanged or defanged)

    def reject(self, field: str, candidate: str, reason: str) -> None:
        self._rejected.setdefault((field, candidate), reason)

    def try_add(
        self,
        validator: Callable[[str], Indicator],
        candidate: str,
        field: str,
        defanged: bool,
    ) -> None:
        try:
            indicator = validator(candidate)
        except InvalidIndicator as exc:
            self.reject(field, candidate, str(exc))
        else:
            self.add(indicator, field, defanged)

    def observations(self) -> list[Observation]:
        return [
            Observation(
                indicator=indicator,
                alert_id=self.alert.alert_id,
                observed_at=self.alert.timestamp,
                fields=tuple(fields),
                defanged=defanged,
            )
            for indicator, (fields, defanged) in self._found.items()
        ]

    def rejections(self) -> list[RejectedCandidate]:
        return [
            RejectedCandidate(
                alert_id=self.alert.alert_id, field=field, candidate=candidate, reason=reason
            )
            for (field, candidate), reason in self._rejected.items()
        ]


def _scan_text(collector: _AlertCollector, field: str, text: str) -> None:
    refanged, changed = refang(text)
    original_lower, refanged_lower = text.lower(), refanged.lower()
    for pattern, validator in _TEXT_PATTERNS:
        for match in pattern.finditer(refanged):
            candidate = match.group(0)
            # If refanging created extra occurrences of this value, at least
            # one occurrence in the source text was written defanged.
            needle = candidate.lower()
            defanged = changed and refanged_lower.count(needle) > original_lower.count(needle)
            collector.try_add(validator, candidate, field, defanged)


def _scan_structured(collector: _AlertCollector) -> None:
    alert = collector.alert
    for field in ("source_ip", "destination_ip"):
        address = getattr(alert, field)
        if address is None:
            continue
        if isinstance(address, IPv4Address):
            collector.try_add(validate_ipv4, str(address), field, defanged=False)
        else:
            collector.reject(field, str(address), "IPv6 indicators are not supported yet")

    if alert.domain is not None:
        value, defanged = refang(alert.domain)
        # strict=False: the field explicitly says this is a domain.
        collector.try_add(lambda v: validate_domain(v, strict=False), value, "domain", defanged)

    if alert.file_hash is not None:
        # Sysmon writes "MD5=...,SHA256=..." so search the field rather than
        # treating the whole value as one hash.
        matches = _HASH_CANDIDATE.findall(alert.file_hash)
        if not matches:
            collector.reject("file_hash", alert.file_hash, "no MD5, SHA-1 or SHA-256 value found")
        for candidate in matches:
            collector.try_add(validate_hash, candidate, "file_hash", defanged=False)


def extract_from_alert(alert: Alert) -> tuple[list[Observation], list[RejectedCandidate]]:
    """Extract, validate and de-duplicate the indicators in one alert."""
    collector = _AlertCollector(alert)
    _scan_structured(collector)
    for field in TEXT_FIELDS:
        text = getattr(alert, field)
        if text:
            _scan_text(collector, field, text)
    return collector.observations(), collector.rejections()


def summarise(observations: Iterable[Observation]) -> list[IndicatorSummary]:
    """Aggregate observations per indicator across alerts.

    ``first_observed``/``last_observed`` use the alerts' own timestamps (when
    the activity happened), not the time CyberSentinel processed them.
    """
    summaries: dict[Indicator, IndicatorSummary] = {}
    for obs in observations:
        summary = summaries.get(obs.indicator)
        if summary is None:
            summaries[obs.indicator] = IndicatorSummary(
                indicator=obs.indicator,
                alert_ids=[obs.alert_id],
                first_observed=obs.observed_at,
                last_observed=obs.observed_at,
                fields=list(obs.fields),
                defanged=obs.defanged,
            )
            continue
        if obs.alert_id not in summary.alert_ids:
            summary.alert_ids.append(obs.alert_id)
        summary.first_observed = min(summary.first_observed, obs.observed_at)
        summary.last_observed = max(summary.last_observed, obs.observed_at)
        summary.fields.extend(f for f in obs.fields if f not in summary.fields)
        summary.defanged = summary.defanged or obs.defanged
    return sorted(
        summaries.values(),
        key=lambda s: (-len(s.alert_ids), s.indicator.type.value, s.indicator.value),
    )


def extract_from_alerts(alerts: Iterable[Alert]) -> ExtractionResult:
    """Run extraction over many alerts and aggregate the results."""
    observations: list[Observation] = []
    rejected: list[RejectedCandidate] = []
    for alert in alerts:
        found, declined = extract_from_alert(alert)
        observations.extend(found)
        rejected.extend(declined)
    return ExtractionResult(
        indicators=summarise(observations), observations=observations, rejected=rejected
    )
