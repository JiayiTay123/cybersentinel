"""Convert one raw alert record (a JSON object) into a validated ``Alert``.

Normalisation does three things:

1. **Field mapping** — source-specific names such as ``hostname`` or
   ``ComputerName`` are mapped onto the canonical schema via ``FIELD_ALIASES``.
2. **Timestamp normalisation** — ISO 8601 strings and Unix epochs are converted
   to timezone-aware UTC datetimes. Any assumption made (e.g. "no timezone, so
   treated as UTC") is recorded in ``Alert.ingestion_notes``.
3. **Validation** — the mapped values are validated by the Pydantic ``Alert``
   model. Problems are reported as ``FieldIssue`` objects, never as raw
   exceptions.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import ValidationError

from cybersentinel.ingestion.errors import AlertValidationError, FieldIssue
from cybersentinel.ingestion.models import Alert

# Canonical field -> accepted input names, in priority order. Matching is
# case-insensitive. Windows "EventID" is intentionally NOT an alias for
# source_alert_id: it identifies an event *type* (e.g. 4688), not one event.
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "source_alert_id": ("source_alert_id", "alert_id", "id"),
    "timestamp": ("timestamp", "@timestamp", "event_time", "time", "utctime"),
    "source": ("source", "log_source", "product"),
    "severity": ("severity", "severity_label", "level"),
    "title": ("title", "rule_name", "alert_name", "name"),
    "description": ("description", "message", "details"),
    "host": ("host", "hostname", "computer_name", "computername", "computer", "device_name"),
    "user": ("user", "username", "user_name", "account_name"),
    "process_name": ("process_name", "process", "image"),
    "process_id": ("process_id", "pid", "processid"),
    "parent_process_name": ("parent_process_name", "parent_process", "parentimage"),
    "command_line": ("command_line", "commandline", "cmdline"),
    "source_ip": ("source_ip", "src_ip", "sourceip"),
    "destination_ip": ("destination_ip", "dest_ip", "dst_ip", "destinationip"),
    "destination_port": ("destination_port", "dest_port", "dst_port", "destinationport"),
    "domain": ("domain", "dest_domain", "queryname", "query"),
    "file_hash": ("file_hash", "hash", "sha256", "sha1", "md5"),
    "tags": ("tags", "labels"),
}

# Epoch values above this are interpreted as milliseconds. 1e11 seconds is
# roughly the year 5138, so no realistic seconds value is misread.
_EPOCH_MILLIS_THRESHOLD = 100_000_000_000


def fingerprint_record(record: dict[str, Any]) -> str:
    """Return a SHA-256 over a canonical JSON encoding of ``record``.

    Key order and whitespace do not affect the result, so the same event
    exported twice by different tools produces the same fingerprint.
    """
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _map_fields(record: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    lowered: dict[str, str] = {}
    for key in record:
        lowered.setdefault(key.lower(), key)

    mapped: dict[str, Any] = {}
    notes: list[str] = []
    for canonical, aliases in FIELD_ALIASES.items():
        present = [lowered[a] for a in aliases if a in lowered]
        if not present:
            continue
        chosen = present[0]
        mapped[canonical] = record[chosen]
        # Plain renames are not noted (the original record is kept in
        # ``raw``); only ambiguity that affects the evidence is.
        for other in present[1:]:
            if record[other] != record[chosen]:
                notes.append(
                    f"{canonical}: used '{chosen}'; field '{other}' also present "
                    "with a different value"
                )
    return mapped, notes


def _parse_timestamp(value: Any, notes: list[str]) -> datetime:
    """Parse an ISO 8601 string or Unix epoch into an aware UTC datetime."""
    if isinstance(value, bool):
        raise ValueError("timestamp must be an ISO 8601 string or a Unix epoch number")
    if isinstance(value, int | float):
        seconds = float(value)
        if seconds > _EPOCH_MILLIS_THRESHOLD:
            seconds /= 1000
            notes.append("timestamp interpreted as Unix epoch milliseconds")
        else:
            notes.append("timestamp interpreted as Unix epoch seconds")
        try:
            return datetime.fromtimestamp(seconds, tz=UTC)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError("timestamp epoch value is out of range") from exc
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError as exc:
            raise ValueError("timestamp is not a valid ISO 8601 date-time") from exc
        if parsed.tzinfo is None:
            notes.append("timestamp had no timezone; assumed UTC")
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    raise ValueError("timestamp must be an ISO 8601 string or a Unix epoch number")


def normalise_alert(
    record: Any,
    *,
    default_source: str | None = None,
    now: datetime | None = None,
    future_tolerance: timedelta = timedelta(minutes=5),
) -> Alert:
    """Validate and normalise one raw alert record.

    Args:
        record: The decoded JSON object for one alert.
        default_source: Used when the record has no ``source`` field
            (e.g. the CLI ``--source`` option).
        now: Reference time for the future-timestamp check (injectable for tests).
        future_tolerance: How far ahead of ``now`` a timestamp may be.

    Raises:
        AlertValidationError: with one ``FieldIssue`` per problem found.
    """
    if not isinstance(record, dict):
        raise AlertValidationError([FieldIssue("(record)", "alert must be a JSON object")])

    mapped, notes = _map_fields(record)
    issues: list[FieldIssue] = []

    if "source" not in mapped and default_source:
        mapped["source"] = default_source
        notes.append("source not present in record; used default source")

    if "timestamp" in mapped:
        try:
            ts = _parse_timestamp(mapped["timestamp"], notes)
        except ValueError as exc:
            issues.append(FieldIssue("timestamp", str(exc)))
            del mapped["timestamp"]
        else:
            reference = now or datetime.now(UTC)
            if ts > reference + future_tolerance:
                issues.append(
                    FieldIssue("timestamp", "timestamp is in the future beyond allowed clock skew")
                )
                del mapped["timestamp"]
            else:
                mapped["timestamp"] = ts

    try:
        alert = Alert(
            **mapped,
            raw=record,
            fingerprint=fingerprint_record(record),
            ingestion_notes=tuple(notes),
        )
    except ValidationError as exc:
        for err in exc.errors(include_input=False, include_url=False):
            # Report the top-level field name; nested locations from
            # Pydantic's internal validators are not useful to an analyst.
            field = str(err["loc"][0]) if err["loc"] else "(record)"
            # Skip the duplicate "missing" error for a timestamp we already
            # rejected above with a more specific message.
            if field == "timestamp" and any(i.field == "timestamp" for i in issues):
                continue
            message = str(err["msg"]).removeprefix("Value error, ")
            issues.append(FieldIssue(field, message))

    if issues:
        raise AlertValidationError(issues)
    return alert
