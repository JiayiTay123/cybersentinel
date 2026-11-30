"""Read alert files safely and turn them into an ``IngestionResult``.

Supported layouts:

* ``.json`` containing a single alert object,
* ``.json`` containing a list of alert objects,
* ``.json`` containing ``{"alerts": [...]}`` (a common export wrapper),
* ``.jsonl`` / ``.ndjson`` with one alert object per line.

Alert files are untrusted input (attackers control many alert fields), so the
reader enforces a size limit, strict UTF-8, strict JSON (no duplicate keys, no
``NaN``/``Infinity``) and survives pathological nesting. A bad record is
reported individually instead of aborting the whole batch.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from cybersentinel.config import Settings
from cybersentinel.ingestion.errors import AlertValidationError, FieldIssue, InputFileError
from cybersentinel.ingestion.models import Alert
from cybersentinel.ingestion.normalise import normalise_alert

logger = logging.getLogger(__name__)

JSON_LINES_SUFFIXES = frozenset({".jsonl", ".ndjson"})
# Real alert exports are rarely more than a handful of levels deep; anything
# beyond this is far more likely to be malformed or hostile input.
MAX_JSON_DEPTH = 64


class RecordError(BaseModel):
    """A record that could not be ingested, and why."""

    model_config = ConfigDict(frozen=True)

    location: str
    issues: list[FieldIssue]


class DuplicateRecord(BaseModel):
    """A record whose content exactly matches an earlier record in the batch."""

    model_config = ConfigDict(frozen=True)

    location: str
    duplicate_of: str  # alert_id of the first occurrence
    fingerprint: str


class IngestionResult(BaseModel):
    """Outcome of ingesting one file."""

    source_file: str
    # SHA-256 of exactly the bytes that were analysed, so a report can prove
    # which version of the evidence file it describes.
    source_sha256: str = ""
    source_bytes: int = 0
    records_read: int
    alerts: list[Alert]
    errors: list[RecordError]
    duplicates: list[DuplicateRecord]

    @property
    def ok(self) -> bool:
        return not self.errors


# --- strict JSON decoding --------------------------------------------------


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            # Different parsers keep the first or the last duplicate, so an
            # attacker could show one value to the SIEM and another to us.
            raise ValueError("duplicate key in JSON object")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name} is not allowed")


def _nesting_depth(value: Any) -> int:
    """Return the container nesting depth of a decoded JSON value (iteratively)."""
    deepest = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        deepest = max(deepest, depth)
        if deepest > MAX_JSON_DEPTH:
            break
        stack.extend((child, depth + 1) for child in children)
    return deepest


def _strict_loads(text: str) -> Any:
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except RecursionError as exc:
        raise ValueError("JSON is nested too deeply") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON at line {exc.lineno} column {exc.colno}") from exc
    # Whether the parser itself hits a recursion limit depends on the Python
    # version and platform, so enforce an explicit, predictable limit too.
    if _nesting_depth(value) > MAX_JSON_DEPTH:
        raise ValueError(f"JSON is nested too deeply (limit {MAX_JSON_DEPTH} levels)")
    return value


# --- file reading ----------------------------------------------------------


def read_bytes_safely(path: Path, max_bytes: int) -> bytes:
    """Read a regular file, refusing anything over ``max_bytes``."""
    try:
        if not path.is_file():
            raise InputFileError("input path is not a regular file")
        if path.stat().st_size > max_bytes:
            raise InputFileError(f"input file exceeds the {max_bytes}-byte limit")
        with path.open("rb") as handle:
            # Read one byte past the limit to catch files that grew after stat().
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise InputFileError(f"could not read input file ({exc.strerror})") from exc
    if len(data) > max_bytes:
        raise InputFileError(f"input file exceeds the {max_bytes}-byte limit")
    return data


def decode_text(data: bytes) -> str:
    try:
        # utf-8-sig transparently drops the BOM some Windows tools write.
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputFileError("input file is not valid UTF-8") from exc


def read_text_safely(path: Path, max_bytes: int) -> str:
    """Read a regular file as UTF-8 text, refusing anything over ``max_bytes``."""
    return decode_text(read_bytes_safely(path, max_bytes))


def split_records(
    text: str, *, json_lines: bool
) -> tuple[list[tuple[str, Any]], list[RecordError]]:
    """Decode ``text`` into ``(location, record)`` pairs.

    For JSON Lines, a malformed line becomes a ``RecordError`` and the remaining
    lines are still processed. For a regular JSON document, a parse failure
    makes the whole file unusable and raises ``InputFileError``.
    """
    if json_lines:
        records: list[tuple[str, Any]] = []
        errors: list[RecordError] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            location = f"line {line_number}"
            try:
                records.append((location, _strict_loads(line)))
            except ValueError as exc:
                errors.append(
                    RecordError(location=location, issues=[FieldIssue("(json)", str(exc))])
                )
        return records, errors

    try:
        document = _strict_loads(text)
    except ValueError as exc:
        raise InputFileError(str(exc)) from exc

    if isinstance(document, dict) and isinstance(document.get("alerts"), list):
        items: list[Any] = document["alerts"]
    elif isinstance(document, list):
        items = document
    elif isinstance(document, dict):
        items = [document]
    else:
        raise InputFileError("JSON document must be an alert object or a list of alerts")
    return [(f"record {index}", item) for index, item in enumerate(items)], []


def ingest_file(
    path: str | Path,
    *,
    settings: Settings | None = None,
    default_source: str | None = None,
    now: datetime | None = None,
) -> IngestionResult:
    """Read, validate and normalise every alert in ``path``.

    Raises:
        InputFileError: if the file as a whole cannot be read or parsed.
    """
    settings = settings or Settings()
    path = Path(path)
    data = read_bytes_safely(path, settings.max_input_bytes)
    text = decode_text(data)
    raw_records, errors = split_records(text, json_lines=path.suffix.lower() in JSON_LINES_SUFFIXES)

    reference = now or datetime.now(UTC)
    tolerance = timedelta(seconds=settings.future_tolerance_seconds)
    alerts: list[Alert] = []
    duplicates: list[DuplicateRecord] = []
    first_seen: dict[str, Alert] = {}

    for location, record in raw_records:
        try:
            alert = normalise_alert(
                record, default_source=default_source, now=reference, future_tolerance=tolerance
            )
        except AlertValidationError as exc:
            errors.append(RecordError(location=location, issues=exc.issues))
            continue
        original = first_seen.get(alert.fingerprint)
        if original is not None:
            duplicates.append(
                DuplicateRecord(
                    location=location,
                    duplicate_of=str(original.alert_id),
                    fingerprint=alert.fingerprint,
                )
            )
            continue
        first_seen[alert.fingerprint] = alert
        alerts.append(alert)

    # JSON Lines syntax errors were collected before validation errors; report
    # all problems in file order so the output reads top to bottom.
    errors.sort(key=lambda e: int(e.location.rsplit(" ", 1)[1]))
    records_read = len(raw_records) + sum(1 for e in errors if e.issues[0].field == "(json)")
    # Log counts only: alert content is untrusted and may be sensitive.
    logger.info(
        "ingested %s: %d records, %d alerts, %d invalid, %d duplicates",
        path.name,
        records_read,
        len(alerts),
        len(errors),
        len(duplicates),
    )
    return IngestionResult(
        source_file=path.name,
        source_sha256=hashlib.sha256(data).hexdigest(),
        source_bytes=len(data),
        records_read=records_read,
        alerts=alerts,
        errors=errors,
        duplicates=duplicates,
    )
