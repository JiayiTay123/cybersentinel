import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from cybersentinel.config import Settings
from cybersentinel.ingestion import InputFileError
from cybersentinel.ingestion.loader import ingest_file

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"


def alert(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "timestamp": "2026-11-30T09:00:00Z",
        "source": "sysmon",
        "severity": "low",
        "title": "Test alert",
    }
    record.update(overrides)
    return record


def write(tmp_path: Path, name: str, content: str | bytes) -> Path:
    path = tmp_path / name
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


# --- supported layouts -----------------------------------------------------


def test_single_object(tmp_path: Path) -> None:
    result = ingest_file(write(tmp_path, "a.json", json.dumps(alert())), now=NOW)
    assert result.ok
    assert result.records_read == 1
    assert len(result.alerts) == 1


def test_list_of_objects(tmp_path: Path) -> None:
    doc = [alert(title="one"), alert(title="two")]
    result = ingest_file(write(tmp_path, "a.json", json.dumps(doc)), now=NOW)
    assert [a.title for a in result.alerts] == ["one", "two"]


def test_alerts_wrapper(tmp_path: Path) -> None:
    doc = {"alerts": [alert(title="one")], "exported_by": "siem"}
    result = ingest_file(write(tmp_path, "a.json", json.dumps(doc)), now=NOW)
    assert [a.title for a in result.alerts] == ["one"]


def test_json_lines_skips_blank_lines(tmp_path: Path) -> None:
    lines = "\n".join([json.dumps(alert(title="one")), "", "   ", json.dumps(alert(title="two"))])
    result = ingest_file(write(tmp_path, "a.jsonl", lines), now=NOW)
    assert result.ok
    assert [a.title for a in result.alerts] == ["one", "two"]


def test_empty_list_yields_no_alerts(tmp_path: Path) -> None:
    result = ingest_file(write(tmp_path, "a.json", "[]"), now=NOW)
    assert result.ok
    assert result.alerts == []


def test_utf8_bom_is_accepted(tmp_path: Path) -> None:
    path = write(tmp_path, "a.json", b"\xef\xbb\xbf" + json.dumps(alert()).encode())
    assert ingest_file(path, now=NOW).ok


def test_default_source_applied(tmp_path: Path) -> None:
    record = alert()
    del record["source"]
    result = ingest_file(
        write(tmp_path, "a.json", json.dumps(record)), default_source="splunk", now=NOW
    )
    assert result.alerts[0].source == "splunk"


# --- per-record errors and duplicates --------------------------------------


def test_invalid_record_does_not_abort_batch(tmp_path: Path) -> None:
    doc = [alert(title="good"), alert(severity="urgent"), "not an object"]
    result = ingest_file(write(tmp_path, "a.json", json.dumps(doc)), now=NOW)
    assert not result.ok
    assert [a.title for a in result.alerts] == ["good"]
    assert [e.location for e in result.errors] == ["record 1", "record 2"]
    assert result.errors[0].issues[0].field == "severity"


def test_malformed_json_line_reported_with_line_number(tmp_path: Path) -> None:
    lines = "\n".join([json.dumps(alert()), "{broken", json.dumps(alert(title="b"))])
    result = ingest_file(write(tmp_path, "a.jsonl", lines), now=NOW)
    assert len(result.alerts) == 2
    assert result.records_read == 3
    assert result.errors[0].location == "line 2"


def test_exact_duplicates_are_reported_not_ingested(tmp_path: Path) -> None:
    doc = [alert(), alert(title="different"), {**alert()}]
    result = ingest_file(write(tmp_path, "a.json", json.dumps(doc)), now=NOW)
    assert len(result.alerts) == 2
    assert len(result.duplicates) == 1
    dup = result.duplicates[0]
    assert dup.location == "record 2"
    assert dup.duplicate_of == str(result.alerts[0].alert_id)


def test_key_order_does_not_defeat_duplicate_detection(tmp_path: Path) -> None:
    a = alert()
    reordered = dict(reversed(list(a.items())))
    result = ingest_file(write(tmp_path, "a.json", json.dumps([a, reordered])), now=NOW)
    assert len(result.duplicates) == 1


# --- file-level failures ---------------------------------------------------


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("{not json", "invalid JSON"),
        ('{"title": "a", "title": "b"}', "duplicate key"),
        ('{"value": NaN}', "NaN"),
        ('"just a string"', "must be an alert object"),
        ("42", "must be an alert object"),
        ("[" * 100_000 + "]" * 100_000, "nested too deeply"),
        ("[" * 65 + "]" * 65, "nested too deeply"),
        ('{"a":' * 65 + "1" + "}" * 65, "nested too deeply"),
    ],
)
def test_unusable_json_documents(tmp_path: Path, content: str, message: str) -> None:
    with pytest.raises(InputFileError, match=message):
        ingest_file(write(tmp_path, "a.json", content), now=NOW)


def test_nesting_at_the_limit_is_allowed(tmp_path: Path) -> None:
    # Wrapper list (1) + alert object (2) + 62 nested levels inside "raw" = 64.
    nested: Any = "leaf"
    for _ in range(62):
        nested = {"n": nested}
    doc = [alert(extra=nested)]
    result = ingest_file(write(tmp_path, "a.json", json.dumps(doc)), now=NOW)
    assert result.ok


def test_duplicate_keys_in_json_lines_are_per_record(tmp_path: Path) -> None:
    lines = '{"title": "a", "title": "b"}\n' + json.dumps(alert())
    result = ingest_file(write(tmp_path, "a.jsonl", lines), now=NOW)
    assert len(result.alerts) == 1
    assert "duplicate key" in result.errors[0].issues[0].message


def test_file_over_size_limit_rejected(tmp_path: Path) -> None:
    path = write(tmp_path, "a.json", json.dumps(alert()))
    with pytest.raises(InputFileError, match="byte limit"):
        ingest_file(path, settings=Settings(max_input_bytes=10), now=NOW)


def test_invalid_utf8_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputFileError, match="UTF-8"):
        ingest_file(write(tmp_path, "a.json", b'{"title": "\xff\xfe"}'), now=NOW)


def test_missing_file_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputFileError, match="not a regular file"):
        ingest_file(tmp_path / "missing.json", now=NOW)


def test_directory_rejected(tmp_path: Path) -> None:
    with pytest.raises(InputFileError, match="not a regular file"):
        ingest_file(tmp_path, now=NOW)


# --- shipped examples ------------------------------------------------------


def test_example_single_alert_is_valid() -> None:
    result = ingest_file(EXAMPLES / "powershell_encoded.json", now=NOW)
    assert result.ok
    assert result.alerts[0].source_alert_id == "SYN-0001"


def test_example_mixed_batch_behaves_as_documented() -> None:
    result = ingest_file(EXAMPLES / "mixed_batch.json", now=NOW)
    assert result.records_read == 4
    assert [a.source_alert_id for a in result.alerts] == ["SYN-0101", "SYN-0102"]
    assert [e.location for e in result.errors] == ["record 2"]
    assert {i.field for i in result.errors[0].issues} == {"timestamp", "severity"}
    assert [d.location for d in result.duplicates] == ["record 3"]


def test_example_jsonl_behaves_as_documented() -> None:
    result = ingest_file(EXAMPLES / "sysmon_events.jsonl", now=NOW)
    assert [a.source_alert_id for a in result.alerts] == ["SYN-0201", "SYN-0202"]
    assert [e.location for e in result.errors] == ["line 4", "line 5"]


def test_example_phishing_file_is_valid() -> None:
    result = ingest_file(EXAMPLES / "phishing_defanged.json", now=NOW)
    assert result.ok
    assert len(result.alerts) == 3


def test_result_records_hash_of_analysed_bytes(tmp_path: Path) -> None:
    import hashlib

    content = json.dumps(alert()).encode()
    path = write(tmp_path, "a.json", content)
    result = ingest_file(path, now=NOW)
    assert result.source_sha256 == hashlib.sha256(content).hexdigest()
    assert result.source_bytes == len(content)
