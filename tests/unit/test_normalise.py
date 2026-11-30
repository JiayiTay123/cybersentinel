from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from typing import Any

import pytest

from cybersentinel.ingestion import (
    AlertValidationError,
    Severity,
    fingerprint_record,
    normalise_alert,
)

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


def make_record(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "timestamp": "2026-11-30T09:15:00Z",
        "source": "Sysmon",
        "severity": "Medium",
        "title": "  Encoded PowerShell command  ",
        "host": "WS-042.corp.example",
        "user": "CORP\\alice",
    }
    record.update(overrides)
    return record


def issue_fields(exc: pytest.ExceptionInfo[AlertValidationError]) -> set[str]:
    return {issue.field for issue in exc.value.issues}


# --- valid input -----------------------------------------------------------


def test_minimal_valid_alert_is_normalised() -> None:
    alert = normalise_alert(make_record(), now=NOW)
    assert alert.timestamp == datetime(2026, 11, 30, 9, 15, tzinfo=UTC)
    assert alert.source == "sysmon"
    assert alert.severity is Severity.MEDIUM
    assert alert.title == "Encoded PowerShell command"
    assert alert.host == "ws-042.corp.example"
    assert alert.user == "CORP\\alice"  # user case is preserved
    assert alert.ingestion_notes == ()


def test_original_record_is_preserved_unchanged() -> None:
    record = make_record(vendor_specific={"rule": 17})
    alert = normalise_alert(record, now=NOW)
    assert alert.raw == record
    assert alert.fingerprint == fingerprint_record(record)


def test_each_alert_gets_a_unique_id() -> None:
    first = normalise_alert(make_record(), now=NOW)
    second = normalise_alert(make_record(), now=NOW)
    assert first.alert_id != second.alert_id
    assert first.fingerprint == second.fingerprint


def test_source_alert_id_is_kept_as_string() -> None:
    alert = normalise_alert(make_record(alert_id=99812), now=NOW)
    assert alert.source_alert_id == "99812"


def test_field_aliases_are_mapped_case_insensitively() -> None:
    record = {
        "@timestamp": "2026-11-30T09:15:00+00:00",
        "log_source": "edr",
        "severity_label": "crit",
        "rule_name": "Credential dumping tool",
        "ComputerName": "DC01",
        "UserName": "svc_backup",
        "CommandLine": "procdump.exe -ma lsass.exe out.dmp",
        "src_ip": "10.0.0.5",
        "dst_port": "445",
    }
    alert = normalise_alert(record, now=NOW)
    assert alert.severity is Severity.CRITICAL
    assert alert.host == "dc01"
    assert alert.user == "svc_backup"
    assert alert.command_line == "procdump.exe -ma lsass.exe out.dmp"
    assert alert.source_ip == IPv4Address("10.0.0.5")
    assert alert.destination_port == 445
    assert alert.ingestion_notes == ()


def test_conflicting_aliases_are_noted() -> None:
    alert = normalise_alert(make_record(hostname="other-host"), now=NOW)
    assert alert.host == "ws-042.corp.example"
    assert any("'hostname' also present" in n for n in alert.ingestion_notes)


def test_missing_optional_fields_become_none() -> None:
    alert = normalise_alert(make_record(description="", process_name="   "), now=NOW)
    assert alert.description is None
    assert alert.process_name is None
    assert alert.destination_ip is None
    assert alert.tags == ()


def test_tags_are_cleaned_and_deduplicated() -> None:
    alert = normalise_alert(make_record(tags=["powershell", " powershell ", "", "t1059"]), now=NOW)
    assert alert.tags == ("powershell", "t1059")


def test_ipv6_addresses_are_accepted() -> None:
    alert = normalise_alert(make_record(destination_ip="2001:db8::1"), now=NOW)
    assert str(alert.destination_ip) == "2001:db8::1"


def test_default_source_used_only_when_missing() -> None:
    record = make_record()
    del record["source"]
    alert = normalise_alert(record, default_source="splunk", now=NOW)
    assert alert.source == "splunk"
    assert any("default source" in n for n in alert.ingestion_notes)

    explicit = normalise_alert(make_record(), default_source="splunk", now=NOW)
    assert explicit.source == "sysmon"


# --- timestamps ------------------------------------------------------------


def test_offset_timestamp_converted_to_utc() -> None:
    alert = normalise_alert(make_record(timestamp="2026-11-30T17:15:00+08:00"), now=NOW)
    assert alert.timestamp == datetime(2026, 11, 30, 9, 15, tzinfo=UTC)


def test_naive_timestamp_assumed_utc_and_noted() -> None:
    alert = normalise_alert(make_record(timestamp="2026-11-30 09:15:00"), now=NOW)
    assert alert.timestamp == datetime(2026, 11, 30, 9, 15, tzinfo=UTC)
    assert "timestamp had no timezone; assumed UTC" in alert.ingestion_notes


@pytest.mark.parametrize(
    ("epoch", "note"),
    [
        (1_795_000_000, "seconds"),
        (1_795_000_000_000, "milliseconds"),
        (1_795_000_000.5, "seconds"),
    ],
)
def test_epoch_timestamps(epoch: float, note: str) -> None:
    alert = normalise_alert(make_record(timestamp=epoch), now=NOW)
    assert alert.timestamp == datetime.fromtimestamp(1_795_000_000, tz=UTC).replace(
        microsecond=alert.timestamp.microsecond
    )
    assert any(note in n for n in alert.ingestion_notes)


def test_small_clock_skew_is_tolerated() -> None:
    ahead = (NOW + timedelta(minutes=2)).isoformat()
    assert normalise_alert(make_record(timestamp=ahead), now=NOW).timestamp > NOW


@pytest.mark.parametrize(
    "value",
    ["yesterday", "2026-13-45T00:00:00Z", "", True, None, [2026, 11, 30], 10**20],
)
def test_invalid_timestamps_rejected(value: Any) -> None:
    with pytest.raises(AlertValidationError) as exc:
        normalise_alert(make_record(timestamp=value), now=NOW)
    assert "timestamp" in issue_fields(exc)


def test_far_future_timestamp_rejected() -> None:
    future = (NOW + timedelta(days=1)).isoformat()
    with pytest.raises(AlertValidationError) as exc:
        normalise_alert(make_record(timestamp=future), now=NOW)
    assert [i.field for i in exc.value.issues] == ["timestamp"]
    assert "future" in exc.value.issues[0].message


# --- severity --------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("info", Severity.INFORMATIONAL),
        ("LOW", Severity.LOW),
        ("moderate", Severity.MEDIUM),
        (" High ", Severity.HIGH),
        ("critical", Severity.CRITICAL),
    ],
)
def test_severity_aliases(label: str, expected: Severity) -> None:
    assert normalise_alert(make_record(severity=label), now=NOW).severity is expected


@pytest.mark.parametrize("value", [3, "3", "urgent", "", None, True])
def test_invalid_severity_rejected(value: Any) -> None:
    with pytest.raises(AlertValidationError) as exc:
        normalise_alert(make_record(severity=value), now=NOW)
    assert "severity" in issue_fields(exc)


# --- malformed input -------------------------------------------------------


@pytest.mark.parametrize("record", [[], "alert", 42, None])
def test_non_object_record_rejected(record: Any) -> None:
    with pytest.raises(AlertValidationError) as exc:
        normalise_alert(record, now=NOW)
    assert issue_fields(exc) == {"(record)"}


def test_all_missing_required_fields_reported_together() -> None:
    with pytest.raises(AlertValidationError) as exc:
        normalise_alert({"host": "ws-1"}, now=NOW)
    assert issue_fields(exc) == {"timestamp", "source", "severity", "title"}


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_ip", "999.1.1.1"),
        ("source_ip", "10.0.0.5[.]"),
        ("destination_port", 70000),
        ("destination_port", -1),
        ("process_id", "not-a-pid"),
        ("title", "x" * 513),
        ("title", "   "),
        ("tags", "ok"),  # a single string is accepted...
    ],
)
def test_field_level_validation(field: str, value: Any) -> None:
    record = make_record(**{field: value})
    if field == "tags":
        assert normalise_alert(record, now=NOW).tags == ("ok",)
        return
    with pytest.raises(AlertValidationError) as exc:
        normalise_alert(record, now=NOW)
    assert field in issue_fields(exc)


def test_tags_with_non_string_items_rejected() -> None:
    with pytest.raises(AlertValidationError) as exc:
        normalise_alert(make_record(tags=["ok", 5]), now=NOW)
    assert "tags" in issue_fields(exc)


def test_error_messages_do_not_echo_input_values() -> None:
    sensitive_value = "AKIA-not-a-real-key-but-sensitive"
    with pytest.raises(AlertValidationError) as exc:
        normalise_alert(make_record(source_ip=sensitive_value), now=NOW)
    assert sensitive_value not in str(exc.value)


def test_alert_is_immutable() -> None:
    alert = normalise_alert(make_record(), now=NOW)
    with pytest.raises(ValueError, match="frozen"):
        alert.title = "changed"  # type: ignore[misc]
