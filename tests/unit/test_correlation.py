import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from cybersentinel.correlation import (
    CorrelationResult,
    CorrelationSettings,
    Correlator,
    LinkStrength,
    ReasonKind,
    normalise_host,
    normalise_user,
)
from cybersentinel.ingestion import Alert, AlertValidationError, normalise_alert
from cybersentinel.ingestion.loader import ingest_file
from cybersentinel.ioc import extract_from_alerts

NOW = datetime(2027, 1, 1, tzinfo=UTC)  # after every generated alert timestamp
BASE = datetime(2026, 11, 28, 9, 0, tzinfo=UTC)
EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"


def alert(minutes: float = 0, **fields: Any) -> Alert:
    record: dict[str, Any] = {
        "timestamp": (BASE + timedelta(minutes=minutes)).isoformat(),
        "source": "test",
        "severity": "low",
        "title": fields.pop("title", f"alert at +{minutes}m"),
    }
    record.update(fields)
    return normalise_alert(record, now=NOW)


def correlate(*alerts: Alert, **settings: Any) -> CorrelationResult:
    observations = extract_from_alerts(alerts).observations
    return Correlator(CorrelationSettings(**settings)).correlate(alerts, observations)


def reason_kinds(result: CorrelationResult) -> set[ReasonKind]:
    return {r.kind for link in result.links for r in link.reasons}


# --- normalisation ---------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("CORP\\Alice", "alice"), ("alice@corp.example", "alice"), (" ALICE ", "alice")],
)
def test_normalise_user(raw: str, expected: str) -> None:
    assert normalise_user(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"), [("WS-031.corp.example", "ws-031"), ("ws-031", "ws-031")]
)
def test_normalise_host(raw: str, expected: str) -> None:
    assert normalise_host(raw) == expected


# --- events that should correlate ------------------------------------------


def test_shared_external_indicator_is_a_confirmed_link() -> None:
    a = alert(0, host="ws-1", domain="evil-site.example")
    b = alert(10, host="ws-2", description="resolved evil-site.example")
    result = correlate(a, b)
    [link] = result.links
    assert link.strength is LinkStrength.CONFIRMED
    [reason] = link.reasons
    assert reason.kind is ReasonKind.SHARED_INDICATOR
    assert reason.value == "domain:evil-site.example"
    assert link.time_gap_seconds == 600
    [group] = result.groups
    assert group.strength is LinkStrength.CONFIRMED
    assert group.alert_ids == [a.alert_id, b.alert_id]


def test_shared_hash_links_alerts_on_different_hosts() -> None:
    md5 = "44d88612fea8a8f36de82e1278abb02f"
    result = correlate(alert(0, host="ws-1", file_hash=md5), alert(5, host="ws-9", file_hash=md5))
    assert result.links[0].strength is LinkStrength.CONFIRMED
    assert result.groups[0].hosts == ["ws-1", "ws-9"]


def test_same_host_only_is_potential() -> None:
    result = correlate(alert(0, host="WS-031.corp.example"), alert(20, host="ws-031"))
    [link] = result.links
    assert link.strength is LinkStrength.POTENTIAL
    assert [r.kind for r in link.reasons] == [ReasonKind.SHARED_HOST]
    assert result.groups[0].strength is LinkStrength.POTENTIAL


def test_same_user_across_sources_is_potential() -> None:
    result = correlate(alert(0, user="CORP\\carol"), alert(3, user="carol@corp.example"))
    [link] = result.links
    assert link.strength is LinkStrength.POTENTIAL
    assert link.reasons[0].value == "carol"


def test_shared_internal_ip_is_only_potential() -> None:
    result = correlate(alert(0, source_ip="10.0.0.5"), alert(1, source_ip="10.0.0.5"))
    [link] = result.links
    assert link.strength is LinkStrength.POTENTIAL
    assert "internal address" in link.reasons[0].detail


def test_process_lineage_on_same_host_is_confirmed() -> None:
    parent = alert(0, host="ws-1", process_name="C:\\Program Files\\Office\\WINWORD.EXE")
    child = alert(1, host="ws-1", process_name="powershell.exe", parent_process_name="winword.exe")
    result = correlate(parent, child)
    [link] = result.links
    assert link.strength is LinkStrength.CONFIRMED
    lineage = next(r for r in link.reasons if r.kind is ReasonKind.PROCESS_LINEAGE)
    assert lineage.value == "winword.exe -> powershell.exe"
    assert "process IDs are not compared" in lineage.detail


def test_process_lineage_requires_same_host() -> None:
    parent = alert(0, host="ws-1", process_name="winword.exe")
    child = alert(1, host="ws-2", process_name="cmd.exe", parent_process_name="winword.exe")
    assert correlate(parent, child).links == []


def test_multiple_reasons_are_all_recorded() -> None:
    a = alert(0, host="ws-1", user="bob", domain="evil-site.example")
    b = alert(2, host="ws-1", user="bob", domain="evil-site.example")
    kinds = [r.kind for r in correlate(a, b).links[0].reasons]
    assert kinds == [ReasonKind.SHARED_INDICATOR, ReasonKind.SHARED_HOST, ReasonKind.SHARED_USER]


def test_duplicate_events_are_linked_as_duplicates() -> None:
    record = {"host": "ws-1", "title": "same"}
    a, b = alert(0, **record), alert(0, **record)  # e.g. from two export files
    [link] = correlate(a, b).links
    assert link.reasons[0].kind is ReasonKind.DUPLICATE
    assert link.strength is LinkStrength.CONFIRMED


# --- events that should not correlate --------------------------------------


def test_time_proximity_alone_is_not_a_link() -> None:
    result = correlate(alert(0, host="ws-1", user="a"), alert(1, host="ws-2", user="b"))
    assert result.links == []
    assert result.groups == []
    assert len(result.unrelated_alert_ids) == 2


def test_outside_window_is_unrelated() -> None:
    a = alert(0, host="ws-1", domain="evil-site.example")
    b = alert(61, host="ws-1", domain="evil-site.example")
    assert correlate(a, b).links == []
    assert correlate(a, b, window=timedelta(hours=2)).links  # configurable window


def test_window_boundary_is_inclusive() -> None:
    a, b = alert(0, host="ws-1"), alert(60, host="ws-1")
    assert correlate(a, b).links


def test_ignored_service_accounts_do_not_link() -> None:
    result = correlate(alert(0, user="NT AUTHORITY\\SYSTEM"), alert(1, user="SYSTEM"))
    assert result.links == []


def test_ignored_indicators_do_not_link() -> None:
    a, b = alert(0, domain="updates.vendor.example"), alert(1, domain="updates.vendor.example")
    assert (
        correlate(a, b, ignored_indicators=frozenset({"domain:updates.vendor.example"})).links == []
    )


def test_missing_optional_fields_do_not_link() -> None:
    # Two alerts with no host/user/indicators have nothing in common.
    assert correlate(alert(0), alert(1)).links == []


def test_missing_timestamp_never_reaches_correlation() -> None:
    with pytest.raises(AlertValidationError) as exc:
        normalise_alert({"source": "t", "severity": "low", "title": "no time"}, now=NOW)
    assert "timestamp" in {i.field for i in exc.value.issues}


def test_assumed_timezone_is_flagged_on_the_link() -> None:
    naive = normalise_alert(
        {
            "timestamp": "2026-11-28 09:00:00",
            "source": "t",
            "severity": "low",
            "title": "naive",
            "host": "ws-1",
        },
        now=NOW,
    )
    [link] = correlate(naive, alert(5, host="ws-1")).links
    assert any("assumed UTC" in note for note in link.notes)


# --- grouping --------------------------------------------------------------


def test_chain_forms_one_group_and_is_potential_if_any_link_is_weak() -> None:
    a = alert(0, host="ws-1", domain="evil-site.example")
    b = alert(5, host="ws-1", user="eve", domain="evil-site.example")  # confirmed with a
    c = alert(10, user="eve")  # potential with b only
    unrelated = alert(15, host="ws-7")
    result = correlate(a, b, c, unrelated)
    [group] = result.groups
    assert group.alert_ids == [a.alert_id, b.alert_id, c.alert_id]
    assert group.strength is LinkStrength.POTENTIAL
    assert [t.alert_id for t in group.timeline] == group.alert_ids
    assert result.unrelated_alert_ids == [unrelated.alert_id]
    assert "3 alerts over 10m 0s" in group.summary


def test_confirmed_only_grouping() -> None:
    a = alert(0, host="ws-1", domain="evil-site.example")
    b = alert(5, host="ws-1", user="eve", domain="evil-site.example")
    c = alert(10, user="eve")
    result = correlate(a, b, c, group_potential_links=False)
    [group] = result.groups
    assert group.alert_ids == [a.alert_id, b.alert_id]
    assert group.strength is LinkStrength.CONFIRMED
    assert c.alert_id in result.unrelated_alert_ids


def test_input_order_does_not_matter() -> None:
    a, b = alert(0, host="ws-1"), alert(5, host="ws-1")
    assert correlate(b, a).groups[0].alert_ids == [a.alert_id, b.alert_id]


def test_settings_are_recorded_for_reproducibility() -> None:
    result = correlate(alert(0), window=timedelta(minutes=15))
    assert result.settings.window == timedelta(minutes=15)
    assert result.alerts_considered == 1


def test_negative_window_rejected() -> None:
    with pytest.raises(ValueError, match="negative"):
        Correlator(CorrelationSettings(window=timedelta(minutes=-1)))


def test_phishing_example_forms_one_chain() -> None:
    ingestion = ingest_file(EXAMPLES / "phishing_defanged.json", now=NOW)
    observations = extract_from_alerts(ingestion.alerts).observations
    result = Correlator().correlate(ingestion.alerts, observations)
    [group] = result.groups
    assert [str(t.title) for t in group.timeline] == [
        "Suspicious link in inbound email",
        "User visited newly observed domain",
        "Downloaded file executed from user profile",
    ]
    assert "domain:login.pay-portal.example" in group.shared_indicators
    # email -> proxy share the phishing domain (confirmed); the executed file
    # joins only through the same host and user (potential).
    assert group.strength is LinkStrength.POTENTIAL
    assert group.hosts == ["ws-031"]
    assert group.users == ["carol"]


def test_many_alerts_are_handled_efficiently() -> None:
    alerts = [alert(i * 2, host=f"ws-{i % 50}") for i in range(2000)]
    start = time.perf_counter()
    result = Correlator().correlate(alerts)
    assert time.perf_counter() - start < 5
    # Same host recurs every 100 minutes, outside the 60-minute window.
    assert result.links == []


def test_settings_serialise_ignore_lists_in_sorted_order() -> None:
    # Sets iterate in a hash-dependent order; reports must be reproducible.
    dumped = CorrelationSettings(ignored_hosts=frozenset({"zeta", "alpha", "mid"})).model_dump(
        mode="json"
    )
    assert dumped["ignored_hosts"] == ["alpha", "mid", "zeta"]
    assert dumped["ignored_users"] == sorted(dumped["ignored_users"])
    assert CorrelationSettings.model_validate(dumped).ignored_hosts == {"alpha", "mid", "zeta"}
