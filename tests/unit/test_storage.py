from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from cybersentinel.detection import DetectionEngine, load_rules
from cybersentinel.enrichment.base import make_result
from cybersentinel.enrichment.models import LookupStatus
from cybersentinel.ingestion import Alert, normalise_alert
from cybersentinel.ioc import extract_from_alert
from cybersentinel.storage import init_database, make_engine
from cybersentinel.storage import repository as repo

NOW = datetime(2026, 12, 1, tzinfo=UTC)


@pytest.fixture
def session() -> Iterator[Session]:
    factory = init_database(make_engine("sqlite://"))
    with factory() as s:
        yield s


def alert(minutes: int = 0, **fields: Any) -> Alert:
    record: dict[str, Any] = {
        "timestamp": (
            datetime(2026, 11, 28, 9, tzinfo=UTC) + timedelta(minutes=minutes)
        ).isoformat(),
        "source": "edr",
        "severity": "high",
        "title": fields.pop("title", f"alert {minutes}"),
    }
    record.update(fields)
    return normalise_alert(record, now=NOW)


def store(session: Session, a: Alert) -> None:
    repo.add_alert(session, a, extract_from_alert(a)[0])
    session.flush()


def test_schema_has_expected_tables_and_indexes(session: Session) -> None:
    inspector = inspect(session.get_bind())
    assert set(inspector.get_table_names()) == {
        "alerts",
        "indicators",
        "alert_indicators",
        "enrichment_results",
        "detection_rules",
        "detection_results",
        "investigations",
        "investigation_alerts",
        "reports",
    }
    alert_indexes = {i["name"] for i in inspector.get_indexes("alerts")}
    assert {"ix_alerts_timestamp", "ix_alerts_host"} <= alert_indexes


def test_alert_round_trip_preserves_everything(session: Session) -> None:
    original = alert(
        host="WS-1",
        user="CORP\\amy",
        command_line="cmd /c whoami /all",
        source_ip="10.0.0.5",
        destination_port=443,
        tags=["a", "b"],
        vendor={"nested": [1, 2]},
    )
    store(session, original)
    session.commit()
    session.expunge_all()
    restored = repo.row_to_alert(repo.get_alert(session, str(original.alert_id)))  # type: ignore[arg-type]
    assert restored == original


def test_fingerprint_is_unique(session: Session) -> None:
    a = alert(title="same")
    store(session, a)
    duplicate = a.model_copy(update={"alert_id": a.alert_id.__class__(int=1)})
    session.add(repo.alert_to_row(duplicate))
    with pytest.raises(IntegrityError):
        session.flush()


def test_indicators_are_shared_and_observation_window_updated(session: Session) -> None:
    store(session, alert(0, domain="evil-site.example"))
    store(session, alert(30, description="seen evil-site.example again"))
    rows, total = repo.list_indicators(session, limit=10, offset=0)
    assert total == 1
    [indicator] = rows
    assert len(indicator.alert_links) == 2
    assert repo._utc(indicator.last_observed) - repo._utc(indicator.first_observed) == timedelta(
        minutes=30
    )
    assert {tuple(link.fields) for link in indicator.alert_links} == {("domain",), ("description",)}


def test_list_alerts_filters_and_paginates(session: Session) -> None:
    for i in range(5):
        store(session, alert(i, host="ws-1" if i % 2 else "ws-2"))
    rows, total = repo.list_alerts(session, limit=2, offset=0)
    assert total == 5
    assert [r.title for r in rows] == ["alert 4", "alert 3"]  # newest first
    rows, total = repo.list_alerts(session, limit=10, offset=0, host="WS-1")
    assert total == 2


def test_filter_values_are_bound_parameters(session: Session) -> None:
    store(session, alert(0, host="ws-1"))
    rows, total = repo.list_alerts(session, limit=10, offset=0, host="x' OR '1'='1")
    assert (rows, total) == ([], 0)
    assert repo.list_alerts(session, limit=10, offset=0)[1] == 1


def test_enrichment_history_newest_first(session: Session) -> None:
    a = alert(0, domain="evil-site.example")
    store(session, a)
    [indicator_row] = repo.list_indicators(session, limit=1, offset=0)[0]
    indicator = repo.row_to_indicator(indicator_row)
    older = make_result(indicator, "mock", LookupStatus.NOT_FOUND, "old").model_copy(
        update={"looked_up_at": NOW - timedelta(days=1)}
    )
    newer = make_result(indicator, "mock", LookupStatus.FOUND, "new", detections=3)
    repo.add_enrichment(session, indicator_row, older)
    repo.add_enrichment(session, indicator_row, newer)
    session.commit()
    session.refresh(indicator_row)
    assert [e.summary for e in indicator_row.enrichments] == ["new", "old"]


def test_rules_sync_and_detection_storage(session: Session) -> None:
    rules = load_rules()
    repo.sync_rules(session, rules)
    repo.sync_rules(session, rules)  # idempotent
    a = alert(0, command_line="cmd /c whoami /all", parent_process_name="wscript.exe")
    store(session, a)
    investigation = repo.create_investigation(session, "Test")
    repo.link_alerts(session, investigation, [str(a.alert_id)])
    findings = DetectionEngine(rules).evaluate(a)
    repo.replace_detections(session, investigation, findings)
    repo.replace_detections(session, investigation, findings)  # replaced, not duplicated
    session.commit()
    assert [d.rule_id for d in investigation.detections] == ["CS-WIN-004"]
    assert investigation.detections[0].evidence[0]["field"] == "command_line"


def test_link_alerts_is_idempotent(session: Session) -> None:
    a = alert(0)
    store(session, a)
    investigation = repo.create_investigation(session, "Test")
    assert repo.link_alerts(session, investigation, [str(a.alert_id)]) == [str(a.alert_id)]
    assert repo.link_alerts(session, investigation, [str(a.alert_id)]) == []
    session.commit()
    assert len(investigation.alert_links) == 1


def test_foreign_keys_are_enforced(session: Session) -> None:
    investigation = repo.create_investigation(session, "Test")
    repo.link_alerts(session, investigation, ["00000000-0000-0000-0000-000000000000"])
    with pytest.raises(IntegrityError):
        session.flush()


def test_list_investigations_paginates(session: Session) -> None:
    for i in range(3):
        repo.create_investigation(session, f"case {i}")
    session.commit()
    rows, total = repo.list_investigations(session, limit=2, offset=2)
    assert total == 3
    assert len(rows) == 1
