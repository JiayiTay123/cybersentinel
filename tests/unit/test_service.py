import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from cybersentinel import service
from cybersentinel.config import Settings
from cybersentinel.detection import load_rules
from cybersentinel.storage import init_database, make_engine
from cybersentinel.storage import repository as repo

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"
SETTINGS = Settings()


@pytest.fixture
def session() -> Iterator[Session]:
    factory = init_database(make_engine("sqlite://"))
    with factory() as s:
        repo.sync_rules(s, load_rules())
        s.commit()
        yield s


def phishing_records() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = json.loads(
        (EXAMPLES / "phishing_defanged.json").read_text(encoding="utf-8")
    )
    return records


def import_all(session: Session) -> list[str]:
    return [str(service.import_alert(session, r, SETTINGS)[0].alert_id) for r in phishing_records()]


def test_import_alert_and_duplicate(session: Session) -> None:
    record = phishing_records()[0]
    alert, created = service.import_alert(session, record, SETTINGS)
    assert created
    again, created_again = service.import_alert(session, record, SETTINGS)
    assert not created_again
    assert again.alert_id == alert.alert_id
    _, total = repo.list_indicators(session, limit=10, offset=0)
    assert total == 2  # login.pay-portal.example and pay-portal.example


def test_import_invalid_alert_reports_field_issues(session: Session) -> None:
    with pytest.raises(service.InvalidInputError) as exc:
        service.import_alert(session, {"title": "no time"}, SETTINGS)
    assert {i.field for i in exc.value.issues} >= {"timestamp", "severity", "source"}
    assert repo.list_alerts(session, limit=1, offset=0)[1] == 0


def test_enrichment_is_stored_and_reused(session: Session) -> None:
    import_all(session)
    [indicator] = [
        r for r in repo.list_indicators(session, limit=20, offset=0)[0] if r.type == "md5"
    ]
    first = service.enrich_indicator(session, indicator.id, ["mock"])
    assert first[0].detections == 60
    assert not first[0].from_cache
    second = service.enrich_indicator(session, indicator.id, ["mock"])
    assert second[0].from_cache
    forced = service.enrich_indicator(session, indicator.id, ["mock"], force=True)
    assert not forced[0].from_cache
    session.refresh(indicator)
    assert len(indicator.enrichments) == 2  # the reused result was not stored again


def test_enrich_errors(session: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(service.NotFoundError):
        service.enrich_indicator(session, "missing", ["mock"])
    import_all(session)
    indicator = repo.list_indicators(session, limit=1, offset=0)[0][0]
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    with pytest.raises(service.InvalidInputError, match="VIRUSTOTAL_API_KEY"):
        service.enrich_indicator(session, indicator.id, ["virustotal"])


def test_investigation_workflow(session: Session) -> None:
    ids = import_all(session)
    investigation = service.create_investigation(session, "Phishing on ws-031")
    assert investigation.status == "open"

    with pytest.raises(service.ConflictError, match="no alerts"):
        service.analyze_investigation(session, investigation.id, providers=["mock"])
    with pytest.raises(service.ConflictError, match="analysis"):
        service.generate_report(session, investigation.id, "markdown")

    assert service.add_alerts(session, investigation.id, ids) == ids
    result = service.analyze_investigation(session, investigation.id, providers=["mock"])
    assert {f.rule_id for f in result.findings} == {"CS-WIN-005", "CS-TI-001"}
    session.refresh(investigation)
    assert investigation.status == "analyzed"
    assert len(investigation.detections) == 4
    assert service.stored_analysis(investigation) == result

    report = service.generate_report(session, investigation.id, "markdown")
    assert report.content.startswith("# Investigation report:")
    assert "No evidence files: the alerts were submitted individually" in report.content
    assert report.sha256 == hashlib.sha256(report.content.encode()).hexdigest()
    assert service.get_report(session, report.id).investigation_id == investigation.id


def test_adding_alerts_after_analysis_reopens(session: Session) -> None:
    ids = import_all(session)
    investigation = service.create_investigation(session, "case")
    service.add_alerts(session, investigation.id, ids[:2])
    service.analyze_investigation(session, investigation.id, providers=["mock"], enrich=False)
    service.add_alerts(session, investigation.id, ids[2:])
    session.refresh(investigation)
    assert investigation.status == "open"
    with pytest.raises(service.ConflictError):
        service.generate_report(session, investigation.id, "json")


def test_add_alerts_is_all_or_nothing(session: Session) -> None:
    ids = import_all(session)
    investigation = service.create_investigation(session, "case")
    with pytest.raises(service.InvalidInputError, match="unknown alert IDs: nope"):
        service.add_alerts(session, investigation.id, [ids[0], "nope"])
    session.refresh(investigation)
    assert investigation.alert_links == []


def test_missing_entities(session: Session) -> None:
    with pytest.raises(service.NotFoundError):
        service.add_alerts(session, "missing", [])
    with pytest.raises(service.NotFoundError):
        service.get_report(session, "missing")
