"""End-to-end tests of the REST API against an in-memory SQLite database."""

import hashlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from cybersentinel import service
from cybersentinel.api import create_app
from cybersentinel.config import Settings

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"
API_KEY = "test-api-key-0123456789"


def make_client(**settings: Any) -> TestClient:
    base: dict[str, Any] = {"database_url": "sqlite://", "max_input_bytes": 50_000}
    base.update(settings)
    return TestClient(create_app(Settings(**base)), raise_server_exceptions=False)


@pytest.fixture
def client() -> Iterator[TestClient]:
    with make_client() as c:
        yield c


def phishing() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads(
        (EXAMPLES / "phishing_defanged.json").read_text(encoding="utf-8")
    )
    return data


def import_phishing(client: TestClient) -> list[str]:
    return [client.post("/alerts", json=r).json()["alert"]["id"] for r in phishing()]


# --- meta and security -------------------------------------------------------


def test_health_and_security_headers(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in response.headers["content-security-policy"]


def test_docs_are_served_without_restrictive_csp(client: TestClient) -> None:
    response = client.get("/docs")
    assert response.status_code == 200
    assert "content-security-policy" not in response.headers


def test_unknown_route_uses_error_shape(client: TestClient) -> None:
    response = client.get("/nope")
    assert response.status_code == 404
    assert response.json() == {"detail": "Not Found", "errors": []}


def test_api_key_required_when_configured() -> None:
    with make_client(api_key=API_KEY) as c:
        assert c.get("/health").status_code == 200  # health stays public
        missing = c.get("/alerts")
        assert missing.status_code == 401
        assert missing.headers["www-authenticate"] == "ApiKey"
        assert c.get("/alerts", headers={"X-API-Key": "wrong-key-wrong-key"}).status_code == 401
        assert c.get("/alerts", headers={"X-API-Key": API_KEY}).status_code == 200


def test_cors_allows_only_configured_origins() -> None:
    with make_client(cors_origins=("http://localhost:5173",)) as c:
        preflight = {"Access-Control-Request-Method": "GET"}
        allowed = c.options("/alerts", headers={"Origin": "http://localhost:5173", **preflight})
        assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"
        denied = c.options("/alerts", headers={"Origin": "https://evil.example", **preflight})
        assert "access-control-allow-origin" not in denied.headers


def test_oversized_body_rejected(client: TestClient) -> None:
    record = {**phishing()[0], "description": "x" * 60_000}
    response = client.post("/alerts", json=record)
    assert response.status_code == 413
    assert response.json()["detail"] == "request body too large"


def test_unexpected_errors_are_generic(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("database password is hunter2")

    monkeypatch.setattr(service, "import_alert", boom)
    response = client.post("/alerts", json=phishing()[0])
    assert response.status_code == 500
    assert response.json() == {"detail": "internal server error", "errors": []}
    assert "hunter2" not in response.text


# --- alerts ------------------------------------------------------------------


def test_import_alert_then_duplicate(client: TestClient) -> None:
    first = client.post("/alerts", json=phishing()[2])
    assert first.status_code == 201
    body = first.json()
    assert body["created"] is True
    assert body["alert"]["source_alert_id"] == "SYN-0303"
    assert {i["type"] for i in body["alert"]["indicators"]} == {"md5", "sha256"}

    again = client.post("/alerts", json=phishing()[2])
    assert again.status_code == 200
    assert again.json()["created"] is False
    assert again.json()["alert"]["id"] == body["alert"]["id"]


def test_invalid_alert_returns_field_errors_without_echoing_input(client: TestClient) -> None:
    response = client.post(
        "/alerts",
        json={"timestamp": "not-a-time", "severity": "urgent", "title": "x", "source": "t"},
    )
    assert response.status_code == 422
    body = response.json()
    assert body["detail"] == "alert failed validation"
    assert {e["field"] for e in body["errors"]} == {"timestamp", "severity"}
    assert "not-a-time" not in response.text
    assert "urgent" not in response.text


@pytest.mark.parametrize("payload", [[{"title": "list"}], "text", 5])
def test_alert_body_must_be_an_object(client: TestClient, payload: Any) -> None:
    response = client.post("/alerts", json=payload)
    assert response.status_code == 422
    assert response.json()["detail"] == "request validation failed"


def test_malformed_json_rejected(client: TestClient) -> None:
    response = client.post(
        "/alerts", content=b"{not json", headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 422


def test_list_alerts_paginates_and_filters(client: TestClient) -> None:
    import_phishing(client)
    page = client.get("/alerts", params={"limit": 2}).json()
    assert page["total"] == 3
    assert len(page["items"]) == 2
    assert page["items"][0]["title"] == "Downloaded file executed from user profile"  # newest
    assert client.get("/alerts", params={"severity": "high"}).json()["total"] == 1
    assert client.get("/alerts", params={"host": "WS-031.corp.example"}).json()["total"] == 2


@pytest.mark.parametrize(
    "params", [{"limit": 0}, {"limit": 501}, {"offset": -1}, {"severity": "urgent"}]
)
def test_list_alerts_rejects_bad_parameters(client: TestClient, params: dict[str, Any]) -> None:
    assert client.get("/alerts", params=params).status_code == 422


def test_get_alert_not_found_and_bad_id(client: TestClient) -> None:
    assert client.get("/alerts/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/alerts/not-a-uuid").status_code == 422


# --- indicators --------------------------------------------------------------


def test_indicator_listing_detail_and_enrichment(client: TestClient) -> None:
    import_phishing(client)
    page = client.get("/indicators", params={"type": "md5"}).json()
    assert page["total"] == 1
    indicator_id = page["items"][0]["id"]

    detail = client.get(f"/indicators/{indicator_id}").json()
    assert detail["value"] == "44d88612fea8a8f36de82e1278abb02f"
    assert detail["alert_count"] == 1
    assert detail["enrichment_history"] == []

    first = client.post(f"/indicators/{indicator_id}/enrich").json()
    assert first[0]["provider"] == "mock"
    assert first[0]["detections"] == 60
    assert client.post(f"/indicators/{indicator_id}/enrich").json()[0]["from_cache"] is True
    forced = client.post(f"/indicators/{indicator_id}/enrich", json={"force": True}).json()
    assert forced[0]["from_cache"] is False
    history = client.get(f"/indicators/{indicator_id}").json()["enrichment_history"]
    assert len(history) == 2


def test_enrichment_configuration_errors(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import_phishing(client)
    indicator_id = client.get("/indicators").json()["items"][0]["id"]
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    response = client.post(f"/indicators/{indicator_id}/enrich", json={"providers": ["virustotal"]})
    assert response.status_code == 422
    assert "VIRUSTOTAL_API_KEY" in response.json()["detail"]
    unknown = client.post(f"/indicators/{indicator_id}/enrich", json={"providers": ["shodan"]})
    assert unknown.status_code == 422
    missing = client.post("/indicators/00000000-0000-0000-0000-000000000000/enrich")
    assert missing.status_code == 404


# --- investigations and reports ----------------------------------------------


def test_full_investigation_workflow(client: TestClient) -> None:
    alert_ids = import_phishing(client)
    created = client.post("/investigations", json={"title": "  Phishing on ws-031  "})
    assert created.status_code == 201
    investigation = created.json()
    assert investigation["title"] == "Phishing on ws-031"
    assert investigation["status"] == "open"
    inv = f"/investigations/{investigation['id']}"

    assert client.post(f"{inv}/analyze").status_code == 409  # no alerts yet
    assert client.post(f"{inv}/reports").status_code == 409  # not analysed

    added = client.post(f"{inv}/alerts", json={"alert_ids": alert_ids}).json()
    assert sorted(added["added"]) == sorted(alert_ids)
    again = client.post(f"{inv}/alerts", json={"alert_ids": alert_ids[:1]}).json()
    assert again == {"added": [], "already_linked": alert_ids[:1]}

    analysed = client.post(f"{inv}/analyze", json={"window_minutes": 30})
    assert analysed.status_code == 200
    detail = analysed.json()
    assert detail["status"] == "analyzed"
    assert {f["rule_id"] for f in detail["findings"]} == {"CS-WIN-005", "CS-TI-001"}
    assert detail["analysis"]["providers"] == ["mock"]
    assert detail["analysis"]["correlation"]["settings"]["window"] == "PT30M"
    assert detail["analysis"]["attack_mappings"][0]["technique_id"] == "T1204.002"
    assert [t["rule_ids"] for t in detail["analysis"]["timeline"]][-1] == [
        "CS-WIN-005",
        "CS-TI-001",
    ]

    # Alert detail now shows its detections.
    edr = client.get(f"/alerts/{alert_ids[2]}").json()
    assert {d["rule_id"] for d in edr["detections"]} == {"CS-WIN-005", "CS-TI-001"}

    report = client.post(f"{inv}/reports", json={"format": "markdown"})
    assert report.status_code == 201
    meta = report.json()
    assert meta["format"] == "markdown"
    assert client.get(f"/reports/{meta['id']}").json() == meta

    content = client.get(meta["content_url"])
    assert content.status_code == 200
    assert content.headers["content-type"].startswith("text/markdown")
    assert content.headers["content-disposition"].startswith("attachment;")
    assert hashlib.sha256(content.content).hexdigest() == meta["sha256"]
    assert content.text.startswith("# Investigation report:")

    json_report = client.post(f"{inv}/reports", json={"format": "json"}).json()
    body = client.get(json_report["content_url"]).json()
    assert body["summary"]["investigation_id"]

    listing = client.get(f"{inv}").json()
    assert len(listing["reports"]) == 2


@pytest.mark.parametrize(
    "body", [{"title": ""}, {"title": "x" * 513}, {"title": "ok", "extra": 1}, {}]
)
def test_create_investigation_validation(client: TestClient, body: dict[str, Any]) -> None:
    assert client.post("/investigations", json=body).status_code == 422


def test_add_unknown_alerts_is_rejected_atomically(client: TestClient) -> None:
    [alert_id, *_] = import_phishing(client)
    inv = client.post("/investigations", json={"title": "case"}).json()["id"]
    unknown = "00000000-0000-0000-0000-000000000000"
    response = client.post(f"/investigations/{inv}/alerts", json={"alert_ids": [alert_id, unknown]})
    assert response.status_code == 422
    assert unknown in response.json()["detail"]
    assert client.get(f"/investigations/{inv}").json()["alert_count"] == 0


def test_investigation_listing_and_missing(client: TestClient) -> None:
    for title in ("a", "b", "c"):
        client.post("/investigations", json={"title": title})
    page = client.get("/investigations", params={"limit": 2}).json()
    assert page["total"] == 3
    assert len(page["items"]) == 2
    assert client.get("/investigations", params={"status": "analyzed"}).json()["total"] == 0
    missing = "/investigations/00000000-0000-0000-0000-000000000000"
    assert client.get(missing).status_code == 404
    assert client.get("/reports/00000000-0000-0000-0000-000000000000").status_code == 404


def test_analyze_validates_options(client: TestClient) -> None:
    inv = client.post("/investigations", json={"title": "case"}).json()["id"]
    assert (
        client.post(f"/investigations/{inv}/analyze", json={"window_minutes": -5}).status_code
        == 422
    )


def test_openapi_documents_every_endpoint(client: TestClient) -> None:
    paths = client.get("/openapi.json").json()["paths"]
    expected = {
        ("/alerts", "post"),
        ("/alerts", "get"),
        ("/alerts/{alert_id}", "get"),
        ("/indicators", "get"),
        ("/indicators/{indicator_id}", "get"),
        ("/indicators/{indicator_id}/enrich", "post"),
        ("/investigations", "post"),
        ("/investigations", "get"),
        ("/investigations/{investigation_id}", "get"),
        ("/investigations/{investigation_id}/alerts", "post"),
        ("/investigations/{investigation_id}/analyze", "post"),
        ("/investigations/{investigation_id}/reports", "post"),
        ("/reports/{report_id}", "get"),
    }
    assert expected <= {(p, m) for p, methods in paths.items() for m in methods}


def test_chunked_body_without_length_is_still_limited(client: TestClient) -> None:
    def chunks() -> Iterator[bytes]:
        yield b'{"title": "'
        for _ in range(10):
            yield b"x" * 10_000
        yield b'"}'

    response = client.post(
        "/alerts", content=chunks(), headers={"Content-Type": "application/json"}
    )
    assert response.status_code == 413


def test_stats_empty_then_populated(client: TestClient) -> None:
    empty = client.get("/stats").json()
    assert empty["total_alerts"] == 0
    assert empty["alerts_by_severity"] == {
        "informational": 0,
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }
    assert empty["recent_findings"] == []

    alert_ids = import_phishing(client)
    inv = client.post("/investigations", json={"title": "case"}).json()["id"]
    client.post(f"/investigations/{inv}/alerts", json={"alert_ids": alert_ids})
    client.post(f"/investigations/{inv}/analyze")

    stats = client.get("/stats").json()
    assert stats["total_alerts"] == 3
    assert stats["alerts_by_severity"]["medium"] == 2
    assert stats["alerts_by_severity"]["high"] == 1
    assert stats["alerts_by_source"] == {"email-gateway": 1, "proxy": 1, "edr": 1}
    assert stats["total_indicators"] == 6
    assert stats["investigations_by_status"] == {"analyzed": 1}
    assert stats["total_findings"] == 4
    assert stats["findings_by_severity"]["medium"] == 4
    assert len(stats["recent_alerts"]) == 3
    titles = {f["title"] for f in stats["recent_findings"]}
    assert "Executable run from a user's Downloads or Temp folder" in titles
    assert all(f["investigation_id"] == inv for f in stats["recent_findings"])


def test_stats_requires_api_key_when_configured() -> None:
    with make_client(api_key=API_KEY) as c:
        assert c.get("/stats").status_code == 401
