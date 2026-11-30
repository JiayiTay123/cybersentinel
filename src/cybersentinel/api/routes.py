"""REST endpoints. Each handler validates input, calls the service layer and
converts the result to a response schema; no business logic lives here."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC
from typing import Annotated, Any

from fastapi import APIRouter, Body, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from cybersentinel import __version__, service
from cybersentinel.api.schemas import (
    AddAlertsRequest,
    AddAlertsResponse,
    AlertDetail,
    AlertImported,
    AlertSummary,
    AnalysisOverview,
    AnalyzeRequest,
    DashboardStats,
    DetectionOut,
    EnrichRequest,
    ErrorResponse,
    Health,
    IndicatorDetail,
    IndicatorSummaryOut,
    InvestigationCreate,
    InvestigationDetail,
    InvestigationSummary,
    Page,
    RecentFinding,
    ReportCreate,
    ReportMeta,
    TimelineEntryOut,
)
from cybersentinel.api.security import require_api_key
from cybersentinel.config import Settings
from cybersentinel.enrichment.models import EnrichmentResult
from cybersentinel.ingestion.models import Severity
from cybersentinel.ioc.models import IndicatorType
from cybersentinel.storage import repository as repo
from cybersentinel.storage.models import DetectionResultRow, InvestigationRow

ERRORS: dict[int | str, dict[str, Any]] = {
    code: {"model": ErrorResponse} for code in (401, 404, 409, 413, 422)
}


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.sessions() as session:
        yield session


def get_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


SessionDep = Annotated[Session, Depends(get_session)]
SettingsDep = Annotated[Settings, Depends(get_settings)]
Limit = Annotated[int, Query(ge=1, le=500, description="page size")]
Offset = Annotated[int, Query(ge=0, description="items to skip")]

public = APIRouter()
api = APIRouter(dependencies=[Depends(require_api_key)], responses=ERRORS)


@public.get("/health", response_model=Health, tags=["meta"])
def health() -> Health:
    return Health(version=__version__)


# --- dashboard ---------------------------------------------------------------


@api.get("/stats", response_model=DashboardStats, tags=["meta"])
def stats(session: SessionDep) -> DashboardStats:
    counts = repo.dashboard_counts(session)
    by_level = {level.value: 0 for level in Severity}
    return DashboardStats(
        total_alerts=sum(counts["alerts_by_severity"].values()),
        alerts_by_severity={**by_level, **counts["alerts_by_severity"]},
        alerts_by_source=counts["alerts_by_source"],
        total_indicators=sum(counts["indicators_by_type"].values()),
        indicators_by_type=counts["indicators_by_type"],
        total_investigations=sum(counts["investigations_by_status"].values()),
        investigations_by_status=counts["investigations_by_status"],
        total_findings=sum(counts["findings_by_severity"].values()),
        findings_by_severity={**by_level, **counts["findings_by_severity"]},
        recent_alerts=[AlertSummary.of(a) for a in repo.recent_alerts(session, 8)],
        recent_findings=[
            RecentFinding(
                id=uuid.UUID(d.id),
                rule_id=d.rule_id,
                title=rule.title,
                severity=d.severity,
                confidence=d.confidence,
                investigation_id=uuid.UUID(d.investigation_id),
                alert_id=uuid.UUID(d.alert_id),
                alert_title=alert.title,
                host=alert.host,
                evaluated_at=d.evaluated_at
                if d.evaluated_at.tzinfo
                else d.evaluated_at.replace(tzinfo=UTC),
            )
            for d, rule, alert in repo.recent_findings(session, 10)
        ],
    )


# --- alerts ------------------------------------------------------------------


@api.post("/alerts", response_model=AlertImported, status_code=201, tags=["alerts"])
def import_alert(
    session: SessionDep,
    settings: SettingsDep,
    response: Response,
    record: Annotated[dict[str, Any], Body(description="one alert as a JSON object")],
) -> AlertImported:
    """Validate, normalise and store one alert. Re-submitting the same
    original event returns the stored alert with ``created: false`` (200)."""
    alert, created = service.import_alert(session, record, settings)
    if not created:
        response.status_code = status.HTTP_200_OK
    row = repo.get_alert(session, str(alert.alert_id))
    assert row is not None  # noqa: S101 - just stored or found
    return AlertImported(created=created, alert=_alert_detail(session, row))


@api.get("/alerts", response_model=Page[AlertSummary], tags=["alerts"])
def list_alerts(
    session: SessionDep,
    limit: Limit = 50,
    offset: Offset = 0,
    severity: Severity | None = None,
    host: Annotated[str | None, Query(max_length=255)] = None,
    source: Annotated[str | None, Query(max_length=128)] = None,
) -> Page[AlertSummary]:
    rows, total = repo.list_alerts(
        session,
        limit=limit,
        offset=offset,
        severity=severity.value if severity else None,
        host=host,
        source=source,
    )
    return Page(items=[AlertSummary.of(r) for r in rows], total=total, limit=limit, offset=offset)


@api.get("/alerts/{alert_id}", response_model=AlertDetail, tags=["alerts"])
def get_alert(session: SessionDep, alert_id: uuid.UUID) -> AlertDetail:
    row = repo.get_alert(session, str(alert_id))
    if row is None:
        raise service.NotFoundError("alert", str(alert_id))
    return _alert_detail(session, row)


def _alert_detail(session: Session, row: Any) -> AlertDetail:
    detections = list(
        session.query(DetectionResultRow).filter(DetectionResultRow.alert_id == row.id)
    )
    return AlertDetail.of_detail(row, detections)


# --- indicators --------------------------------------------------------------


@api.get("/indicators", response_model=Page[IndicatorSummaryOut], tags=["indicators"])
def list_indicators(
    session: SessionDep,
    limit: Limit = 50,
    offset: Offset = 0,
    type: IndicatorType | None = None,
) -> Page[IndicatorSummaryOut]:
    rows, total = repo.list_indicators(
        session, limit=limit, offset=offset, type_=type.value if type else None
    )
    return Page(
        items=[IndicatorSummaryOut.of(r) for r in rows], total=total, limit=limit, offset=offset
    )


@api.get("/indicators/{indicator_id}", response_model=IndicatorDetail, tags=["indicators"])
def get_indicator(session: SessionDep, indicator_id: uuid.UUID) -> IndicatorDetail:
    row = repo.get_indicator(session, str(indicator_id))
    if row is None:
        raise service.NotFoundError("indicator", str(indicator_id))
    return IndicatorDetail(
        **IndicatorSummaryOut.of(row).model_dump(),
        alerts=[AlertSummary.of(link.alert) for link in row.alert_links],
        enrichment_history=[service.enrichment_from_row(e) for e in row.enrichments],
    )


@api.post(
    "/indicators/{indicator_id}/enrich",
    response_model=list[EnrichmentResult],
    tags=["indicators"],
)
def enrich_indicator(
    session: SessionDep,
    settings: SettingsDep,
    indicator_id: uuid.UUID,
    request: Annotated[EnrichRequest | None, Body()] = None,
) -> list[EnrichmentResult]:
    """Look the indicator up with threat-intelligence providers (default:
    the server's configured providers). Results under 24 h old are reused
    unless ``force`` is true."""
    body = request or EnrichRequest()
    return service.enrich_indicator(
        session,
        str(indicator_id),
        body.providers or list(settings.enrichment_providers),
        force=body.force,
    )


# --- investigations ----------------------------------------------------------


@api.post(
    "/investigations", response_model=InvestigationSummary, status_code=201, tags=["investigations"]
)
def create_investigation(session: SessionDep, body: InvestigationCreate) -> InvestigationSummary:
    return InvestigationSummary.of(service.create_investigation(session, body.title))


@api.get("/investigations", response_model=Page[InvestigationSummary], tags=["investigations"])
def list_investigations(
    session: SessionDep,
    limit: Limit = 50,
    offset: Offset = 0,
    status_filter: Annotated[str | None, Query(alias="status", max_length=16)] = None,
) -> Page[InvestigationSummary]:
    rows, total = repo.list_investigations(
        session, limit=limit, offset=offset, status=status_filter
    )
    return Page(
        items=[InvestigationSummary.of(r) for r in rows], total=total, limit=limit, offset=offset
    )


@api.get(
    "/investigations/{investigation_id}",
    response_model=InvestigationDetail,
    tags=["investigations"],
)
def get_investigation(session: SessionDep, investigation_id: uuid.UUID) -> InvestigationDetail:
    row = repo.get_investigation(session, str(investigation_id))
    if row is None:
        raise service.NotFoundError("investigation", str(investigation_id))
    return _investigation_detail(row)


def _investigation_detail(row: InvestigationRow) -> InvestigationDetail:
    analysis = service.stored_analysis(row)
    overview = None
    if analysis is not None:
        rules_by_alert: dict[uuid.UUID, list[str]] = {}
        for finding in analysis.findings:
            rules_by_alert.setdefault(finding.alert_id, []).append(finding.rule_id)
        overview = AnalysisOverview(
            analyzed_at=analysis.finished_at,
            providers=sorted({r.provider for r in analysis.enrichment}),
            enrichment=analysis.enrichment,
            correlation=analysis.correlation,
            attack_version=analysis.attack_version,
            attack_mappings=analysis.attack_mappings,
            timeline=[
                TimelineEntryOut(
                    alert_id=a.alert_id,
                    timestamp=a.timestamp,
                    title=a.title,
                    source=a.source,
                    host=a.host,
                    user=a.user,
                    rule_ids=rules_by_alert.get(a.alert_id, []),
                )
                for a in sorted(analysis.alerts, key=lambda a: a.timestamp)
            ],
        )
    alerts = sorted((link.alert for link in row.alert_links), key=lambda a: a.timestamp)
    return InvestigationDetail(
        **InvestigationSummary.of(row).model_dump(),
        alerts=[AlertSummary.of(a) for a in alerts],
        findings=[DetectionOut.of(d) for d in row.detections],
        analysis=overview,
        reports=[ReportMeta.of(r) for r in row.reports],
    )


@api.post(
    "/investigations/{investigation_id}/alerts",
    response_model=AddAlertsResponse,
    tags=["investigations"],
)
def add_alerts(
    session: SessionDep, investigation_id: uuid.UUID, body: AddAlertsRequest
) -> AddAlertsResponse:
    requested = [str(a) for a in dict.fromkeys(body.alert_ids)]
    added = service.add_alerts(session, str(investigation_id), requested)
    return AddAlertsResponse(
        added=[uuid.UUID(a) for a in added],
        already_linked=[uuid.UUID(a) for a in requested if a not in added],
    )


@api.post(
    "/investigations/{investigation_id}/analyze",
    response_model=InvestigationDetail,
    tags=["investigations"],
)
def analyze_investigation(
    session: SessionDep,
    settings: SettingsDep,
    request: Request,
    investigation_id: uuid.UUID,
    body: Annotated[AnalyzeRequest | None, Body()] = None,
) -> InvestigationDetail:
    """Run the full pipeline over the investigation's alerts and store the
    findings and analysis. Replaces any previous analysis."""
    options = body or AnalyzeRequest()
    service.analyze_investigation(
        session,
        str(investigation_id),
        providers=options.providers or list(settings.enrichment_providers),
        enrich=options.enrich,
        window_minutes=options.window_minutes,
        rules=request.app.state.rules,
    )
    row = repo.get_investigation(session, str(investigation_id))
    assert row is not None  # noqa: S101 - analysed above
    return _investigation_detail(row)


# --- reports -----------------------------------------------------------------


@api.post(
    "/investigations/{investigation_id}/reports",
    response_model=ReportMeta,
    status_code=201,
    tags=["reports"],
)
def create_report(
    session: SessionDep,
    investigation_id: uuid.UUID,
    body: Annotated[ReportCreate | None, Body()] = None,
) -> ReportMeta:
    fmt = (body or ReportCreate()).format
    return ReportMeta.of(service.generate_report(session, str(investigation_id), fmt))


@api.get("/reports/{report_id}", response_model=ReportMeta, tags=["reports"])
def get_report(session: SessionDep, report_id: uuid.UUID) -> ReportMeta:
    return ReportMeta.of(service.get_report(session, str(report_id)))


@api.get(
    "/reports/{report_id}/content",
    tags=["reports"],
    response_class=Response,
    responses={200: {"content": {"text/markdown": {}, "application/json": {}}}},
)
def get_report_content(session: SessionDep, report_id: uuid.UUID) -> Response:
    """Download the report. Served as an attachment so browsers save it
    rather than render it."""
    row = service.get_report(session, str(report_id))
    media_type, extension = (
        ("application/json", "json") if row.format == "json" else ("text/markdown", "md")
    )
    filename = f"cybersentinel-report-{row.id}.{extension}"
    return Response(
        content=row.content,
        media_type=f"{media_type}; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-SHA256": row.sha256,
        },
    )
