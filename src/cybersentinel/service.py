"""Application services: the operations the REST API exposes.

Routes stay thin; each function here is one unit of work that validates
input with the domain modules, persists through the repository and commits.
Errors are raised as the exception types below, which the API maps to HTTP
status codes.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from cybersentinel.config import Settings
from cybersentinel.correlation import CorrelationSettings
from cybersentinel.detection import DetectionRule, load_rules
from cybersentinel.enrichment import Enricher, EnrichmentResult
from cybersentinel.enrichment.cache import CACHEABLE
from cybersentinel.ingestion import Alert, AlertValidationError, FieldIssue, normalise_alert
from cybersentinel.ioc import extract_from_alert
from cybersentinel.pipeline import AnalysisResult, PipelineOptions, analyze_alerts, build_providers
from cybersentinel.reporting import build_report, render
from cybersentinel.reporting.writer import ReportFormat
from cybersentinel.storage import repository as repo
from cybersentinel.storage.models import EnrichmentRow, InvestigationRow, ReportRow

ENRICHMENT_REUSE = timedelta(hours=24)


class ServiceError(Exception):
    """Base class for errors reported to API clients."""


class NotFoundError(ServiceError):
    def __init__(self, kind: str, identifier: str) -> None:
        super().__init__(f"{kind} {identifier} not found")


class ConflictError(ServiceError):
    """The request is valid but conflicts with the current state."""


class InvalidInputError(ServiceError):
    def __init__(self, message: str, issues: Sequence[FieldIssue] = ()) -> None:
        super().__init__(message)
        self.issues = list(issues)


# --- alerts ------------------------------------------------------------------


def import_alert(session: Session, record: Any, settings: Settings) -> tuple[Alert, bool]:
    """Validate and store one alert. Returns ``(alert, created)``; importing
    the same original event again returns the stored alert unchanged."""
    try:
        alert = normalise_alert(
            record, future_tolerance=timedelta(seconds=settings.future_tolerance_seconds)
        )
    except AlertValidationError as exc:
        raise InvalidInputError("alert failed validation", exc.issues) from exc
    return store_alert(session, alert)


def store_alert(session: Session, alert: Alert) -> tuple[Alert, bool]:
    """Store an already-validated alert (idempotent by event fingerprint)."""
    existing = repo.find_alert_by_fingerprint(session, alert.fingerprint)
    if existing is not None:
        return repo.row_to_alert(existing), False
    repo.add_alert(session, alert, extract_from_alert(alert)[0])
    session.commit()
    return alert, True


# --- enrichment --------------------------------------------------------------


def _recent(row: EnrichmentRow, provider: str, now: datetime) -> bool:
    looked_up = (
        row.looked_up_at if row.looked_up_at.tzinfo else row.looked_up_at.replace(tzinfo=UTC)
    )
    return (
        row.provider == provider
        and row.status in {s.value for s in CACHEABLE}
        and now - looked_up <= ENRICHMENT_REUSE
    )


def enrich_indicator(
    session: Session,
    indicator_id: str,
    providers: Sequence[str],
    *,
    force: bool = False,
) -> list[EnrichmentResult]:
    """Look an indicator up with each provider and store the results.

    A definitive result less than 24 hours old is reused instead of calling
    the provider again (``force`` overrides this), which protects API quotas.
    """
    row = repo.get_indicator(session, indicator_id)
    if row is None:
        raise NotFoundError("indicator", indicator_id)
    indicator = repo.row_to_indicator(row)
    try:
        provider_objects = build_providers(providers)
    except ValueError as exc:  # includes ConfigError (missing API key)
        raise InvalidInputError(str(exc)) from exc

    now = datetime.now(UTC)
    results: list[EnrichmentResult] = []
    for provider in provider_objects:
        cached = (
            None
            if force
            else next((e for e in row.enrichments if _recent(e, provider.name, now)), None)
        )
        if cached is not None:
            results.append(enrichment_from_row(cached, from_cache=True))
            continue
        [result] = Enricher([provider]).enrich(indicator)
        repo.add_enrichment(session, row, result)
        results.append(result)
    session.commit()
    return results


def enrichment_from_row(row: EnrichmentRow, *, from_cache: bool = False) -> EnrichmentResult:
    return EnrichmentResult.model_validate(
        {
            "indicator": repo.row_to_indicator(row.indicator),
            "provider": row.provider,
            "status": row.status,
            "assessment": row.assessment,
            "summary": row.summary,
            "looked_up_at": row.looked_up_at
            if row.looked_up_at.tzinfo
            else row.looked_up_at.replace(tzinfo=UTC),
            "from_cache": from_cache or row.from_cache,
            "detections": row.detections,
            "suspicious": row.suspicious,
            "total_sources": row.total_sources,
            "categories": row.categories,
            "tags": row.tags,
            "provider_last_analysis": row.provider_last_analysis,
            "reference": row.reference,
            "details": row.details,
            "error": row.error,
        }
    )


# --- investigations ----------------------------------------------------------


def _investigation(session: Session, investigation_id: str) -> InvestigationRow:
    row = repo.get_investigation(session, investigation_id)
    if row is None:
        raise NotFoundError("investigation", investigation_id)
    return row


def create_investigation(session: Session, title: str) -> InvestigationRow:
    row = repo.create_investigation(session, title)
    session.commit()
    return row


def add_alerts(session: Session, investigation_id: str, alert_ids: Sequence[str]) -> list[str]:
    """Link alerts to an investigation (all or nothing). Adding alerts after
    an analysis marks the investigation 'open' again: the stored analysis no
    longer covers every alert."""
    investigation = _investigation(session, investigation_id)
    known = {row.id for row in repo.get_alerts(session, alert_ids)}
    unknown = [a for a in dict.fromkeys(alert_ids) if a not in known]
    if unknown:
        raise InvalidInputError(f"unknown alert IDs: {', '.join(unknown)}")
    added = repo.link_alerts(session, investigation, alert_ids)
    if added and investigation.status == "analyzed":
        investigation.status = "open"
    session.commit()
    return added


def analyze_investigation(
    session: Session,
    investigation_id: str,
    *,
    providers: Sequence[str],
    enrich: bool = True,
    window_minutes: int = 60,
    rules: Sequence[DetectionRule] | None = None,
) -> AnalysisResult:
    investigation = _investigation(session, investigation_id)
    if not investigation.alert_links:
        raise ConflictError("investigation has no alerts; add alerts before analysing")
    alerts = [repo.row_to_alert(link.alert) for link in investigation.alert_links]
    options = PipelineOptions(
        providers=tuple(providers),
        enrich=enrich,
        correlation=CorrelationSettings(window=timedelta(minutes=window_minutes)),
    )
    try:
        result = analyze_alerts(alerts, options, rules=rules or load_rules())
    except ValueError as exc:  # provider configuration (e.g. missing API key)
        raise InvalidInputError(str(exc)) from exc

    # Keep enrichment history alongside the indicators (which already exist:
    # they were stored when the alerts were imported).
    for enrichment in result.enrichment:
        indicator_row = repo.find_indicator(session, enrichment.indicator)
        if indicator_row is not None:
            repo.add_enrichment(session, indicator_row, enrichment)
    repo.replace_detections(session, investigation, result.findings)
    investigation.analysis = result.model_dump(mode="json")
    investigation.status = "analyzed"
    investigation.analyzed_at = result.finished_at
    investigation.updated_at = result.finished_at
    session.commit()
    return result


def stored_analysis(investigation: InvestigationRow) -> AnalysisResult | None:
    if investigation.analysis is None:
        return None
    return AnalysisResult.model_validate(investigation.analysis)


def generate_report(session: Session, investigation_id: str, fmt: ReportFormat) -> ReportRow:
    investigation = _investigation(session, investigation_id)
    analysis = stored_analysis(investigation)
    if analysis is None or investigation.status != "analyzed":
        raise ConflictError("run the analysis (POST .../analyze) before generating a report")
    report = build_report(analysis)
    content = render(report, fmt)
    row = repo.add_report(
        session,
        investigation,
        str(report.report_id),
        fmt,
        content,
        hashlib.sha256(content.encode("utf-8")).hexdigest(),
        report.generated_at,
    )
    session.commit()
    return row


def get_report(session: Session, report_id: str) -> ReportRow:
    row = repo.get_report(session, report_id)
    if row is None:
        raise NotFoundError("report", report_id)
    return row
