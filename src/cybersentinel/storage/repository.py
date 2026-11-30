"""Persistence operations and domain <-> row conversion.

Every query uses SQLAlchemy expressions with bound parameters; no SQL is
assembled from strings, so user-supplied filter values cannot inject SQL.
Functions add to the session but do not commit: the caller (service layer)
owns the transaction.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from cybersentinel.detection.models import DetectionResult, DetectionRule
from cybersentinel.enrichment.models import EnrichmentResult
from cybersentinel.ingestion.models import Alert
from cybersentinel.ioc.models import Indicator, IndicatorType, IPScope, Observation
from cybersentinel.storage.models import (
    AlertIndicatorRow,
    AlertRow,
    DetectionResultRow,
    DetectionRuleRow,
    EnrichmentRow,
    IndicatorRow,
    InvestigationAlertRow,
    InvestigationRow,
    ReportRow,
)


def _utc(value: datetime) -> datetime:
    """SQLite returns naive datetimes; values were stored as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _page(session: Session, query: Select[Any], limit: int, offset: int) -> tuple[list[Any], int]:
    total = session.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
    rows = list(session.scalars(query.limit(limit).offset(offset)))
    return rows, int(total or 0)


# --- alerts ------------------------------------------------------------------


def alert_to_row(alert: Alert) -> AlertRow:
    return AlertRow(
        id=str(alert.alert_id),
        source_alert_id=alert.source_alert_id,
        timestamp=alert.timestamp,
        source=alert.source,
        severity=alert.severity.value,
        title=alert.title,
        description=alert.description,
        host=alert.host,
        user=alert.user,
        process_name=alert.process_name,
        parent_process_name=alert.parent_process_name,
        command_line=alert.command_line,
        source_ip=str(alert.source_ip) if alert.source_ip else None,
        destination_ip=str(alert.destination_ip) if alert.destination_ip else None,
        destination_port=alert.destination_port,
        domain=alert.domain,
        file_hash=alert.file_hash,
        tags=list(alert.tags),
        raw=alert.raw,
        fingerprint=alert.fingerprint,
        ingested_at=alert.ingested_at,
        ingestion_notes=list(alert.ingestion_notes),
    )


def row_to_alert(row: AlertRow) -> Alert:
    return Alert.model_validate(
        {
            "alert_id": row.id,
            "source_alert_id": row.source_alert_id,
            "timestamp": _utc(row.timestamp),
            "source": row.source,
            "severity": row.severity,
            "title": row.title,
            "description": row.description,
            "host": row.host,
            "user": row.user,
            "process_name": row.process_name,
            "parent_process_name": row.parent_process_name,
            "command_line": row.command_line,
            "source_ip": row.source_ip,
            "destination_ip": row.destination_ip,
            "destination_port": row.destination_port,
            "domain": row.domain,
            "file_hash": row.file_hash,
            "tags": row.tags,
            "raw": row.raw,
            "fingerprint": row.fingerprint,
            "ingested_at": _utc(row.ingested_at),
            "ingestion_notes": row.ingestion_notes,
        }
    )


def find_alert_by_fingerprint(session: Session, fingerprint: str) -> AlertRow | None:
    return session.scalar(select(AlertRow).where(AlertRow.fingerprint == fingerprint))


def get_alert(session: Session, alert_id: str) -> AlertRow | None:
    return session.get(AlertRow, alert_id)


def get_alerts(session: Session, alert_ids: Iterable[str]) -> list[AlertRow]:
    ids = list(alert_ids)
    return list(session.scalars(select(AlertRow).where(AlertRow.id.in_(ids)))) if ids else []


def list_alerts(
    session: Session,
    *,
    limit: int,
    offset: int,
    severity: str | None = None,
    host: str | None = None,
    source: str | None = None,
) -> tuple[list[AlertRow], int]:
    query = select(AlertRow).order_by(AlertRow.timestamp.desc(), AlertRow.id)
    if severity:
        query = query.where(AlertRow.severity == severity)
    if host:
        query = query.where(AlertRow.host == host.lower())
    if source:
        query = query.where(AlertRow.source == source.lower())
    return _page(session, query, limit, offset)


def add_alert(session: Session, alert: Alert, observations: Sequence[Observation]) -> AlertRow:
    """Store a new alert with its indicator associations."""
    row = alert_to_row(alert)
    session.add(row)
    for obs in observations:
        indicator = upsert_indicator(session, obs.indicator, obs.observed_at)
        session.add(
            AlertIndicatorRow(
                alert=row,
                indicator=indicator,
                fields=list(obs.fields),
                defanged=obs.defanged,
            )
        )
    return row


# --- indicators --------------------------------------------------------------


def find_indicator(session: Session, indicator: Indicator) -> IndicatorRow | None:
    return session.scalar(
        select(IndicatorRow).where(
            IndicatorRow.type == indicator.type.value, IndicatorRow.value == indicator.value
        )
    )


def upsert_indicator(session: Session, indicator: Indicator, observed_at: datetime) -> IndicatorRow:
    row = find_indicator(session, indicator)
    if row is None:
        row = IndicatorRow(
            id=str(uuid.uuid4()),
            type=indicator.type.value,
            value=indicator.value,
            ip_scope=indicator.ip_scope.value if indicator.ip_scope else None,
            first_observed=observed_at,
            last_observed=observed_at,
        )
        session.add(row)
        session.flush()  # make it visible to later lookups in this transaction
        return row
    row.first_observed = min(_utc(row.first_observed), observed_at)
    row.last_observed = max(_utc(row.last_observed), observed_at)
    return row


def row_to_indicator(row: IndicatorRow) -> Indicator:
    return Indicator(
        type=IndicatorType(row.type),
        value=row.value,
        ip_scope=IPScope(row.ip_scope) if row.ip_scope else None,
    )


def get_indicator(session: Session, indicator_id: str) -> IndicatorRow | None:
    return session.get(IndicatorRow, indicator_id)


def list_indicators(
    session: Session, *, limit: int, offset: int, type_: str | None = None
) -> tuple[list[IndicatorRow], int]:
    query = select(IndicatorRow).order_by(IndicatorRow.last_observed.desc(), IndicatorRow.id)
    if type_:
        query = query.where(IndicatorRow.type == type_)
    return _page(session, query, limit, offset)


def add_enrichment(
    session: Session, indicator: IndicatorRow, result: EnrichmentResult
) -> EnrichmentRow:
    row = EnrichmentRow(
        id=str(uuid.uuid4()),
        indicator=indicator,
        provider=result.provider,
        status=result.status.value,
        assessment=result.assessment.value,
        summary=result.summary,
        detections=result.detections,
        suspicious=result.suspicious,
        total_sources=result.total_sources,
        categories=list(result.categories),
        tags=list(result.tags),
        reference=result.reference,
        details=result.details,
        error=result.error,
        provider_last_analysis=result.provider_last_analysis,
        looked_up_at=result.looked_up_at,
        from_cache=result.from_cache,
    )
    session.add(row)
    return row


# --- rules -------------------------------------------------------------------


def sync_rules(session: Session, rules: Iterable[DetectionRule]) -> None:
    """Upsert rule metadata so stored findings can reference their rule."""
    for rule in rules:
        row = session.get(DetectionRuleRow, rule.id) or DetectionRuleRow(id=rule.id)
        row.title = rule.title
        row.description = rule.description
        row.rationale = rule.rationale
        row.severity = rule.severity.value
        row.requirements = {
            "required": [c.model_dump(mode="json") for c in rule.required],
            "corroborating": [c.model_dump(mode="json") for c in rule.corroborating],
        }
        row.attack_mappings = [m.model_dump(mode="json") for m in rule.attack]
        session.add(row)


# --- investigations ----------------------------------------------------------


def create_investigation(session: Session, title: str) -> InvestigationRow:
    now = datetime.now(UTC)
    row = InvestigationRow(
        id=str(uuid.uuid4()), title=title, status="open", created_at=now, updated_at=now
    )
    session.add(row)
    return row


def get_investigation(session: Session, investigation_id: str) -> InvestigationRow | None:
    return session.get(InvestigationRow, investigation_id)


def list_investigations(
    session: Session, *, limit: int, offset: int, status: str | None = None
) -> tuple[list[InvestigationRow], int]:
    query = select(InvestigationRow).order_by(
        InvestigationRow.created_at.desc(), InvestigationRow.id
    )
    if status:
        query = query.where(InvestigationRow.status == status)
    return _page(session, query, limit, offset)


def link_alerts(
    session: Session, investigation: InvestigationRow, alert_ids: Iterable[str]
) -> list[str]:
    """Associate alerts; returns the IDs that were newly linked."""
    existing = {link.alert_id for link in investigation.alert_links}
    added = []
    now = datetime.now(UTC)
    for alert_id in alert_ids:
        if alert_id in existing:
            continue
        investigation.alert_links.append(InvestigationAlertRow(alert_id=alert_id, added_at=now))
        existing.add(alert_id)
        added.append(alert_id)
    if added:
        investigation.updated_at = now
    return added


def replace_detections(
    session: Session, investigation: InvestigationRow, findings: Iterable[DetectionResult]
) -> None:
    investigation.detections.clear()
    session.flush()
    for f in findings:
        investigation.detections.append(
            DetectionResultRow(
                id=str(f.result_id),
                alert_id=str(f.alert_id),
                rule_id=f.rule_id,
                severity=f.severity.value,
                confidence=f.confidence.value,
                confidence_reason=f.confidence_reason,
                explanation=f.reason,
                evidence=[e.model_dump(mode="json") for e in f.evidence],
                missing_information=list(f.missing_information),
                recommendations=list(f.recommendations),
                attack_techniques=list(f.attack_techniques),
                evaluated_at=f.evaluated_at,
            )
        )


def add_report(
    session: Session, investigation: InvestigationRow, report_id: str, fmt: str,
    content: str, sha256: str, generated_at: datetime,
) -> ReportRow:  # fmt: skip
    row = ReportRow(
        id=report_id,
        investigation=investigation,
        format=fmt,
        generated_at=generated_at,
        content=content,
        sha256=sha256,
        size_bytes=len(content.encode("utf-8")),
    )
    session.add(row)
    return row


def get_report(session: Session, report_id: str) -> ReportRow | None:
    return session.get(ReportRow, report_id)


# --- dashboard statistics ----------------------------------------------------


def _counts(session: Session, column: Any) -> dict[str, int]:
    rows = session.execute(select(column, func.count()).group_by(column)).all()
    return {str(key): int(count) for key, count in rows}


def dashboard_counts(session: Session) -> dict[str, dict[str, int]]:
    """Aggregate counts computed by the database (GROUP BY), not in Python."""
    return {
        "alerts_by_severity": _counts(session, AlertRow.severity),
        "alerts_by_source": _counts(session, AlertRow.source),
        "indicators_by_type": _counts(session, IndicatorRow.type),
        "investigations_by_status": _counts(session, InvestigationRow.status),
        "findings_by_severity": _counts(session, DetectionResultRow.severity),
    }


def recent_alerts(session: Session, limit: int) -> list[AlertRow]:
    return list(session.scalars(select(AlertRow).order_by(AlertRow.timestamp.desc()).limit(limit)))


def recent_findings(
    session: Session, limit: int
) -> list[tuple[DetectionResultRow, DetectionRuleRow, AlertRow]]:
    query = (
        select(DetectionResultRow, DetectionRuleRow, AlertRow)
        .join(DetectionRuleRow, DetectionResultRow.rule_id == DetectionRuleRow.id)
        .join(AlertRow, DetectionResultRow.alert_id == AlertRow.id)
        .order_by(DetectionResultRow.evaluated_at.desc(), DetectionResultRow.id)
        .limit(limit)
    )
    return [(d, r, a) for d, r, a in session.execute(query).all()]
