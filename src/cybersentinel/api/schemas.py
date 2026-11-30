"""Request and response models for the REST API.

These are deliberately separate from the ORM rows: the API exposes a stable,
documented shape and never leaks internal columns by accident.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from cybersentinel.attack.mapping import TechniqueMapping
from cybersentinel.correlation.models import CorrelationResult
from cybersentinel.enrichment.models import EnrichmentResult
from cybersentinel.storage.models import (
    AlertRow,
    DetectionResultRow,
    IndicatorRow,
    InvestigationRow,
    ReportRow,
)


def _utc(value: datetime) -> datetime:
    """SQLite returns naive datetimes; CyberSentinel stores UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _utc_opt(value: datetime | None) -> datetime | None:
    return None if value is None else _utc(value)


class Page[T](BaseModel):
    items: list[T]
    total: int
    limit: int
    offset: int


class ErrorDetail(BaseModel):
    field: str
    message: str


class ErrorResponse(BaseModel):
    detail: str
    errors: list[ErrorDetail] = []


# --- alerts ------------------------------------------------------------------


class AlertSummary(BaseModel):
    id: uuid.UUID
    source_alert_id: str | None
    timestamp: datetime
    source: str
    severity: str
    title: str
    host: str | None
    user: str | None

    @classmethod
    def of(cls, row: AlertRow) -> AlertSummary:
        return cls(
            id=uuid.UUID(row.id),
            source_alert_id=row.source_alert_id,
            timestamp=_utc(row.timestamp),
            source=row.source,
            severity=row.severity,
            title=row.title,
            host=row.host,
            user=row.user,
        )


class AlertIndicatorOut(BaseModel):
    indicator_id: uuid.UUID
    type: str
    value: str
    fields: list[str]
    defanged: bool


class DetectionOut(BaseModel):
    id: uuid.UUID
    investigation_id: uuid.UUID
    alert_id: uuid.UUID
    rule_id: str
    outcome: str
    severity: str
    confidence: str
    confidence_reason: str
    explanation: str
    evidence: list[dict[str, Any]]
    missing_information: list[str]
    recommendations: list[str]
    attack_techniques: list[str]
    evaluated_at: datetime

    @classmethod
    def of(cls, row: DetectionResultRow) -> DetectionOut:
        return cls(
            id=uuid.UUID(row.id),
            investigation_id=uuid.UUID(row.investigation_id),
            alert_id=uuid.UUID(row.alert_id),
            rule_id=row.rule_id,
            outcome=row.outcome,
            severity=row.severity,
            confidence=row.confidence,
            confidence_reason=row.confidence_reason,
            explanation=row.explanation,
            evidence=row.evidence,
            missing_information=row.missing_information,
            recommendations=row.recommendations,
            attack_techniques=row.attack_techniques,
            evaluated_at=_utc(row.evaluated_at),
        )


class AlertDetail(AlertSummary):
    description: str | None
    process_name: str | None
    parent_process_name: str | None
    command_line: str | None
    source_ip: str | None
    destination_ip: str | None
    destination_port: int | None
    domain: str | None
    file_hash: str | None
    tags: list[str]
    fingerprint: str
    ingested_at: datetime
    ingestion_notes: list[str]
    raw: dict[str, Any]
    indicators: list[AlertIndicatorOut]
    detections: list[DetectionOut]

    @classmethod
    def of_detail(cls, row: AlertRow, detections: list[DetectionResultRow]) -> AlertDetail:
        return cls(
            **AlertSummary.of(row).model_dump(),
            description=row.description,
            process_name=row.process_name,
            parent_process_name=row.parent_process_name,
            command_line=row.command_line,
            source_ip=row.source_ip,
            destination_ip=row.destination_ip,
            destination_port=row.destination_port,
            domain=row.domain,
            file_hash=row.file_hash,
            tags=row.tags,
            fingerprint=row.fingerprint,
            ingested_at=_utc(row.ingested_at),
            ingestion_notes=row.ingestion_notes,
            raw=row.raw,
            indicators=[
                AlertIndicatorOut(
                    indicator_id=uuid.UUID(link.indicator.id),
                    type=link.indicator.type,
                    value=link.indicator.value,
                    fields=link.fields,
                    defanged=link.defanged,
                )
                for link in row.indicator_links
            ],
            detections=[DetectionOut.of(d) for d in detections],
        )


class AlertImported(BaseModel):
    created: bool  # False when the same original event was already stored
    alert: AlertDetail


# --- indicators --------------------------------------------------------------


class IndicatorSummaryOut(BaseModel):
    id: uuid.UUID
    type: str
    value: str
    ip_scope: str | None
    validation_status: str
    first_observed: datetime
    last_observed: datetime
    alert_count: int

    @classmethod
    def of(cls, row: IndicatorRow) -> IndicatorSummaryOut:
        return cls(
            id=uuid.UUID(row.id),
            type=row.type,
            value=row.value,
            ip_scope=row.ip_scope,
            validation_status=row.validation_status,
            first_observed=_utc(row.first_observed),
            last_observed=_utc(row.last_observed),
            alert_count=len(row.alert_links),
        )


class IndicatorDetail(IndicatorSummaryOut):
    alerts: list[AlertSummary]
    enrichment_history: list[EnrichmentResult]


class EnrichRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    providers: list[str] | None = Field(default=None, max_length=5)
    force: bool = False


# --- investigations ----------------------------------------------------------


class InvestigationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(min_length=1, max_length=512)


class InvestigationSummary(BaseModel):
    id: uuid.UUID
    title: str
    status: str
    created_at: datetime
    updated_at: datetime
    analyzed_at: datetime | None
    alert_count: int

    @classmethod
    def of(cls, row: InvestigationRow) -> InvestigationSummary:
        return cls(
            id=uuid.UUID(row.id),
            title=row.title,
            status=row.status,
            created_at=_utc(row.created_at),
            updated_at=_utc(row.updated_at),
            analyzed_at=_utc_opt(row.analyzed_at),
            alert_count=len(row.alert_links),
        )


class ReportMeta(BaseModel):
    id: uuid.UUID
    investigation_id: uuid.UUID
    format: str
    generated_at: datetime
    sha256: str
    size_bytes: int
    content_url: str

    @classmethod
    def of(cls, row: ReportRow) -> ReportMeta:
        return cls(
            id=uuid.UUID(row.id),
            investigation_id=uuid.UUID(row.investigation_id),
            format=row.format,
            generated_at=_utc(row.generated_at),
            sha256=row.sha256,
            size_bytes=row.size_bytes,
            content_url=f"/reports/{row.id}/content",
        )


class TimelineEntryOut(BaseModel):
    alert_id: uuid.UUID
    timestamp: datetime
    title: str
    source: str
    host: str | None
    user: str | None
    rule_ids: list[str]


class AnalysisOverview(BaseModel):
    analyzed_at: datetime
    providers: list[str]
    enrichment: list[EnrichmentResult]
    correlation: CorrelationResult
    attack_version: str
    attack_mappings: list[TechniqueMapping]
    timeline: list[TimelineEntryOut]


class InvestigationDetail(InvestigationSummary):
    alerts: list[AlertSummary]
    findings: list[DetectionOut]
    analysis: AnalysisOverview | None
    reports: list[ReportMeta]


class AddAlertsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_ids: list[uuid.UUID] = Field(min_length=1, max_length=1000)


class AddAlertsResponse(BaseModel):
    added: list[uuid.UUID]
    already_linked: list[uuid.UUID]


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    providers: list[str] | None = Field(default=None, max_length=5)
    enrich: bool = True
    window_minutes: int = Field(default=60, ge=0, le=7 * 24 * 60)


class ReportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: Literal["json", "markdown"] = "markdown"


class RecentFinding(BaseModel):
    id: uuid.UUID
    rule_id: str
    title: str
    severity: str
    confidence: str
    investigation_id: uuid.UUID
    alert_id: uuid.UUID
    alert_title: str
    host: str | None
    evaluated_at: datetime


class DashboardStats(BaseModel):
    """Counts and recent activity for the dashboard, all computed from stored
    data. Severity buckets always include every level (zero if none)."""

    total_alerts: int
    alerts_by_severity: dict[str, int]
    alerts_by_source: dict[str, int]
    total_indicators: int
    indicators_by_type: dict[str, int]
    total_investigations: int
    investigations_by_status: dict[str, int]
    total_findings: int
    findings_by_severity: dict[str, int]
    recent_alerts: list[AlertSummary]
    recent_findings: list[RecentFinding]


class Health(BaseModel):
    status: Literal["ok"] = "ok"
    version: str
