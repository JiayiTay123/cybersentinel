"""Investigation report structure.

The report is organised so a reader can always tell **what was observed**
from **what CyberSentinel concluded**:

* ``facts`` - the input files (with hashes), the alerts as ingested, the
  indicators extracted, and what threat-intelligence providers returned.
  These are records of observations, not judgements.
* ``analysis`` - detection findings, correlation and ATT&CK mappings. These
  are automated conclusions, each with its reasoning and evidence.
* ``recommendations``, ``evidence_to_collect`` and ``limitations`` - what an
  analyst should do next and what the analysis cannot show.
* ``evidence_references`` - identifiers that tie every statement back to
  source data.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from cybersentinel.attack.mapping import TechniqueMapping
from cybersentinel.correlation.models import CorrelationResult
from cybersentinel.detection.models import DetectionResult
from cybersentinel.enrichment.models import EnrichmentResult
from cybersentinel.ingestion.errors import FieldIssue
from cybersentinel.ingestion.models import Severity
from cybersentinel.ioc.models import IndicatorType, IPScope, RejectedCandidate

REPORT_FORMAT_VERSION = "1.0"
STATUS_PENDING_REVIEW = "automated analysis complete - pending analyst review"


class IncidentSummary(BaseModel):
    investigation_id: uuid.UUID
    title: str
    severity: Severity | None
    severity_basis: str
    status: str = STATUS_PENDING_REVIEW
    observed_activity: list[str]  # factual statements
    key_conclusions: list[str]  # analytical statements


class InputFile(BaseModel):
    file: str
    sha256: str
    size_bytes: int
    records_read: int
    alerts_ingested: int
    invalid_records: int
    duplicates_skipped: int


class InvalidRecord(BaseModel):
    file: str
    location: str
    issues: list[FieldIssue]


class AlertFact(BaseModel):
    alert_id: uuid.UUID
    source_alert_id: str | None
    timestamp: datetime
    source: str
    reported_severity: Severity
    title: str
    host: str | None
    user: str | None
    process_name: str | None
    parent_process_name: str | None
    command_line: str | None  # truncated, see command_line_truncated
    command_line_truncated: bool
    source_ip: str | None
    destination_ip: str | None
    destination_port: int | None
    domain: str | None
    file_hash: str | None
    ingestion_notes: list[str]
    fingerprint: str


class IndicatorFact(BaseModel):
    type: IndicatorType
    value: str
    ip_scope: IPScope | None
    validation: str = "valid"
    alert_ids: list[uuid.UUID]
    fields: list[str]
    first_observed: datetime
    last_observed: datetime
    defanged_in_source: bool


class ObservedFacts(BaseModel):
    inputs: list[InputFile]
    alerts: list[AlertFact]
    invalid_records: list[InvalidRecord]
    indicators: list[IndicatorFact]
    rejected_candidates: list[RejectedCandidate]
    threat_intelligence: list[EnrichmentResult]


class TimelineItem(BaseModel):
    timestamp: datetime
    alert_id: uuid.UUID
    title: str
    source: str
    host: str | None
    user: str | None
    rule_ids: list[str]  # findings raised on this alert


class Analysis(BaseModel):
    findings: list[DetectionResult]
    correlation: CorrelationResult
    attack_version: str
    attack_mappings: list[TechniqueMapping]
    timeline: list[TimelineItem]


class Recommendation(BaseModel):
    text: str
    from_rules: list[str]


class EvidenceReferences(BaseModel):
    input_files: dict[str, str]  # file name -> SHA-256
    alerts: dict[str, str | None]  # CyberSentinel alert ID -> source alert ID
    alert_fingerprints: dict[str, str]
    enrichment_records: list[str]
    rules_triggered: list[str]
    rules_evaluated: list[str]
    attack_version: str
    attack_notice: str


class Reproducibility(BaseModel):
    tool_version: str
    analysis_started_at: datetime
    analysis_finished_at: datetime
    options: dict[str, Any]


class InvestigationReport(BaseModel):
    report_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    report_format_version: str = REPORT_FORMAT_VERSION
    generated_at: datetime
    generator: str
    summary: IncidentSummary
    facts: ObservedFacts
    analysis: Analysis
    recommendations: list[Recommendation]
    evidence_to_collect: list[Recommendation]
    limitations: list[str]
    evidence_references: EvidenceReferences
    reproducibility: Reproducibility
    disclaimers: list[str]
