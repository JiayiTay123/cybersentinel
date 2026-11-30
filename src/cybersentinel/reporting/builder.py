"""Build an InvestigationReport from a pipeline AnalysisResult.

Every statement in the summary is derived mechanically from the analysis,
so the report never says more than the evidence does. In particular:

* The report **severity** is the highest severity among triggered rules,
  i.e. the potential impact of the most serious finding. It is not a
  likelihood of compromise. With no findings, no severity is assigned.
* Recommendations and evidence gaps are taken from the rules that fired,
  de-duplicated, in order of finding severity.
* Limitations are generated from what actually happened during the run
  (synthetic enrichment, failed lookups, invalid records, assumed timezones),
  plus the limitations declared by the rules that fired.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

from cybersentinel import __version__
from cybersentinel.correlation.models import LinkStrength
from cybersentinel.enrichment.models import Assessment, LookupStatus
from cybersentinel.ingestion.models import Alert
from cybersentinel.pipeline import AnalysisResult
from cybersentinel.reporting.models import (
    AlertFact,
    Analysis,
    EvidenceReferences,
    IncidentSummary,
    IndicatorFact,
    InputFile,
    InvalidRecord,
    InvestigationReport,
    ObservedFacts,
    Recommendation,
    Reproducibility,
    TimelineItem,
)

MAX_COMMAND_LINE = 500
_ASSUMED_TZ_NOTE = "timestamp had no timezone; assumed UTC"

DISCLAIMERS = [
    "Automated analysis is decision support. Every finding requires analyst validation "
    "against the original events before any response action.",
    "Severity describes the potential impact of a finding if it is malicious; confidence "
    "describes how strongly the alert supports the rule. Neither is a probability of "
    "compromise.",
    "The absence of findings does not establish that activity is benign; it means none of "
    "the evaluated rules matched the available evidence.",
    "Threat-intelligence reputation is evidence about an indicator's history, not proof of "
    "malicious activity in this environment; an unknown indicator is not a benign one.",
]


def _fmt(ts: datetime) -> str:
    return f"{ts:%Y-%m-%d %H:%M:%S} UTC"


def _alert_fact(alert: Alert) -> AlertFact:
    command = alert.command_line
    truncated = bool(command and len(command) > MAX_COMMAND_LINE)
    return AlertFact(
        alert_id=alert.alert_id,
        source_alert_id=alert.source_alert_id,
        timestamp=alert.timestamp,
        source=alert.source,
        reported_severity=alert.severity,
        title=alert.title,
        host=alert.host,
        user=alert.user,
        process_name=alert.process_name,
        parent_process_name=alert.parent_process_name,
        command_line=command[:MAX_COMMAND_LINE] if command else None,
        command_line_truncated=truncated,
        source_ip=str(alert.source_ip) if alert.source_ip else None,
        destination_ip=str(alert.destination_ip) if alert.destination_ip else None,
        destination_port=alert.destination_port,
        domain=alert.domain,
        file_hash=alert.file_hash,
        ingestion_notes=list(alert.ingestion_notes),
        fingerprint=alert.fingerprint,
    )


def _dedupe(items: list[tuple[str, str]]) -> list[Recommendation]:
    merged: dict[str, list[str]] = {}
    for text, rule_id in items:
        rules = merged.setdefault(text, [])
        if rule_id not in rules:
            rules.append(rule_id)
    return [Recommendation(text=t, from_rules=r) for t, r in merged.items()]


def _observed_activity(result: AnalysisResult) -> list[str]:
    alerts = result.alerts
    lines: list[str] = []
    if not alerts:
        return ["No valid alerts were ingested."]
    first = min(a.timestamp for a in alerts)
    last = max(a.timestamp for a in alerts)
    sources = sorted({a.source for a in alerts})
    lines.append(
        f"{len(alerts)} alert(s) from {len(sources)} source(s) ({', '.join(sources)}) "
        f"between {_fmt(first)} and {_fmt(last)}."
    )
    hosts = sorted({a.host for a in alerts if a.host})
    users = sorted({a.user for a in alerts if a.user})
    if hosts:
        lines.append(f"Hosts involved: {', '.join(hosts)}.")
    if users:
        lines.append(f"Users involved: {', '.join(users)}.")
    counts = Counter(i.indicator.type.value for i in result.extraction.indicators)
    if counts:
        breakdown = ", ".join(f"{n} {t}" for t, n in sorted(counts.items()))
        lines.append(f"{sum(counts.values())} distinct indicator(s) extracted ({breakdown}).")
    if result.enrichment:
        assessments = Counter(r.assessment for r in result.enrichment)
        providers = ", ".join(sorted({r.provider for r in result.enrichment}))
        lines.append(
            f"{len(result.enrichment)} threat-intelligence result(s) from {providers}: "
            f"{assessments[Assessment.FLAGGED]} flagged, "
            f"{assessments[Assessment.NOT_FLAGGED]} not flagged, "
            f"{assessments[Assessment.UNKNOWN]} unknown."
        )
    invalid = sum(len(i.errors) for i in result.inputs)
    if invalid:
        lines.append(f"{invalid} input record(s) were invalid and not analysed.")
    return lines


def _key_conclusions(result: AnalysisResult, alerts: dict[str, Alert]) -> list[str]:
    lines = []
    for finding in result.findings:
        alert = alerts[str(finding.alert_id)]
        where = f" on {alert.host}" if alert.host else ""
        lines.append(
            f"{finding.rule_id} {finding.title}{where}: {finding.severity.value} severity, "
            f"{finding.confidence.value} confidence."
        )
    for group in result.correlation.groups:
        lines.append(f"Related activity ({group.strength.value}): {group.summary}.")
    techniques = sorted({(m.technique_id, m.technique_name) for m in result.attack_mappings})
    if techniques:
        names = "; ".join(f"{tid} {name}" for tid, name in techniques)
        lines.append(f"ATT&CK techniques supported by evidence: {names}.")
    if not lines:
        lines.append("No detection rule triggered and no related alerts were found.")
    return lines


def _title(result: AnalysisResult, alerts: dict[str, Alert]) -> str:
    if not result.findings:
        return f"No rule-based findings in {len(result.alerts)} alert(s)"
    top = result.findings[0]
    host = alerts[str(top.alert_id)].host
    title = top.title + (f" on {host}" if host else "")
    others = len(result.findings) - 1
    return title + (f" (+{others} other finding{'s' if others != 1 else ''})" if others else "")


def _limitations(result: AnalysisResult) -> list[str]:
    notes: list[str] = []
    providers = {r.provider for r in result.enrichment}
    if "mock" in providers:
        notes.append(
            "Threat-intelligence results from the 'mock' provider are SYNTHETIC demonstration "
            "data, not real intelligence."
        )
    if not result.options.enrich:
        notes.append("Threat-intelligence enrichment was disabled for this run.")
    statuses = Counter(r.status for r in result.enrichment)
    for status in (LookupStatus.ERROR, LookupStatus.RATE_LIMITED, LookupStatus.SKIPPED):
        if statuses[status]:
            notes.append(
                f"{statuses[status]} threat-intelligence lookup(s) ended with status "
                f"'{status.value}'; those indicators have unknown reputation."
            )
    invalid = sum(len(i.errors) for i in result.inputs)
    if invalid:
        notes.append(f"{invalid} invalid input record(s) were excluded from analysis.")
    assumed = sum(1 for a in result.alerts if _ASSUMED_TZ_NOTE in a.ingestion_notes)
    if assumed:
        notes.append(
            f"{assumed} alert(s) had no timezone and were assumed to be UTC; their position "
            "in the timeline may be wrong."
        )
    if any(g.strength is LinkStrength.POTENTIAL for g in result.correlation.groups):
        notes.append(
            "Some correlation groups rely on contextual links (same host or user) only; "
            "treat them as leads, not established relationships."
        )
    notes.append(
        f"Detection used {len(result.rules)} rule(s); activity outside their scope is not detected."
    )
    for finding in result.findings:
        for limitation in finding.limitations:
            text = f"{finding.rule_id}: {limitation}"
            if text not in notes:
                notes.append(text)
    return notes


def build_report(
    result: AnalysisResult, *, generated_at: datetime | None = None
) -> InvestigationReport:
    alerts = {str(a.alert_id): a for a in result.alerts}

    top = result.findings[0] if result.findings else None
    severity_basis = (
        f"highest severity among {len(result.findings)} triggered rule(s) "
        f"({top.rule_id}); describes potential impact, not likelihood"
        if top
        else "no detection rule triggered; severity not assigned"
    )

    rules_by_alert: dict[str, list[str]] = {}
    for finding in result.findings:
        rules_by_alert.setdefault(str(finding.alert_id), []).append(finding.rule_id)

    facts = ObservedFacts(
        inputs=[
            InputFile(
                file=i.source_file,
                sha256=i.source_sha256,
                size_bytes=i.source_bytes,
                records_read=i.records_read,
                alerts_ingested=len(i.alerts),
                invalid_records=len(i.errors),
                duplicates_skipped=len(i.duplicates),
            )
            for i in result.inputs
        ],
        alerts=[_alert_fact(a) for a in sorted(result.alerts, key=lambda a: a.timestamp)],
        invalid_records=[
            InvalidRecord(file=i.source_file, location=e.location, issues=e.issues)
            for i in result.inputs
            for e in i.errors
        ],
        indicators=[
            IndicatorFact(
                type=s.indicator.type,
                value=s.indicator.value,
                ip_scope=s.indicator.ip_scope,
                alert_ids=s.alert_ids,
                fields=s.fields,
                first_observed=s.first_observed,
                last_observed=s.last_observed,
                defanged_in_source=s.defanged,
            )
            for s in result.extraction.indicators
        ],
        rejected_candidates=result.extraction.rejected,
        threat_intelligence=result.enrichment,
    )

    analysis = Analysis(
        findings=result.findings,
        correlation=result.correlation,
        attack_version=result.attack_version,
        attack_mappings=result.attack_mappings,
        timeline=[
            TimelineItem(
                timestamp=a.timestamp,
                alert_id=a.alert_id,
                title=a.title,
                source=a.source,
                host=a.host,
                user=a.user,
                rule_ids=rules_by_alert.get(str(a.alert_id), []),
            )
            for a in sorted(result.alerts, key=lambda a: a.timestamp)
        ],
    )

    recommendations = [
        Recommendation(
            text="Validate each finding against the original events listed below before acting.",
            from_rules=[],
        ),
        *_dedupe([(text, f.rule_id) for f in result.findings for text in f.recommendations]),
    ]

    references = EvidenceReferences(
        input_files={i.source_file: i.source_sha256 for i in result.inputs},
        alerts={str(a.alert_id): a.source_alert_id for a in result.alerts},
        alert_fingerprints={str(a.alert_id): a.fingerprint for a in result.alerts},
        enrichment_records=[
            f"{r.provider}:{r.indicator.type.value}:{r.indicator.value} "
            f"status={r.status.value} at {r.looked_up_at:%Y-%m-%dT%H:%M:%SZ}"
            + (f" ref={r.reference}" if r.reference else "")
            for r in result.enrichment
        ],
        rules_triggered=sorted({f.rule_id for f in result.findings}),
        rules_evaluated=result.rules,
        attack_version=result.attack_version,
        attack_notice=result.attack_notice,
    )

    return InvestigationReport(
        generated_at=generated_at or datetime.now(UTC),
        generator=f"CyberSentinel {__version__}",
        summary=IncidentSummary(
            investigation_id=result.run_id,
            title=_title(result, alerts),
            severity=top.severity if top else None,
            severity_basis=severity_basis,
            observed_activity=_observed_activity(result),
            key_conclusions=_key_conclusions(result, alerts),
        ),
        facts=facts,
        analysis=analysis,
        recommendations=recommendations,
        evidence_to_collect=_dedupe(
            [(gap, f.rule_id) for f in result.findings for gap in f.missing_information]
        ),
        limitations=_limitations(result),
        evidence_references=references,
        reproducibility=Reproducibility(
            tool_version=result.tool_version,
            analysis_started_at=result.started_at,
            analysis_finished_at=result.finished_at,
            options=result.options.model_dump(mode="json"),
        ),
        disclaimers=DISCLAIMERS,
    )
