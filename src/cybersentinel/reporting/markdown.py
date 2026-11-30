"""Render an InvestigationReport as Markdown.

Alert content is attacker-influenced, and Markdown viewers render links,
images and (often) raw HTML. A crafted alert title such as
``[Click](javascript:...)`` or ``<img src=x onerror=...>`` must appear in the
report as text, never as an active element. Untrusted values are therefore
written in one of three safe forms:

* ``text()``  - HTML-escaped, then Markdown punctuation backslash-escaped;
  newlines collapsed so a value cannot start a new heading or list.
* ``code()``  - an inline code span whose backtick fence is longer than any
  backtick run in the value (code spans never render links or HTML).
* ``block()`` - a fenced code block, fence likewise longer than any run.

Values CyberSentinel generates itself (UUIDs, rule IDs, enum values) are
written directly.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Iterable

from cybersentinel.reporting.models import InvestigationReport

_MD_ACTIVE = re.compile(r"([\\`*_\[\]|~:@])")
_WWW = re.compile(r"(?i)\b(www)\.")
_LEADING_MARKER = re.compile(r"^([#>+\-=]|\d+[.)])")
_BACKTICK_RUNS = re.compile(r"`+")


def _one_line(value: object) -> str:
    return re.sub(r"[\r\n\t\x00-\x08\x0b-\x1f\x7f]+", " ", str(value)).strip()


def text(value: object) -> str:
    """Untrusted free text, safe in paragraphs, lists and table cells.

    Escapes only what can make text *active* or break structure: link and
    image brackets, HTML, code spans, table pipes, emphasis, GitHub's bare
    URL/e-mail/``www.`` auto-links, and a leading block marker. Ordinary
    punctuation stays readable in the raw Markdown.
    """
    escaped = _MD_ACTIVE.sub(r"\\\1", html.escape(_one_line(value), quote=False))
    escaped = _WWW.sub(r"\1\\.", escaped)
    return _LEADING_MARKER.sub(r"\\\1", escaped)


def code(value: object, *, table: bool = False) -> str:
    """Untrusted short value as an inline code span."""
    content = _one_line(value)
    if not content:
        return ""
    longest = max((len(m) for m in _BACKTICK_RUNS.findall(content)), default=0)
    fence = "`" * (longest + 1)
    if content.startswith("`") or content.endswith("`"):
        content = f" {content} "
    if table:  # GitHub tables split cells on '|' even inside code spans
        content = content.replace("|", "\\|")
    return f"{fence}{content}{fence}"


def block(value: str, info: str = "text") -> str:
    """Untrusted multi-line value as a fenced code block."""
    longest = max((len(m) for m in _BACKTICK_RUNS.findall(value)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{info}\n{value}\n{fence}"


def _table(headers: list[str], rows: Iterable[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines.extend("| " + " | ".join(cell or "-" for cell in row) + " |" for row in rows)
    return lines


def _ts(value: object) -> str:
    return f"{value:%Y-%m-%d %H:%M:%S}Z"


def render_markdown(report: InvestigationReport) -> str:
    s = report.summary
    facts, analysis = report.facts, report.analysis
    out: list[str] = []
    add = out.append

    add(f"# Investigation report: {text(s.title)}")
    add("")
    add(f"- **Investigation ID:** `{s.investigation_id}`")
    add(f"- **Report ID:** `{report.report_id}` (format {report.report_format_version})")
    add(f"- **Generated:** {_ts(report.generated_at)} by {text(report.generator)}")
    severity = s.severity.value if s.severity else "not assigned"
    add(f"- **Severity:** {severity} ({text(s.severity_basis)})")
    add(f"- **Status:** {text(s.status)}")
    add("")
    add("> " + text(report.disclaimers[0]))
    add("")

    add("## 1. Summary")
    add("")
    add("### Observed activity (facts)")
    add("")
    out.extend(f"- {text(line)}" for line in s.observed_activity)
    add("")
    add("### Key conclusions (automated analysis)")
    add("")
    out.extend(f"- {text(line)}" for line in s.key_conclusions)
    add("")

    # ------------------------------------------------------------------ facts
    add("## 2. Observed facts")
    add("")
    add("These sections record what the input contained and what providers returned. ")
    add("They contain no judgement by CyberSentinel.")
    add("")
    add("### 2.1 Evidence files")
    add("")
    if facts.inputs:
        out.extend(
            _table(
                ["File", "SHA-256", "Records", "Alerts", "Invalid", "Duplicates"],
                (
                    [
                        code(i.file, table=True),
                        f"`{i.sha256}`",
                        str(i.records_read),
                        str(i.alerts_ingested),
                        str(i.invalid_records),
                        str(i.duplicates_skipped),
                    ]
                    for i in facts.inputs
                ),
            )
        )
    else:
        add(
            "No evidence files: the alerts were submitted individually (e.g. through the "
            "REST API). Each alert's original-event fingerprint is listed in section 7."
        )
    add("")
    if facts.invalid_records:
        add("Invalid records (excluded from analysis):")
        add("")
        for record in facts.invalid_records:
            issues = "; ".join(f"{i.field}: {i.message}" for i in record.issues)
            add(f"- {code(record.file)} {text(record.location)}: {text(issues)}")
        add("")

    add("### 2.2 Alerts")
    add("")
    for alert in facts.alerts:
        add(f"#### {text(alert.title)}")
        add("")
        add(f"- **Alert ID:** `{alert.alert_id}` (source ID: {code(alert.source_alert_id or '-')})")
        add(
            f"- **Time:** {_ts(alert.timestamp)} | **Source:** {code(alert.source)} | "
            f"**Reported severity:** {alert.reported_severity.value}"
        )
        for label, value in (
            ("Host", alert.host),
            ("User", alert.user),
            ("Process", alert.process_name),
            ("Parent process", alert.parent_process_name),
            ("Source IP", alert.source_ip),
            (
                "Destination",
                f"{alert.destination_ip}:{alert.destination_port}"
                if alert.destination_ip and alert.destination_port is not None
                else alert.destination_ip,
            ),
            ("Domain", alert.domain),
            ("File hash", alert.file_hash),
        ):
            if value:
                add(f"- **{label}:** {code(value)}")
        for note in alert.ingestion_notes:
            add(f"- **Ingestion note:** {text(note)}")
        if alert.command_line:
            suffix = " (truncated)" if alert.command_line_truncated else ""
            add(f"- **Command line{suffix}:**")
            add("")
            add(block(alert.command_line))
        add("")

    add("### 2.3 Indicators")
    add("")
    if facts.indicators:
        out.extend(
            _table(
                ["Type", "Value", "Scope", "Alerts", "Fields", "First seen", "Defanged in source"],
                (
                    [
                        i.type.value,
                        code(i.value, table=True),
                        i.ip_scope.value if i.ip_scope else "-",
                        str(len(i.alert_ids)),
                        ", ".join(i.fields),
                        _ts(i.first_observed),
                        "yes" if i.defanged_in_source else "no",
                    ]
                    for i in facts.indicators
                ),
            )
        )
    else:
        add("No indicators were extracted.")
    add("")
    if facts.rejected_candidates:
        add(
            f"{len(facts.rejected_candidates)} candidate value(s) looked like indicators but "
            "failed validation (e.g. file names); see the JSON report for the full list."
        )
        add("")

    add("### 2.4 Threat-intelligence results")
    add("")
    if facts.threat_intelligence:
        add("What each provider reported at lookup time. Reputation is not proof; unknown is ")
        add("not benign.")
        add("")
        out.extend(
            _table(
                ["Indicator", "Provider", "Status", "Assessment", "Provider summary", "Looked up"],
                (
                    [
                        code(f"{r.indicator.type.value}:{r.indicator.value}", table=True),
                        code(r.provider, table=True),
                        r.status.value,
                        r.assessment.value,
                        text(r.summary) + (" (cached)" if r.from_cache else ""),
                        _ts(r.looked_up_at),
                    ]
                    for r in facts.threat_intelligence
                ),
            )
        )
    else:
        add("No threat-intelligence lookups were performed.")
    add("")

    # --------------------------------------------------------------- analysis
    add("## 3. Analysis (automated conclusions)")
    add("")
    add("### 3.1 Timeline")
    add("")
    out.extend(
        _table(
            ["Time", "Alert", "Source", "Title", "Host", "User", "Findings"],
            (
                [
                    _ts(t.timestamp),
                    f"`{str(t.alert_id)[:8]}`",
                    code(t.source, table=True),
                    text(t.title),
                    code(t.host or "", table=True),
                    code(t.user or "", table=True),
                    ", ".join(t.rule_ids),
                ]
                for t in analysis.timeline
            ),
        )
    )
    add("")

    add("### 3.2 Detection findings")
    add("")
    if not analysis.findings:
        add("No detection rule triggered. This is not evidence that the activity is benign.")
        add("")
    for f in analysis.findings:
        add(f"#### {f.rule_id}: {text(f.title)}")
        add("")
        add(
            f"- **Severity:** {f.severity.value} | **Confidence:** {f.confidence.value} "
            f"({text(f.confidence_reason)})"
        )
        add(f"- **Alert:** `{f.alert_id}`")
        add(f"- **Why it matters:** {text(f.reason)}")
        add("- **Evidence:**")
        for ev in f.evidence:
            add(
                f"  - [{ev.role}] {code(ev.field or '-')} = {code(ev.observed)}: "
                f"{text(ev.condition)} ({text(ev.reference)})"
            )
        for gap in f.missing_information:
            add(f"- **Missing:** {text(gap)}")
        add("")

    add("### 3.3 Correlation")
    add("")
    corr = analysis.correlation
    add(
        f"Window: {int(corr.settings.window.total_seconds() // 60)} minutes. "
        f"Groups: {len(corr.groups)}. Unrelated alerts: {len(corr.unrelated_alert_ids)}."
    )
    add("")
    add("*Confirmed* = a specific shared fact links the alerts; *potential* = shared context ")
    add("only. Neither means the alerts are malicious or part of one incident.")
    add("")
    for number, group in enumerate(corr.groups, start=1):
        add(f"#### Group {number} ({group.strength.value}): {text(group.summary)}")
        add("")
        for link in group.links:
            reasons = "; ".join(f"{r.kind.value}: {r.detail}" for r in link.reasons)
            add(
                f"- `{str(link.earlier)[:8]}` -> `{str(link.later)[:8]}` "
                f"(+{int(link.time_gap_seconds)}s, {link.strength.value}): {text(reasons)}"
            )
            for note in link.notes:
                add(f"  - Caveat: {text(note)}")
        add("")

    add(f"### 3.4 MITRE ATT&CK® techniques (v{analysis.attack_version})")
    add("")
    if analysis.attack_mappings:
        out.extend(
            _table(
                ["Technique", "Name", "Tactic", "Rule", "Confidence", "Rationale"],
                (
                    [
                        f"[{m.technique_id}]({m.reference})",
                        text(m.technique_name),
                        ", ".join(t.name for t in m.tactics),
                        m.rule_id,
                        f"{m.confidence.value} ({text(m.confidence_reason)})",
                        text(m.rationale),
                    ]
                    for m in analysis.attack_mappings
                ),
            )
        )
    else:
        add("No technique mapping is supported by the observed evidence.")
    add("")

    # ------------------------------------------------------------ next steps
    add("## 4. Recommendations")
    add("")
    for rec in report.recommendations:
        source = f" ({', '.join(rec.from_rules)})" if rec.from_rules else ""
        add(f"- {text(rec.text)}{source}")
    add("")
    add("## 5. Additional evidence to collect")
    add("")
    if report.evidence_to_collect:
        for rec in report.evidence_to_collect:
            add(f"- {text(rec.text)} ({', '.join(rec.from_rules)})")
    else:
        add("- None identified by the triggered rules.")
    add("")
    add("## 6. Limitations")
    add("")
    out.extend(f"- {text(item)}" for item in report.limitations)
    add("")

    refs = report.evidence_references
    add("## 7. Evidence references")
    add("")
    add("| Alert ID | Source alert ID | Fingerprint (SHA-256) |")
    add("|---|---|---|")
    for alert_id, source_id in refs.alerts.items():
        add(
            f"| `{alert_id}` | {code(source_id or '-', table=True)} | "
            f"`{refs.alert_fingerprints[alert_id]}` |"
        )
    add("")
    add(f"- **Rules triggered:** {', '.join(refs.rules_triggered) or 'none'}")
    add(f"- **Rules evaluated:** {', '.join(refs.rules_evaluated)}")
    if refs.enrichment_records:
        add("- **Enrichment records:**")
        out.extend(f"  - {code(record)}" for record in refs.enrichment_records)
    add("")

    rep = report.reproducibility
    add("## 8. Reproducibility")
    add("")
    add(f"- Tool: {text(rep.tool_version)}")
    add(f"- Analysis: {_ts(rep.analysis_started_at)} to {_ts(rep.analysis_finished_at)}")
    add("- Options:")
    add("")
    add(block(_format_options(rep.options), "json"))
    add("")
    add("## Disclaimers")
    add("")
    out.extend(f"- {text(d)}" for d in report.disclaimers)
    add("")
    add(f"*{text(refs.attack_notice)}*")
    add("")
    return "\n".join(out)


def _format_options(options: dict[str, object]) -> str:
    return json.dumps(options, indent=2, sort_keys=True, default=str)
