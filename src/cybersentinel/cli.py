"""Command-line interface.

Usage::

    cybersentinel ingest examples/alerts/powershell_encoded.json
    cybersentinel ingest alerts.jsonl --json > normalised.json
    cybersentinel iocs examples/alerts/phishing_defanged.json --show-rejected
    cybersentinel enrich examples/alerts/phishing_defanged.json --provider mock
    cybersentinel detect examples/alerts/phishing_defanged.json
    cybersentinel rules
    cybersentinel correlate export1.json export2.jsonl --window 30
    cybersentinel attack
    cybersentinel import examples/alerts/phishing_defanged.json   # into the database
    cybersentinel serve                                           # REST API on 127.0.0.1:8000
    cybersentinel evaluate --seed 42                              # reproducible evaluation
    cybersentinel report examples/alerts/phishing_defanged.json --output reports/

Exit codes: 0 = every record ingested, 1 = some records were invalid,
2 = the file (or configuration) could not be used at all.
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import re
import sys
import uuid
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path

from cybersentinel import __version__, service
from cybersentinel.attack import TechniqueMapping, coverage, default_catalog
from cybersentinel.config import ConfigError, Settings, load_env_file
from cybersentinel.correlation import (
    CorrelationResult,
    CorrelationSettings,
    Correlator,
    LinkStrength,
)
from cybersentinel.detection import (
    DetectionResult,
    DetectionRule,
    RuleLoadError,
    load_rules,
)
from cybersentinel.enrichment import (
    EnrichmentResult,
)
from cybersentinel.ingestion.errors import InputFileError
from cybersentinel.ingestion.loader import IngestionResult, ingest_file
from cybersentinel.ingestion.models import Alert
from cybersentinel.ioc import ExtractionResult, extract_from_alerts
from cybersentinel.pipeline import PROVIDER_NAMES, PipelineOptions, run_enrichment, run_pipeline
from cybersentinel.reporting import ReportWriteError, build_report, render, write_report
from cybersentinel.reporting.writer import ReportFormat
from cybersentinel.storage import init_database, make_engine

EXIT_OK = 0
EXIT_INVALID_RECORDS = 1
EXIT_UNUSABLE_INPUT = 2

# C0/C1 control characters (includes ESC, which starts ANSI terminal escape
# sequences). Alert text is attacker-influenced; printing it raw could let a
# crafted alert recolour, hide or rewrite what the analyst sees.
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def safe(text: object) -> str:
    """Render untrusted text for a terminal, escaping control characters."""
    return _CONTROL_CHARS.sub(lambda m: f"\\x{ord(m.group(0)):02x}", str(text))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cybersentinel",
        description="Explainable security alert investigation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    def add_input_arguments(command: argparse.ArgumentParser) -> None:
        command.add_argument("path", help="alert file (.json, .jsonl or .ndjson)")
        command.add_argument(
            "--source", help="source name to use for alerts that do not specify one (e.g. splunk)"
        )
        command.add_argument(
            "--json", action="store_true", help="print the full result as JSON instead of a summary"
        )

    ingest = commands.add_parser("ingest", help="validate and normalise an alert file")
    add_input_arguments(ingest)

    iocs = commands.add_parser("iocs", help="extract indicators of compromise from an alert file")
    add_input_arguments(iocs)
    iocs.add_argument(
        "--show-rejected",
        action="store_true",
        help="also list text that looked like an indicator but failed validation",
    )

    def add_enrichment_arguments(command: argparse.ArgumentParser) -> None:
        command.add_argument(
            "--provider",
            action="append",
            choices=sorted(PROVIDER_NAMES),
            help="threat-intel provider; repeat for several (default: mock, offline and synthetic)",
        )
        command.add_argument(
            "--cache",
            metavar="FILE",
            help="SQLite file for caching results between runs (default: in-memory only)",
        )
        command.add_argument(
            "--max-lookups",
            type=int,
            default=20,
            metavar="N",
            help="maximum provider requests this run, protecting API quotas (default: 20)",
        )

    def add_rules_argument(command: argparse.ArgumentParser) -> None:
        command.add_argument(
            "--rules", metavar="DIR", help="load rules from DIR instead of the bundled set"
        )

    enrich = commands.add_parser(
        "enrich", help="extract indicators and look them up in threat intelligence"
    )
    add_input_arguments(enrich)
    add_enrichment_arguments(enrich)

    detect = commands.add_parser(
        "detect", help="run the full pipeline and report explainable detection findings"
    )
    add_input_arguments(detect)
    add_enrichment_arguments(detect)
    add_rules_argument(detect)
    detect.add_argument(
        "--no-enrich", action="store_true", help="skip threat-intelligence enrichment"
    )

    rules = commands.add_parser("rules", help="list the detection rules that would be used")
    add_rules_argument(rules)

    report = commands.add_parser(
        "report", help="run the full pipeline and produce an investigation report"
    )
    report.add_argument("paths", nargs="+", metavar="path", help="alert file(s)")
    report.add_argument(
        "--source", help="source name to use for alerts that do not specify one (e.g. splunk)"
    )
    add_enrichment_arguments(report)
    add_rules_argument(report)
    report.add_argument(
        "--no-enrich", action="store_true", help="skip threat-intelligence enrichment"
    )
    report.add_argument(
        "--window", type=int, default=60, metavar="MINUTES", help="correlation window (default: 60)"
    )
    report.add_argument(
        "--format",
        choices=["markdown", "json", "both"],
        default="markdown",
        help="report format (default: markdown)",
    )
    report.add_argument(
        "--output",
        metavar="DIR",
        help="write report file(s) to DIR (never overwrites); default: print to stdout",
    )

    attack = commands.add_parser(
        "attack", help="show which MITRE ATT&CK techniques the loaded rules can map to"
    )
    add_rules_argument(attack)
    attack.add_argument("--json", action="store_true", help="print coverage as JSON")

    import_cmd = commands.add_parser(
        "import", help="validate alert file(s) and store them in the database"
    )
    import_cmd.add_argument("paths", nargs="+", metavar="path", help="alert file(s)")
    import_cmd.add_argument(
        "--source", help="source name to use for alerts that do not specify one (e.g. splunk)"
    )

    serve = commands.add_parser("serve", help="run the REST API server")
    serve.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    serve.add_argument("--port", type=int, default=8000, help="port (default: 8000)")
    serve.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help="allow a non-loopback bind without an API key; ONLY for a private container "
        "network whose port is not published (e.g. behind the Docker Compose dashboard)",
    )

    evaluate = commands.add_parser(
        "evaluate", help="generate the labelled synthetic dataset and run the evaluation"
    )
    evaluate.add_argument("--seed", type=int, default=42, help="dataset seed (default: 42)")
    evaluate.add_argument("--scale", type=int, default=1, help="dataset size multiplier")
    evaluate.add_argument("--repeats", type=int, default=5, help="timed pipeline runs (default: 5)")
    evaluate.add_argument(
        "--dataset-dir",
        metavar="DIR",
        help="where to write the dataset (default: data/evaluation/seed-N)",
    )
    evaluate.add_argument(
        "--output",
        metavar="DIR",
        help="where to write results (default: evaluation/results/seed-N)",
    )

    correlate = commands.add_parser(
        "correlate", help="group related alerts from one or more files, with reasons"
    )
    correlate.add_argument("paths", nargs="+", metavar="path", help="alert file(s)")
    correlate.add_argument(
        "--source", help="source name to use for alerts that do not specify one (e.g. splunk)"
    )
    correlate.add_argument(
        "--json", action="store_true", help="print the full result as JSON instead of a summary"
    )
    correlate.add_argument(
        "--window",
        type=int,
        default=60,
        metavar="MINUTES",
        help="maximum time between two alerts for them to be linked (default: 60)",
    )
    correlate.add_argument(
        "--confirmed-only",
        action="store_true",
        help="build groups from confirmed links only (potential links are still listed)",
    )
    correlate.add_argument(
        "--ignore-indicator",
        action="append",
        default=[],
        metavar="TYPE:VALUE",
        help="indicator that must not link alerts, e.g. domain:windowsupdate.com (repeatable)",
    )
    return parser


def _print_ingestion_summary(result: IngestionResult) -> None:
    print(f"File:        {safe(result.source_file)}")
    print(f"Records:     {result.records_read}")
    print(f"Ingested:    {len(result.alerts)}")
    print(f"Invalid:     {len(result.errors)}")
    print(f"Duplicates:  {len(result.duplicates)}")

    if result.alerts:
        print("\nAlerts:")
        for alert in result.alerts:
            context = [f"host={alert.host}"] if alert.host else []
            if alert.user:
                context.append(f"user={alert.user}")
            who = " ".join(context)
            print(
                safe(
                    f"  {alert.timestamp:%Y-%m-%dT%H:%M:%SZ}  {alert.severity.value:<13} "
                    f"{alert.title}  [{alert.source}] {who}".rstrip()
                )
            )
            for note in alert.ingestion_notes:
                print(f"      note: {safe(note)}")

    if result.errors:
        print("\nInvalid records:")
        for error in result.errors:
            for issue in error.issues:
                print(f"  {error.location}: {issue.field}: {safe(issue.message)}")

    if result.duplicates:
        print("\nDuplicates (skipped):")
        for dup in result.duplicates:
            print(f"  {dup.location}: same content as alert {dup.duplicate_of}")


def _print_ioc_summary(
    ingestion: IngestionResult, extraction: ExtractionResult, *, show_rejected: bool
) -> None:
    print(
        f"File: {safe(ingestion.source_file)}  alerts: {len(ingestion.alerts)}  "
        f"invalid records: {len(ingestion.errors)}"
    )
    print(
        f"Indicators: {len(extraction.indicators)}  "
        f"rejected candidates: {len(extraction.rejected)}\n"
    )
    if not extraction.indicators:
        print("No indicators found.")
    else:
        print(f"{'TYPE':<7} {'VALUE':<45} {'SCOPE':<14} {'ALERTS':>6}  FIELDS")
        for item in extraction.indicators:
            indicator = item.indicator
            scope = indicator.ip_scope.value if indicator.ip_scope else "-"
            fields = ",".join(item.fields) + (" (defanged)" if item.defanged else "")
            print(
                f"{indicator.type.value:<7} {safe(indicator.value):<45} {scope:<14} "
                f"{len(item.alert_ids):>6}  {fields}"
            )

    if show_rejected and extraction.rejected:
        print("\nRejected candidates:")
        for rejected in extraction.rejected:
            print(f"  {safe(rejected.candidate)!s:<40} [{rejected.field}] {safe(rejected.reason)}")
    if ingestion.errors:
        print("\nSome records were invalid; run 'cybersentinel ingest' for details.")


def _print_enrichment(
    ingestion: IngestionResult,
    extraction: ExtractionResult,
    results: list[EnrichmentResult],
    requests: int,
) -> None:
    print(
        f"File: {safe(ingestion.source_file)}  alerts: {len(ingestion.alerts)}  "
        f"indicators: {len(extraction.indicators)}  provider requests: {requests}"
    )
    if any(r.provider == "mock" for r in results):
        print("NOTE: 'mock' results come from bundled SYNTHETIC data, not real intelligence.")
    by_indicator: dict[tuple[str, str], list[EnrichmentResult]] = {}
    for result in results:
        key = (result.indicator.type.value, result.indicator.value)
        by_indicator.setdefault(key, []).append(result)

    for (kind, value), entries in by_indicator.items():
        print(f"\n{kind:<7} {safe(value)}")
        for r in entries:
            cached = " (cached)" if r.from_cache else ""
            print(
                f"  {r.provider:<11} {r.status.value:<13} {r.assessment.value:<12} "
                f"{safe(r.summary)}{cached}"
            )
    print(
        "\n'flagged' means a provider reported detections; it is evidence to weigh, "
        "not proof of compromise. 'unknown' is never evidence of safety."
    )


class _UsageError(Exception):
    """A command-line or configuration problem; the message is shown to the user."""


def _pipeline_options(args: argparse.Namespace, **overrides: object) -> PipelineOptions:
    """Translate common command-line options into pipeline options."""
    if getattr(args, "max_lookups", 0) < 0:
        raise _UsageError("error: --max-lookups must be zero or more")
    values: dict[str, object] = {
        "providers": tuple(getattr(args, "provider", None) or ["mock"]),
        "enrich": not getattr(args, "no_enrich", False),
        "cache_path": getattr(args, "cache", None),
        "max_lookups": getattr(args, "max_lookups", 20),
        "rules_dir": getattr(args, "rules", None),
        "default_source": getattr(args, "source", None),
    }
    values.update(overrides)
    return PipelineOptions.model_validate(values)


def _run_enrich(args: argparse.Namespace, ingestion: IngestionResult) -> None:
    extraction = extract_from_alerts(ingestion.alerts)
    results, requests = run_enrichment(_pipeline_options(args), extraction)
    if args.json:
        print(json.dumps([r.model_dump(mode="json") for r in results], indent=2))
    else:
        _print_enrichment(ingestion, extraction, results, requests)


def _load_rule_set(args: argparse.Namespace) -> list[DetectionRule]:
    try:
        return load_rules(Path(args.rules)) if args.rules else load_rules()
    except (RuleLoadError, OSError) as exc:
        raise _UsageError(f"rule error: {exc}") from exc


def _print_finding(
    finding: DetectionResult, alert: Alert, mappings: Sequence[TechniqueMapping]
) -> None:
    print(
        f"\n[{finding.severity.value.upper()} severity | {finding.confidence.value} confidence] "
        f"{finding.rule_id} {finding.title}"
    )
    context = [f"host={alert.host}"] if alert.host else []
    if alert.user:
        context.append(f"user={alert.user}")
    print(
        safe(
            f"  Alert:      {alert.timestamp:%Y-%m-%dT%H:%M:%SZ} {alert.title} " + " ".join(context)
        )
    )
    print(f"  Alert ID:   {alert.alert_id}")
    print(f"  Why:        {finding.reason}")
    print("  Evidence:")
    for ev in finding.evidence:
        print(safe(f"    - [{ev.role}] {ev.field}: {ev.observed}"))
        print(f"        {ev.condition} ({ev.reference})")
    print(f"  Confidence: {finding.confidence_reason}")
    for gap in finding.missing_information:
        print(f"  Missing:    {gap}")
    for step in finding.recommendations:
        print(f"  Next step:  {step}")
    for mapping in mappings:
        tactics = ", ".join(t.name for t in mapping.tactics)
        print(
            f"  ATT&CK:     {mapping.technique_id} {mapping.technique_name} [{tactics}] "
            f"- {mapping.confidence.value} ({mapping.confidence_reason})"
        )
        print(f"              {mapping.rationale}")


def _run_detect(args: argparse.Namespace, settings: Settings) -> int:
    analysis = run_pipeline([args.path], _pipeline_options(args), settings)
    alerts = {a.alert_id: a for a in analysis.alerts}
    findings, mappings = analysis.findings, analysis.attack_mappings
    providers = sorted({r.provider for r in analysis.enrichment})
    exit_code = EXIT_OK if analysis.ok else EXIT_INVALID_RECORDS

    if args.json:
        payload = {
            "alerts_evaluated": len(analysis.alerts),
            "rules": analysis.rules,
            "enrichment_providers": providers,
            "findings": [f.model_dump(mode="json") for f in findings],
            "attack_version": analysis.attack_version,
            "attack_mappings": [m.model_dump(mode="json") for m in mappings],
            "attack_notice": analysis.attack_notice,
        }
        print(json.dumps(payload, indent=2))
        return exit_code

    print(
        f"File: {safe(analysis.inputs[0].source_file)}  alerts: {len(analysis.alerts)}  "
        f"rules: {len(analysis.rules)}  findings: {len(findings)}  "
        f"enrichment: {', '.join(providers) or 'none'}"
    )
    if "mock" in providers:
        print("NOTE: 'mock' enrichment is SYNTHETIC data, not real intelligence.")
    if not findings:
        print("\nNo rules triggered. This does not mean the activity is benign; it means")
        print("none of the loaded rules matched the available evidence.")
    for finding in findings:
        own = [m for m in mappings if m.result_id == finding.result_id]
        _print_finding(finding, alerts[finding.alert_id], own)
    print(
        "\nSeverity = impact if malicious; confidence = how strongly this alert supports "
        "the rule.\nNeither is a probability of compromise."
    )
    if mappings:
        print(
            f"ATT&CK mappings use MITRE ATT&CK v{analysis.attack_version}. {analysis.attack_notice}"
        )
    return exit_code


def _short(alert_id: uuid.UUID) -> str:
    return str(alert_id)[:8]


def _print_correlation(
    files: list[str], alerts: dict[uuid.UUID, Alert], result: CorrelationResult
) -> None:
    confirmed = sum(1 for link in result.links if link.strength is LinkStrength.CONFIRMED)
    window = int(result.settings.window.total_seconds() // 60)
    print(
        f"Files: {safe(', '.join(files))}  alerts: {result.alerts_considered}  "
        f"window: {window} min  groups: {len(result.groups)}  "
        f"unrelated: {len(result.unrelated_alert_ids)}  links: {len(result.links)} "
        f"({confirmed} confirmed, {len(result.links) - confirmed} potential)"
    )
    for number, group in enumerate(result.groups, start=1):
        print(f"\nGroup {number} [{group.strength.value.upper()}] {safe(group.summary)}")
        print("  Timeline:")
        for entry in group.timeline:
            context = [f"host={entry.host}"] if entry.host else []
            if entry.user:
                context.append(f"user={entry.user}")
            print(
                safe(
                    f"    {entry.timestamp:%Y-%m-%dT%H:%M:%SZ}  [{_short(entry.alert_id)}] "
                    f"{entry.source:<14} {entry.title}  " + " ".join(context)
                ).rstrip()
            )
        print("  Why these alerts are linked:")
        for link in group.links:
            minutes, seconds = divmod(int(link.time_gap_seconds), 60)
            print(
                f"    [{_short(link.earlier)}] -> [{_short(link.later)}] "
                f"(+{minutes}m {seconds}s) {link.strength.value}"
            )
            for reason in link.reasons:
                print(safe(f"      - {reason.kind.value}: {reason.detail}"))
            for note in link.notes:
                print(f"      ! {note}")
    if result.unrelated_alert_ids:
        print("\nUnrelated alerts (no link to any other alert within the window):")
        for alert_id in result.unrelated_alert_ids:
            a = alerts[alert_id]
            print(safe(f"    {a.timestamp:%Y-%m-%dT%H:%M:%SZ}  [{_short(alert_id)}] {a.title}"))
    print(
        "\nconfirmed = a specific shared fact links the alerts; potential = shared context "
        "only.\nNeither establishes that the alerts are malicious or part of one incident."
    )


def _run_correlate(args: argparse.Namespace, settings: Settings) -> int:
    if args.window < 0:
        raise _UsageError("error: --window must be zero or more minutes")
    invalid = False
    alerts: list[Alert] = []
    for path in args.paths:
        ingestion = ingest_file(path, settings=settings, default_source=args.source)
        invalid = invalid or not ingestion.ok
        alerts.extend(ingestion.alerts)

    correlator = Correlator(
        CorrelationSettings(
            window=timedelta(minutes=args.window),
            group_potential_links=not args.confirmed_only,
            ignored_indicators=frozenset(v.strip().lower() for v in args.ignore_indicator),
        )
    )
    result = correlator.correlate(alerts, extract_from_alerts(alerts).observations)
    if args.json:
        print(result.model_dump_json(indent=2))
    else:
        _print_correlation(
            [Path(p).name for p in args.paths], {a.alert_id: a for a in alerts}, result
        )
    return EXIT_INVALID_RECORDS if invalid else EXIT_OK


def _run_report(args: argparse.Namespace, settings: Settings) -> int:
    if args.window < 0:
        raise _UsageError("error: --window must be zero or more minutes")
    if args.format == "both" and not args.output:
        raise _UsageError("error: --format both requires --output DIR")
    options = _pipeline_options(
        args, correlation=CorrelationSettings(window=timedelta(minutes=args.window))
    )
    analysis = run_pipeline(args.paths, options, settings)
    report = build_report(analysis)
    formats: list[ReportFormat] = ["json", "markdown"] if args.format == "both" else [args.format]

    if args.output:
        for path in write_report(report, args.output, formats):
            print(f"wrote {path}")
    else:
        sys.stdout.write(render(report, formats[0]))
    return EXIT_OK if analysis.ok else EXIT_INVALID_RECORDS


_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _run_import(args: argparse.Namespace, settings: Settings) -> int:
    """Store alerts in the database (duplicates of stored events are skipped)."""
    sessions = init_database(make_engine(settings.database_url))
    invalid = False
    with sessions() as session:
        for path in args.paths:
            result = ingest_file(path, settings=settings, default_source=args.source)
            invalid = invalid or not result.ok
            created = 0
            for alert in result.alerts:
                _, was_created = service.store_alert(session, alert)
                created += was_created
            print(
                f"{safe(result.source_file)}: {created} stored, "
                f"{len(result.alerts) - created} already present, {len(result.errors)} invalid"
            )
    return EXIT_INVALID_RECORDS if invalid else EXIT_OK


def _run_serve(args: argparse.Namespace, settings: Settings) -> int:
    if args.host not in _LOOPBACK and settings.api_key is None:
        if not args.allow_unauthenticated:
            raise _UsageError(
                f"refusing to listen on {args.host} without authentication: set "
                "CYBERSENTINEL_API_KEY (16+ characters) or bind to 127.0.0.1"
            )
        print(
            f"WARNING: listening on {args.host} without an API key. This is only safe on a "
            "private container network whose port is not published.",
            file=sys.stderr,
        )
    import uvicorn

    from cybersentinel.api import create_app

    uvicorn.run(
        create_app(settings),
        host=args.host,
        port=args.port,
        log_level=settings.log_level.lower(),
        # The app logs method, path, status and duration itself; uvicorn's
        # access log would also record query strings (filter values).
        access_log=False,
    )
    return EXIT_OK


def _run_evaluate(args: argparse.Namespace) -> int:
    from cybersentinel.evaluation.dataset import generate, write
    from cybersentinel.evaluation.runner import evaluate, render_markdown

    if args.scale < 1 or args.repeats < 1:
        raise _UsageError("error: --scale and --repeats must be at least 1")
    suffix = f"seed-{args.seed}" + (f"-scale-{args.scale}" if args.scale > 1 else "")
    dataset_dir = Path(args.dataset_dir or f"data/evaluation/{suffix}")
    output_dir = Path(args.output or f"evaluation/results/{suffix}")

    dataset = generate(args.seed, args.scale)
    paths = write(dataset, dataset_dir)
    results = evaluate(dataset, paths["alerts"], repeats=args.repeats)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "results.json").write_text(
        results.model_dump_json(indent=1) + "\n", encoding="utf-8", newline="\n"
    )
    (output_dir / "results.md").write_text(render_markdown(results), encoding="utf-8", newline="\n")
    detection = results.detection["confidence >= medium"]
    print(f"dataset: {dataset_dir} ({dataset.meta.alert_records} records)")
    print(f"results: {output_dir / 'results.md'}")
    print(
        f"detection (confidence >= medium): precision {detection['precision']}, "
        f"recall {detection['recall']}, F1 {detection['f1']}"
    )
    return EXIT_OK


def _run_attack(args: argparse.Namespace) -> None:
    rules = _load_rule_set(args)
    catalog = default_catalog()
    entries = coverage(rules, catalog)
    if args.json:
        payload = {
            "attack_version": catalog.attack_version,
            "attack_notice": catalog.notice,
            "rules": [r.id for r in rules],
            "coverage": [e.model_dump(mode="json") for e in entries],
        }
        print(json.dumps(payload, indent=2))
        return

    print(
        f"MITRE ATT&CK v{catalog.attack_version} ({catalog.attack_domain}) coverage of "
        f"{len(rules)} rules: {len(entries)} techniques"
    )
    print(f"\n{'TACTIC':<20} {'TECHNIQUE':<10} {'BEST FIT':<9} {'RULES':<22} NAME")
    order = list(catalog.tactics)
    rows = sorted(
        ((t, e) for e in entries for t in e.tactics),
        key=lambda row: (
            order.index(row[0].shortname) if row[0].shortname in order else 99,
            row[1].technique_id,
        ),
    )
    for tactic, entry in rows:
        rules_text = ", ".join(entry.rules) + (" *" if entry.conditional else "")
        print(
            f"{tactic.name:<20} {entry.technique_id:<10} {entry.best_fit.value:<9} "
            f"{rules_text:<22} {entry.technique_name}"
        )
    print(
        "\n* mapped only when the rule's extra evidence requirement is met."
        "\nCoverage shows what the rules are designed to detect. It is not a measured detection"
        "\nrate, and ATT&CK itself is not an exhaustive list of adversary behaviour."
        f"\n{catalog.notice}"
    )


def _run_rules(args: argparse.Namespace) -> None:
    for rule in _load_rule_set(args):
        attack = ", ".join(m.technique for m in rule.attack) or "-"
        print(f"{rule.id:<11} {rule.severity.value:<9} {rule.title}  [ATT&CK: {attack}]")


def _make_output_robust() -> None:
    """Never crash on characters the terminal's encoding cannot represent.

    Alert text may contain any Unicode character, while Windows consoles
    often use a legacy code page. Unencodable characters are written as
    escape sequences instead of raising UnicodeEncodeError.
    """
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")


def main(argv: Sequence[str] | None = None, *, env_file: str | None = ".env") -> int:
    """Entry point. ``env_file`` is loaded first (without overriding variables
    that are already set); pass ``None`` to skip it."""
    args = _build_parser().parse_args(argv)
    _make_output_robust()
    if env_file:
        load_env_file(env_file)

    try:
        settings = Settings.from_env()
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_UNUSABLE_INPUT

    logging.basicConfig(
        level=settings.log_level,
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    try:
        if args.command == "rules":
            _run_rules(args)
            return EXIT_OK
        if args.command == "import":
            return _run_import(args, settings)
        if args.command == "serve":
            return _run_serve(args, settings)
        if args.command == "evaluate":
            return _run_evaluate(args)
        if args.command == "attack":
            _run_attack(args)
            return EXIT_OK
        if args.command == "correlate":
            return _run_correlate(args, settings)
        if args.command == "detect":
            return _run_detect(args, settings)
        if args.command == "report":
            return _run_report(args, settings)
        ingestion = ingest_file(args.path, settings=settings, default_source=args.source)
        _dispatch(args, ingestion)
    except InputFileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_UNUSABLE_INPUT
    except _UsageError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_UNUSABLE_INPUT
    except ReportWriteError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_UNUSABLE_INPUT
    except RuleLoadError as exc:
        print(f"rule error: {exc}", file=sys.stderr)
        return EXIT_UNUSABLE_INPUT
    except (ConfigError, ValueError) as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_UNUSABLE_INPUT

    return EXIT_OK if ingestion.ok else EXIT_INVALID_RECORDS


def _dispatch(args: argparse.Namespace, ingestion: IngestionResult) -> None:
    if args.command == "ingest":
        if args.json:
            print(ingestion.model_dump_json(indent=2))
        else:
            _print_ingestion_summary(ingestion)
    elif args.command == "iocs":
        extraction = extract_from_alerts(ingestion.alerts)
        if args.json:
            print(extraction.model_dump_json(indent=2))
        else:
            _print_ioc_summary(ingestion, extraction, show_rejected=args.show_rejected)
    elif args.command == "enrich":
        _run_enrich(args, ingestion)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
