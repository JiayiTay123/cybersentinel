"""Command-line interface.

Usage::

    cybersentinel ingest examples/alerts/powershell_encoded.json
    cybersentinel ingest alerts.jsonl --json > normalised.json
    cybersentinel iocs examples/alerts/phishing_defanged.json --show-rejected

Exit codes: 0 = every record ingested, 1 = some records were invalid,
2 = the file (or configuration) could not be used at all.
"""

from __future__ import annotations

import argparse
import logging
import re
import sys
from collections.abc import Sequence

from cybersentinel import __version__
from cybersentinel.config import ConfigError, Settings
from cybersentinel.ingestion.errors import InputFileError
from cybersentinel.ingestion.loader import IngestionResult, ingest_file
from cybersentinel.ioc import ExtractionResult, extract_from_alerts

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


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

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
        ingestion = ingest_file(args.path, settings=settings, default_source=args.source)
    except InputFileError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_UNUSABLE_INPUT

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

    return EXIT_OK if ingestion.ok else EXIT_INVALID_RECORDS


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
