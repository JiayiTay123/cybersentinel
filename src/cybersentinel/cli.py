"""Command-line interface.

Usage::

    cybersentinel ingest examples/alerts/powershell_encoded.json
    cybersentinel ingest alerts.jsonl --json > normalised.json

Exit codes: 0 = every record ingested, 1 = some records were invalid,
2 = the file (or configuration) could not be used at all.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence

from cybersentinel import __version__
from cybersentinel.config import ConfigError, Settings
from cybersentinel.ingestion.errors import InputFileError
from cybersentinel.ingestion.loader import IngestionResult, ingest_file

EXIT_OK = 0
EXIT_INVALID_RECORDS = 1
EXIT_UNUSABLE_INPUT = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cybersentinel",
        description="Explainable security alert investigation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    ingest = commands.add_parser("ingest", help="validate and normalise an alert file")
    ingest.add_argument("path", help="alert file (.json, .jsonl or .ndjson)")
    ingest.add_argument(
        "--source", help="source name to use for alerts that do not specify one (e.g. splunk)"
    )
    ingest.add_argument(
        "--json",
        action="store_true",
        help="print the full ingestion result as JSON instead of a summary",
    )
    return parser


def _print_summary(result: IngestionResult) -> None:
    print(f"File:        {result.source_file}")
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
                f"  {alert.timestamp:%Y-%m-%dT%H:%M:%SZ}  {alert.severity.value:<13} "
                f"{alert.title}  [{alert.source}] {who}".rstrip()
            )
            for note in alert.ingestion_notes:
                print(f"      note: {note}")

    if result.errors:
        print("\nInvalid records:")
        for error in result.errors:
            for issue in error.issues:
                print(f"  {error.location}: {issue.field}: {issue.message}")

    if result.duplicates:
        print("\nDuplicates (skipped):")
        for dup in result.duplicates:
            print(f"  {dup.location}: same content as alert {dup.duplicate_of}")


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

    if args.command == "ingest":
        try:
            result = ingest_file(args.path, settings=settings, default_source=args.source)
        except InputFileError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_UNUSABLE_INPUT
        if args.json:
            print(result.model_dump_json(indent=2))
        else:
            _print_summary(result)
        return EXIT_OK if result.ok else EXIT_INVALID_RECORDS

    return EXIT_UNUSABLE_INPUT  # pragma: no cover - argparse enforces a command


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
