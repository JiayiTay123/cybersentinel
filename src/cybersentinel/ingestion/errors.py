"""Ingestion error types.

Error messages describe *where* and *why* input was rejected but never echo
the rejected value, so untrusted alert content does not leak into logs.
"""

from __future__ import annotations

from dataclasses import dataclass


class IngestionError(Exception):
    """Base class for ingestion failures."""


class InputFileError(IngestionError):
    """The input file as a whole could not be read or parsed."""


@dataclass(frozen=True, slots=True)
class FieldIssue:
    """One validation problem with one field of one alert record."""

    field: str
    message: str


class AlertValidationError(IngestionError):
    """A single alert record failed validation."""

    def __init__(self, issues: list[FieldIssue]) -> None:
        self.issues = issues
        summary = "; ".join(f"{i.field}: {i.message}" for i in issues)
        super().__init__(f"alert failed validation: {summary}")
