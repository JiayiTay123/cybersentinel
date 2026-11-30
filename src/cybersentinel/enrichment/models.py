"""Normalised threat-intelligence enrichment results.

Every provider's response is converted into ``EnrichmentResult`` so that the
rest of CyberSentinel never depends on one vendor's JSON format.

Two rules shape this model:

* **Lookup status and assessment are separate.** "The lookup failed" and "the
  provider knows nothing about this indicator" are different facts, and
  neither means the indicator is safe.
* **The assessment is descriptive, not a verdict.** ``flagged`` means "the
  provider reported at least one detection", with the counts kept as evidence.
  Deciding whether that is significant is the detection engine's job, using
  documented thresholds.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from cybersentinel.ioc.models import Indicator


class LookupStatus(StrEnum):
    FOUND = "found"  # provider returned data for the indicator
    NOT_FOUND = "not_found"  # provider has no record of it
    SKIPPED = "skipped"  # deliberately not sent (e.g. private IP)
    UNSUPPORTED = "unsupported"  # provider cannot look up this indicator type
    RATE_LIMITED = "rate_limited"  # quota exhausted; try again later
    ERROR = "error"  # network, authentication or provider failure


class Assessment(StrEnum):
    FLAGGED = "flagged"  # provider reports one or more detections
    NOT_FLAGGED = "not_flagged"  # provider has data, but no detections
    UNKNOWN = "unknown"  # no usable data: never interpret as benign


class EnrichmentResult(BaseModel):
    """What one provider said about one indicator, and when."""

    model_config = ConfigDict(frozen=True)

    indicator: Indicator
    provider: str
    status: LookupStatus
    assessment: Assessment = Assessment.UNKNOWN
    summary: str  # one-line, human-readable explanation of the result
    looked_up_at: datetime
    from_cache: bool = False

    # Evidence. Counts are reported exactly as the provider returned them.
    detections: int | None = None  # engines/sources reporting malicious
    suspicious: int | None = None
    total_sources: int | None = None
    categories: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    provider_last_analysis: datetime | None = None
    reference: str | None = None  # provider URL for this record
    details: dict[str, Any] = Field(default_factory=dict)  # selected raw fields
    error: str | None = None
