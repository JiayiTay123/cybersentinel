"""Offline mock provider for development, tests and demonstrations.

The mock answers from a local JSON file of **synthetic** records (by default
``enrichment/data/mock_threat_intel.json``, shipped inside the package). Its
results are always labelled ``provider="mock"`` and say so in their summary,
so they can never be mistaken for real threat intelligence.
"""

from __future__ import annotations

import json
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from cybersentinel.enrichment.base import make_result
from cybersentinel.enrichment.models import Assessment, EnrichmentResult, LookupStatus
from cybersentinel.ioc.models import Indicator, IndicatorType


class MockRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: IndicatorType
    value: str
    detections: int = Field(ge=0)
    suspicious: int = Field(default=0, ge=0)
    total_sources: int = Field(ge=1)
    categories: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    last_analysis: datetime | None = None


class MockProvider:
    name = "mock"
    supported_types = frozenset(IndicatorType)
    sends_data_externally = False

    def __init__(self, records: list[MockRecord]) -> None:
        self._records = {(r.type, r.value.lower()): r for r in records}

    @classmethod
    def from_file(cls, path: Path | None = None) -> MockProvider:
        """Load records from ``path``, or from the bundled synthetic data set."""
        source = path or resources.files("cybersentinel.enrichment") / "data/mock_threat_intel.json"
        try:
            document: Any = json.loads(source.read_text(encoding="utf-8"))
            records = [MockRecord.model_validate(item) for item in document["records"]]
        except (OSError, ValueError, KeyError, TypeError, ValidationError) as exc:
            raise ValueError(f"could not load mock threat-intel data from {source.name}") from exc
        return cls(records)

    def lookup(self, indicator: Indicator) -> EnrichmentResult:
        record = self._records.get((indicator.type, indicator.value))
        if record is None:
            return make_result(
                indicator,
                self.name,
                LookupStatus.NOT_FOUND,
                "[mock data] no record for this indicator; unknown is not the same as benign",
            )
        flagged = record.detections + record.suspicious > 0
        return make_result(
            indicator,
            self.name,
            LookupStatus.FOUND,
            f"[mock data] {record.detections} of {record.total_sources} synthetic sources "
            f"report malicious, {record.suspicious} suspicious",
            assessment=Assessment.FLAGGED if flagged else Assessment.NOT_FLAGGED,
            detections=record.detections,
            suspicious=record.suspicious,
            total_sources=record.total_sources,
            categories=record.categories,
            tags=record.tags,
            provider_last_analysis=record.last_analysis,
        )
