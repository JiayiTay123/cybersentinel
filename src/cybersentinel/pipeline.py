"""The investigation pipeline: every analysis stage, in order.

    ingest -> extract IOCs -> enrich -> detect -> map to ATT&CK -> correlate

This is the single place the stages are chained together. The CLI, the report
generator and (later) the REST API all call ``run_pipeline`` so they produce
identical analyses for identical inputs and settings.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from cybersentinel import __version__
from cybersentinel.attack import TechniqueMapping, default_catalog, map_findings
from cybersentinel.config import Settings
from cybersentinel.correlation import CorrelationResult, CorrelationSettings, Correlator
from cybersentinel.detection import DetectionEngine, DetectionResult, DetectionRule, load_rules
from cybersentinel.enrichment import (
    Enricher,
    EnrichmentCache,
    EnrichmentResult,
    MockProvider,
    ThreatIntelProvider,
)
from cybersentinel.enrichment.virustotal import VirusTotalProvider
from cybersentinel.ingestion.loader import IngestionResult, ingest_file
from cybersentinel.ingestion.models import Alert, Severity
from cybersentinel.ioc import ExtractionResult, Indicator, extract_from_alerts

PROVIDER_NAMES = frozenset({"mock", "virustotal"})
_SEVERITY_ORDER = {severity: index for index, severity in enumerate(Severity)}


class PipelineOptions(BaseModel):
    model_config = ConfigDict(frozen=True)

    providers: tuple[str, ...] = ("mock",)
    enrich: bool = True
    cache_path: str | None = None
    max_lookups: int | None = Field(default=20, ge=0)
    rules_dir: str | None = None
    default_source: str | None = None
    correlation: CorrelationSettings = CorrelationSettings()


class AnalysisResult(BaseModel):
    """Everything the pipeline observed and concluded for one run."""

    run_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    started_at: datetime
    finished_at: datetime
    tool_version: str = __version__
    options: PipelineOptions
    inputs: list[IngestionResult]
    alerts: list[Alert]
    extraction: ExtractionResult
    enrichment: list[EnrichmentResult]
    enrichment_requests: int
    rules: list[str]
    findings: list[DetectionResult]
    attack_version: str
    attack_notice: str
    attack_mappings: list[TechniqueMapping]
    correlation: CorrelationResult

    @property
    def ok(self) -> bool:
        return all(i.ok for i in self.inputs)


def build_providers(names: Sequence[str]) -> list[ThreatIntelProvider]:
    """Create providers by name. Raises ConfigError (e.g. missing API key)
    or ValueError (unknown name / unreadable mock data)."""
    providers: list[ThreatIntelProvider] = []
    for name in dict.fromkeys(names):  # de-duplicate, keep order
        if name == "mock":
            providers.append(MockProvider.from_file())
        elif name == "virustotal":
            providers.append(VirusTotalProvider.from_env())
        else:
            raise ValueError(f"unknown provider {name!r}")
    return providers


def enrichment_by_alert(
    alerts: Sequence[Alert], extraction: ExtractionResult, results: Sequence[EnrichmentResult]
) -> dict[uuid.UUID, list[EnrichmentResult]]:
    """Give each alert only the enrichment results for its own indicators."""
    by_indicator: dict[Indicator, list[EnrichmentResult]] = {}
    for result in results:
        by_indicator.setdefault(result.indicator, []).append(result)
    per_alert: dict[uuid.UUID, list[EnrichmentResult]] = {a.alert_id: [] for a in alerts}
    for obs in extraction.observations:
        per_alert[obs.alert_id].extend(by_indicator.get(obs.indicator, []))
    return per_alert


def run_enrichment(
    options: PipelineOptions,
    extraction: ExtractionResult,
    providers: Sequence[ThreatIntelProvider] | None = None,
) -> tuple[list[EnrichmentResult], int]:
    """Enrich every extracted indicator. ``providers`` overrides the
    providers named in ``options`` (used by the evaluation harness)."""
    if providers is None:
        providers = build_providers(options.providers)
    cache = EnrichmentCache(options.cache_path) if options.cache_path else EnrichmentCache()
    try:
        enricher = Enricher(providers, cache, max_lookups=options.max_lookups)
        results = enricher.enrich_many(item.indicator for item in extraction.indicators)
    finally:
        cache.close()
    return results, enricher.lookups_made


def run_pipeline(
    paths: Sequence[str | Path],
    options: PipelineOptions | None = None,
    settings: Settings | None = None,
    *,
    now: datetime | None = None,
) -> AnalysisResult:
    """Run every stage over ``paths``.

    Raises:
        InputFileError: an input file could not be read or parsed.
        ConfigError / ValueError: provider configuration problem.
        RuleLoadError: the rule directory is invalid.
    """
    options = options or PipelineOptions()
    settings = settings or Settings()
    started = datetime.now(UTC)
    rules = load_rules(Path(options.rules_dir)) if options.rules_dir else load_rules()
    inputs = [
        ingest_file(p, settings=settings, default_source=options.default_source, now=now)
        for p in paths
    ]
    alerts = [a for result in inputs for a in result.alerts]
    return analyze_alerts(alerts, options, inputs=inputs, rules=rules, started=started)


def analyze_alerts(
    alerts: Sequence[Alert],
    options: PipelineOptions | None = None,
    *,
    inputs: Sequence[IngestionResult] = (),
    rules: Sequence[DetectionRule] | None = None,
    started: datetime | None = None,
    providers: Sequence[ThreatIntelProvider] | None = None,
) -> AnalysisResult:
    """Run every stage after ingestion over already-validated alerts
    (e.g. alerts loaded from the database by the REST API)."""
    options = options or PipelineOptions()
    started = started or datetime.now(UTC)
    if rules is None:
        rules = load_rules(Path(options.rules_dir)) if options.rules_dir else load_rules()
    alerts = list(alerts)
    extraction = extract_from_alerts(alerts)

    enrichment: list[EnrichmentResult] = []
    requests = 0
    if options.enrich:
        enrichment, requests = run_enrichment(options, extraction, providers)
    per_alert = enrichment_by_alert(alerts, extraction, enrichment)

    engine = DetectionEngine(rules)
    findings = [f for a in alerts for f in engine.evaluate(a, per_alert[a.alert_id])]
    # Most severe first, then most confident; on a tie, findings that show a
    # behaviour (an ATT&CK-mapped technique) come before reputation-only ones.
    findings.sort(
        key=lambda f: (
            -_SEVERITY_ORDER[f.severity],
            -f.confidence.rank,
            not f.attack_techniques,
            f.rule_id,
        )
    )

    catalog = default_catalog()
    correlation = Correlator(options.correlation).correlate(alerts, extraction.observations)

    return AnalysisResult(
        started_at=started,
        finished_at=datetime.now(UTC),
        options=options,
        inputs=list(inputs),
        alerts=alerts,
        extraction=extraction,
        enrichment=enrichment,
        enrichment_requests=requests,
        rules=[r.id for r in rules],
        findings=findings,
        attack_version=catalog.attack_version,
        attack_notice=catalog.notice,
        attack_mappings=map_findings(findings, rules, catalog),
        correlation=correlation,
    )
