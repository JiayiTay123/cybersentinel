"""Run the evaluation experiments over a generated dataset.

Experiments (all on the same dataset, same rules, same pipeline as the CLI):

E1 Detection accuracy: alert-level precision, recall, F1 and false-positive
   rate when an alert counts as "flagged" if it has any finding, or a finding
   of at least medium / high confidence; per family and per rule.
E2 Enrichment ablation: E1 with threat-intelligence enrichment disabled.
E3 Enrichment robustness: E1 when a share of lookups fail (simulated
   provider errors), plus the enrichment success rate.
E4 Correlation: pairwise precision/recall/F1 of grouping against incident
   ground truth for several windows and both grouping modes; precision of
   confirmed vs potential links; triage-unit reduction.
E5 ATT&CK mapping: technique precision/recall against expected techniques,
   and mappings produced on benign alerts.
E6 Ingestion robustness and processing time.

Timings depend on the machine and are reported with its description; all
other numbers are deterministic for a given seed.
"""

from __future__ import annotations

import hashlib
import platform
import statistics
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from cybersentinel import __version__
from cybersentinel.attack import default_catalog
from cybersentinel.correlation import CorrelationSettings, Correlator, LinkStrength
from cybersentinel.detection import load_rules
from cybersentinel.detection.models import Confidence, DetectionResult
from cybersentinel.enrichment.base import make_result
from cybersentinel.enrichment.cache import CACHEABLE
from cybersentinel.enrichment.mock import MockProvider, MockRecord
from cybersentinel.enrichment.models import EnrichmentResult, LookupStatus
from cybersentinel.evaluation.dataset import AlertLabel, Dataset, DatasetMeta
from cybersentinel.evaluation.metrics import (
    binary,
    pairwise,
    same_cluster_pairs,
    set_overlap,
)
from cybersentinel.ingestion.loader import ingest_file
from cybersentinel.ingestion.models import Alert
from cybersentinel.ioc.models import Indicator
from cybersentinel.pipeline import AnalysisResult, PipelineOptions, analyze_alerts

THRESHOLDS: dict[str, Confidence | None] = {
    "any finding": None,
    "confidence >= medium": Confidence.MEDIUM,
    "confidence >= high": Confidence.HIGH,
}
WINDOWS_MINUTES = (15, 60, 240)
ERROR_RATES = (0.0, 0.2, 0.5)


class FlakyProvider:
    """Wraps a provider and fails a deterministic share of lookups, to test
    how detection degrades when threat intelligence is unavailable."""

    name = "mock"
    sends_data_externally = False

    def __init__(self, inner: MockProvider, error_rate: float, seed: int) -> None:
        self.inner = inner
        self.error_rate = error_rate
        self.seed = seed
        self.supported_types = inner.supported_types

    def _fails(self, indicator: Indicator) -> bool:
        digest = hashlib.sha256(f"{self.seed}:{indicator.type}:{indicator.value}".encode()).digest()
        return int.from_bytes(digest[:4], "big") / 2**32 < self.error_rate

    def lookup(self, indicator: Indicator) -> EnrichmentResult:
        if self._fails(indicator):
            return make_result(
                indicator,
                self.name,
                LookupStatus.ERROR,
                "simulated provider failure",
                error="simulated",
            )
        return self.inner.lookup(indicator)


class EvaluationResults(BaseModel):
    tool_version: str
    attack_version: str
    rules: list[str]
    dataset: DatasetMeta
    environment: dict[str, str]
    ingestion: dict[str, Any]
    detection: dict[str, dict[str, Any]]
    detection_by_family: list[dict[str, Any]]
    phishing_by_intel: list[dict[str, Any]]
    rules_breakdown: list[dict[str, Any]]
    enrichment: dict[str, Any]
    enrichment_ablation: dict[str, dict[str, Any]]
    robustness: list[dict[str, Any]]
    correlation: list[dict[str, Any]]
    link_precision: list[dict[str, Any]]
    attack: dict[str, Any]
    timing: dict[str, Any]


# --- helpers -------------------------------------------------------------------


def _flagged(findings: Sequence[DetectionResult], threshold: Confidence | None) -> bool:
    if threshold is None:
        return bool(findings)
    return any(f.confidence.rank >= threshold.rank for f in findings)


def _findings_by_source(
    result: AnalysisResult, sources: dict[str, str]
) -> dict[str, list[DetectionResult]]:
    by_source: dict[str, list[DetectionResult]] = defaultdict(list)
    for finding in result.findings:
        by_source[sources[str(finding.alert_id)]].append(finding)
    return by_source


def _detection(
    result: AnalysisResult, alerts: list[Alert], labels: dict[str, AlertLabel]
) -> dict[str, dict[str, Any]]:
    sources = {str(a.alert_id): a.source_alert_id or "" for a in alerts}
    findings = _findings_by_source(result, sources)
    ids = [a.source_alert_id or "" for a in alerts]
    truth = [labels[i].malicious for i in ids]
    return {
        name: binary(truth, [_flagged(findings[i], th) for i in ids]).summary()
        for name, th in THRESHOLDS.items()
    }


def _analyze(alerts: list[Alert], provider: Any, *, enrich: bool = True) -> AnalysisResult:
    options = PipelineOptions(enrich=enrich, max_lookups=None)
    return analyze_alerts(alerts, options, rules=load_rules(), providers=[provider])


# --- main entry point -----------------------------------------------------------


def evaluate(dataset: Dataset, alerts_path: Path, *, repeats: int = 3) -> EvaluationResults:
    labels = dataset.labels
    provider = MockProvider([MockRecord.model_validate(r) for r in dataset.threat_intel])

    # E6a ingestion of the raw file (malformed records, broken lines, duplicates)
    ingest_start = time.perf_counter()
    ingestion = ingest_file(alerts_path)
    ingest_seconds = time.perf_counter() - ingest_start
    alerts = ingestion.alerts
    ids = [a.source_alert_id or "" for a in alerts]
    expected_valid = sorted(i for i, label in labels.items() if label.valid)
    ingestion_summary = {
        "lines": len(dataset.lines),
        "alerts_ingested": len(alerts),
        "expected_valid_alerts": len(expected_valid),
        "all_valid_alerts_ingested": sorted(ids) == expected_valid,
        "invalid_reported": len(ingestion.errors),
        "expected_invalid": dataset.meta.malformed_records + dataset.meta.broken_json_lines,
        "duplicates_reported": len(ingestion.duplicates),
        "expected_duplicates": dataset.meta.duplicate_records,
        "no_malformed_record_ingested": not any(not labels[i].valid for i in ids),
    }

    # E1 + E6b: full pipeline, timed over several runs
    timings = []
    main: AnalysisResult | None = None
    for _ in range(repeats):
        start = time.perf_counter()
        main = _analyze(alerts, provider)
        timings.append(time.perf_counter() - start)
    assert main is not None  # noqa: S101 - repeats >= 1 is validated by the CLI

    sources = {str(a.alert_id): a.source_alert_id or "" for a in alerts}
    findings = _findings_by_source(main, sources)
    detection = _detection(main, alerts, labels)

    by_family: dict[str, list[str]] = defaultdict(list)
    for i in ids:
        by_family[labels[i].family].append(i)
    family_rows = [
        {
            "family": family,
            "malicious": labels[members[0]].malicious,
            "alerts": len(members),
            "flagged_any": sum(_flagged(findings[i], None) for i in members),
            "flagged_medium_plus": sum(_flagged(findings[i], Confidence.MEDIUM) for i in members),
        }
        for family, members in sorted(
            by_family.items(), key=lambda kv: (not labels[kv[1][0]].malicious, kv[0])
        )
    ]

    phishing_rows = []
    for known in (True, False):
        members = [
            i
            for i in ids
            if labels[i].family == "phishing_chain" and labels[i].indicators_known is known
        ]
        phishing_rows.append(
            {
                "indicators_in_threat_intel": known,
                "alerts": len(members),
                "flagged_any": sum(_flagged(findings[i], None) for i in members),
            }
        )

    rule_rows = []
    for rule in load_rules():
        on = [i for i in ids if any(f.rule_id == rule.id for f in findings[i])]
        expected = [i for i in ids if rule.id in labels[i].expected_rules]
        hit = [i for i in expected if i in on]
        rule_rows.append(
            {
                "rule": rule.id,
                "findings": len(on),
                "on_malicious_alerts": sum(labels[i].malicious for i in on),
                "precision": round(sum(labels[i].malicious for i in on) / len(on), 4)
                if on
                else None,
                "expected": len(expected),
                "recall_vs_expected": round(len(hit) / len(expected), 4) if expected else None,
            }
        )

    statuses = Counter(r.status.value for r in main.enrichment)
    definitive = sum(statuses[s.value] for s in CACHEABLE)
    enrichment_summary = {
        "lookups": len(main.enrichment),
        "by_status": dict(sorted(statuses.items())),
        "success_rate": round(definitive / len(main.enrichment), 4) if main.enrichment else None,
    }

    # E2 ablation
    without = _analyze(alerts, provider, enrich=False)
    ablation = {
        "with enrichment": detection,
        "without enrichment": _detection(without, alerts, labels),
    }

    # E3 robustness
    robustness = []
    for rate in ERROR_RATES:
        result = _analyze(alerts, FlakyProvider(provider, rate, dataset.meta.seed))
        st = Counter(r.status for r in result.enrichment)
        ok = sum(st[s] for s in CACHEABLE)
        det = _detection(result, alerts, labels)
        robustness.append(
            {
                "simulated_error_rate": rate,
                "enrichment_success_rate": round(ok / len(result.enrichment), 4),
                "recall_any": det["any finding"]["recall"],
                "precision_any": det["any finding"]["precision"],
                "recall_medium_plus": det["confidence >= medium"]["recall"],
            }
        )

    # E4 correlation
    incident = {i: labels[i].incident for i in ids}
    truth_pairs = same_cluster_pairs(incident)
    by_uuid = {str(a.alert_id): a.source_alert_id or "" for a in alerts}
    correlation_rows = []
    link_rows: list[dict[str, Any]] = []
    for window in WINDOWS_MINUTES:
        for confirmed_only in (False, True):
            settings = CorrelationSettings(
                window=timedelta(minutes=window), group_potential_links=not confirmed_only
            )
            corr = Correlator(settings).correlate(alerts, main.extraction.observations)
            predicted: dict[str, str | None] = dict.fromkeys(ids)
            for group in corr.groups:
                for member in group.alert_ids:
                    predicted[by_uuid[str(member)]] = str(group.group_id)
            scores = pairwise(truth_pairs, same_cluster_pairs(predicted))
            units = len(corr.groups) + len(corr.unrelated_alert_ids)
            correlation_rows.append(
                {
                    "window_minutes": window,
                    "grouping": "confirmed links only" if confirmed_only else "all links",
                    "groups": len(corr.groups),
                    "pair_precision": scores.precision,
                    "pair_recall": scores.recall,
                    "pair_f1": scores.f1,
                    "triage_units": units,
                    "unit_reduction": round(1 - units / len(alerts), 4),
                }
            )
            if not confirmed_only and window == 60:
                for strength in LinkStrength:
                    links = [link for link in corr.links if link.strength is strength]
                    same = sum(
                        1
                        for link in links
                        if incident[by_uuid[str(link.earlier)]] is not None
                        and incident[by_uuid[str(link.earlier)]]
                        == incident[by_uuid[str(link.later)]]
                    )
                    link_rows.append(
                        {
                            "strength": strength.value,
                            "links": len(links),
                            "same_incident": same,
                            "precision": round(same / len(links), 4) if links else None,
                        }
                    )

    # E5 ATT&CK
    predicted_techniques: dict[str, set[str]] = defaultdict(set)
    for mapping in main.attack_mappings:
        predicted_techniques[sources[str(mapping.alert_id)]].add(mapping.technique_id)
    malicious_ids = [i for i in ids if labels[i].malicious]
    overlap_all = set_overlap(
        [set(labels[i].expected_techniques) for i in ids], [predicted_techniques[i] for i in ids]
    )
    exact = sum(
        predicted_techniques[i] == set(labels[i].expected_techniques) for i in malicious_ids
    )
    benign_mapped = [i for i in ids if not labels[i].malicious and predicted_techniques[i]]
    out_of_coverage = Counter(t for i in ids for t in labels[i].out_of_coverage_techniques)
    attack_summary = {
        # tn and the false-positive rate are undefined for open label sets.
        "micro": {
            k: v for k, v in overlap_all.summary().items() if k not in {"tn", "false_positive_rate"}
        },
        "malicious_alerts": len(malicious_ids),
        "exact_match_malicious": exact,
        "exact_match_rate_malicious": round(exact / len(malicious_ids), 4),
        "benign_alerts_with_mappings": len(benign_mapped),
        "benign_mapped_techniques": dict(
            sorted(Counter(t for i in benign_mapped for t in predicted_techniques[i]).items())
        ),
        "out_of_coverage_techniques": dict(out_of_coverage),
    }

    median = statistics.median(timings)
    timing = {
        "repeats": repeats,
        "pipeline_seconds_median": round(median, 4),
        "pipeline_seconds_all": [round(t, 4) for t in timings],
        "per_alert_ms_median": round(median / len(alerts) * 1000, 3),
        "ingestion_seconds": round(ingest_seconds, 4),
        "note": "Wall-clock time on the machine below; not comparable across machines.",
    }

    return EvaluationResults(
        tool_version=__version__,
        attack_version=default_catalog().attack_version,
        rules=[r.id for r in load_rules()],
        dataset=dataset.meta,
        environment={
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(),
        },
        ingestion=ingestion_summary,
        detection=detection,
        detection_by_family=family_rows,
        phishing_by_intel=phishing_rows,
        rules_breakdown=rule_rows,
        enrichment=enrichment_summary,
        enrichment_ablation=ablation,
        robustness=robustness,
        correlation=correlation_rows,
        link_precision=link_rows,
        attack=attack_summary,
        timing=timing,
    )


# --- rendering -----------------------------------------------------------------


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(_fmt(c) for c in row) + " |" for row in rows]
    return "\n".join(lines)


def render_markdown(r: EvaluationResults) -> str:
    m = r.dataset
    out = [
        "# CyberSentinel evaluation results",
        "",
        "Generated by `cybersentinel evaluate`. Every number below was measured by",
        "running the pipeline on the synthetic dataset described here; timings are",
        "machine-specific. Interpret with the limitations in `docs/limitations.md`.",
        "",
        "## Setup",
        "",
        f"- CyberSentinel {r.tool_version}, rules: {', '.join(r.rules)}, "
        f"ATT&CK v{r.attack_version}",
        f"- Dataset: seed {m.seed}, scale {m.scale}, {m.alert_records} alert records "
        f"(+{m.duplicate_records} exact duplicates, {m.broken_json_lines} broken JSON lines; "
        f"{m.malformed_records} of the records are malformed)",
        f"- Environment: Python {r.environment['python']} on {r.environment['platform']}",
        "",
        "## E1 Detection accuracy (alert level)",
        "",
        _table(
            ["Flagged when", "TP", "FP", "TN", "FN", "Precision", "Recall", "F1", "FPR"],
            [
                [
                    name,
                    d["tp"],
                    d["fp"],
                    d["tn"],
                    d["fn"],
                    d["precision"],
                    d["recall"],
                    d["f1"],
                    d["false_positive_rate"],
                ]
                for name, d in r.detection.items()
            ],
        ),
        "",
        "### By scenario family",
        "",
        _table(
            ["Family", "Malicious", "Alerts", "Flagged (any)", "Flagged (>= medium)"],
            [
                [
                    f["family"],
                    "yes" if f["malicious"] else "no",
                    f["alerts"],
                    f["flagged_any"],
                    f["flagged_medium_plus"],
                ]
                for f in r.detection_by_family
            ],
        ),
        "",
        "### Phishing alerts by threat-intelligence coverage",
        "",
        _table(
            ["Infrastructure in threat intel", "Alerts", "Flagged (any)"],
            [
                ["yes" if p["indicators_in_threat_intel"] else "no", p["alerts"], p["flagged_any"]]
                for p in r.phishing_by_intel
            ],
        ),
        "",
        "### By rule",
        "",
        _table(
            [
                "Rule",
                "Findings",
                "On malicious alerts",
                "Precision",
                "Expected",
                "Recall vs expected",
            ],
            [
                [
                    x["rule"],
                    x["findings"],
                    x["on_malicious_alerts"],
                    x["precision"],
                    x["expected"],
                    x["recall_vs_expected"],
                ]
                for x in r.rules_breakdown
            ],
        ),
        "",
        "## E2 Enrichment ablation",
        "",
        _table(
            ["Condition", "Threshold", "Precision", "Recall", "F1", "FPR"],
            [
                [cond, name, d["precision"], d["recall"], d["f1"], d["false_positive_rate"]]
                for cond, det in r.enrichment_ablation.items()
                for name, d in det.items()
            ],
        ),
        "",
        f"Enrichment lookups: {r.enrichment['lookups']}, by status {r.enrichment['by_status']}, "
        f"success rate {_fmt(r.enrichment['success_rate'])}.",
        "",
        "## E3 Robustness to enrichment failures",
        "",
        _table(
            [
                "Simulated error rate",
                "Enrichment success",
                "Recall (any)",
                "Precision (any)",
                "Recall (>= medium)",
            ],
            [
                [
                    x["simulated_error_rate"],
                    x["enrichment_success_rate"],
                    x["recall_any"],
                    x["precision_any"],
                    x["recall_medium_plus"],
                ]
                for x in r.robustness
            ],
        ),
        "",
        "## E4 Correlation",
        "",
        _table(
            [
                "Window (min)",
                "Grouping",
                "Groups",
                "Pair precision",
                "Pair recall",
                "Pair F1",
                "Triage units",
                "Unit reduction",
            ],
            [
                [
                    x["window_minutes"],
                    x["grouping"],
                    x["groups"],
                    x["pair_precision"],
                    x["pair_recall"],
                    x["pair_f1"],
                    x["triage_units"],
                    x["unit_reduction"],
                ]
                for x in r.correlation
            ],
        ),
        "",
        "Link precision by strength (60-minute window): share of links whose two alerts",
        "belong to the same ground-truth incident.",
        "",
        _table(
            ["Strength", "Links", "Same incident", "Precision"],
            [
                [x["strength"], x["links"], x["same_incident"], x["precision"]]
                for x in r.link_precision
            ],
        ),
        "",
        "## E5 ATT&CK mapping",
        "",
        f"- Micro precision {_fmt(r.attack['micro']['precision'])}, recall "
        f"{_fmt(r.attack['micro']['recall'])}, F1 {_fmt(r.attack['micro']['f1'])} "
        f"(TP {r.attack['micro']['tp']}, FP {r.attack['micro']['fp']}, "
        f"FN {r.attack['micro']['fn']})",
        f"- Exact technique-set match on malicious alerts: {r.attack['exact_match_malicious']} / "
        f"{r.attack['malicious_alerts']} ({_fmt(r.attack['exact_match_rate_malicious'])})",
        f"- Benign alerts that received a mapping: {r.attack['benign_alerts_with_mappings']} "
        f"({r.attack['benign_mapped_techniques']})",
        f"- Techniques present but outside rule coverage: {r.attack['out_of_coverage_techniques']}",
        "",
        "## E6 Ingestion and processing time",
        "",
        f"- Alerts ingested: {r.ingestion['alerts_ingested']} of "
        f"{r.ingestion['expected_valid_alerts']} valid records "
        f"(all valid ingested: {r.ingestion['all_valid_alerts_ingested']}; no malformed record "
        f"ingested: {r.ingestion['no_malformed_record_ingested']})",
        f"- Invalid records reported: {r.ingestion['invalid_reported']} "
        f"(expected {r.ingestion['expected_invalid']}); duplicates reported: "
        f"{r.ingestion['duplicates_reported']} (expected {r.ingestion['expected_duplicates']})",
        f"- Pipeline wall-clock (enrich, detect, map, correlate): median "
        f"{r.timing['pipeline_seconds_median']} s over {r.timing['repeats']} runs "
        f"({r.timing['per_alert_ms_median']} ms per alert); "
        f"ingestion {r.timing['ingestion_seconds']} s",
        "",
    ]
    return "\n".join(out)
