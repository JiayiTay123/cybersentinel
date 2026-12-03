import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from cybersentinel.ingestion import InputFileError
from cybersentinel.pipeline import PipelineOptions, build_providers, run_pipeline

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"
PHISHING = EXAMPLES / "phishing_defanged.json"
NOW = datetime(2026, 12, 1, tzinfo=UTC)


def test_pipeline_runs_every_stage() -> None:
    result = run_pipeline([PHISHING], now=NOW)
    assert len(result.alerts) == 3
    assert len(result.extraction.indicators) == 6
    assert {r.provider for r in result.enrichment} == {"mock"}
    assert result.enrichment_requests == 6
    assert {f.rule_id for f in result.findings} == {"CS-TI-001", "CS-WIN-005"}
    assert {m.technique_id for m in result.attack_mappings} == {"T1204.002"}
    assert len(result.correlation.groups) == 1
    assert result.attack_version == "20.1"
    assert result.ok


def test_pipeline_records_input_provenance() -> None:
    result = run_pipeline([PHISHING], now=NOW)
    [source] = result.inputs
    assert source.source_sha256 == hashlib.sha256(PHISHING.read_bytes()).hexdigest()
    assert result.started_at <= result.finished_at
    assert result.options.providers == ("mock",)


def test_pipeline_without_enrichment() -> None:
    result = run_pipeline([PHISHING], PipelineOptions(enrich=False), now=NOW)
    assert result.enrichment == []
    assert [f.rule_id for f in result.findings] == ["CS-WIN-005"]
    assert result.attack_mappings == []  # T1204.002 needs a flagged hash


def test_pipeline_combines_files_and_reports_invalid_records() -> None:
    result = run_pipeline([PHISHING, EXAMPLES / "mixed_batch.json"], now=NOW)
    assert len(result.inputs) == 2
    assert len(result.alerts) == 5
    assert not result.ok


def test_pipeline_propagates_unusable_input(tmp_path: Path) -> None:
    with pytest.raises(InputFileError):
        run_pipeline([tmp_path / "missing.json"], now=NOW)


def test_options_validation() -> None:
    with pytest.raises(ValidationError):
        PipelineOptions(max_lookups=-1)
    with pytest.raises(ValueError, match="unknown provider"):
        build_providers(["shodan"])


def test_analyze_alerts_accepts_provider_objects() -> None:
    from cybersentinel.enrichment.mock import MockProvider, MockRecord
    from cybersentinel.ingestion.loader import ingest_file
    from cybersentinel.pipeline import analyze_alerts

    alerts = ingest_file(PHISHING, now=NOW).alerts
    custom = MockProvider(
        [MockRecord(type="domain", value="pay-portal.example", detections=9, total_sources=10)]
    )
    result = analyze_alerts(alerts, PipelineOptions(max_lookups=None), providers=[custom])
    flagged = {r.indicator.value for r in result.enrichment if r.detections}
    assert flagged == {"pay-portal.example"}
