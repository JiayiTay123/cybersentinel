import ipaddress
import json
from pathlib import Path

import pytest

from cybersentinel.cli import EXIT_OK, EXIT_UNUSABLE_INPUT, main
from cybersentinel.evaluation.dataset import (
    BENIGN_FAMILIES,
    MALICIOUS_FAMILIES,
    generate,
    write,
)
from cybersentinel.evaluation.metrics import (
    Confusion,
    binary,
    pairwise,
    same_cluster_pairs,
    set_overlap,
)
from cybersentinel.evaluation.runner import evaluate, render_markdown

# --- metrics ------------------------------------------------------------------


def test_binary_confusion_and_rates() -> None:
    c = binary([True, True, False, False, True], [True, False, True, False, True])
    assert (c.tp, c.fp, c.tn, c.fn) == (2, 1, 1, 1)
    assert c.precision == pytest.approx(0.6667)
    assert c.recall == pytest.approx(0.6667)
    assert c.false_positive_rate == 0.5
    assert c.f1 == pytest.approx(0.6667)


def test_undefined_ratios_are_none_not_zero() -> None:
    c = Confusion(tn=5)
    assert c.precision is None
    assert c.recall is None
    assert c.f1 is None
    assert c.false_positive_rate == 0.0


def test_set_overlap_counts_labels() -> None:
    c = set_overlap([{"T1", "T2"}, set()], [{"T1", "T3"}, {"T4"}])
    assert (c.tp, c.fp, c.fn) == (1, 2, 1)


def test_pairs_and_pairwise() -> None:
    truth = same_cluster_pairs({"a": 1, "b": 1, "c": 1, "d": None})
    assert len(truth) == 3
    predicted = same_cluster_pairs({"a": "x", "b": "x", "c": "y", "d": "y"})
    c = pairwise(truth, predicted)
    assert (c.tp, c.fp, c.fn) == (1, 1, 2)


# --- dataset ----------------------------------------------------------------------


def test_dataset_is_deterministic_per_seed() -> None:
    assert generate(1).lines == generate(1).lines
    assert generate(1).lines != generate(2).lines


def test_dataset_composition_matches_design() -> None:
    d = generate(42)
    labels = list(d.labels.values())
    families = {label.family for label in labels}
    assert families == set(MALICIOUS_FAMILIES) | set(BENIGN_FAMILIES) | {"malformed"}
    assert sum(not label.valid for label in labels) == d.meta.malformed_records
    assert len(d.duplicates) == d.meta.duplicate_records
    total_lines = d.meta.alert_records + d.meta.duplicate_records + d.meta.broken_json_lines
    assert len(d.lines) == total_lines
    assert all(label.incident for label in labels if label.malicious)
    assert not any(label.incident for label in labels if not label.malicious)
    assert all(label.evasion for label in labels if label.family == "evasive_powershell")


def test_dataset_uses_only_synthetic_infrastructure() -> None:
    d = generate(42)
    for line in d.lines:
        if line.startswith('{"id": "BROKEN'):
            continue
        record = json.loads(line)
        for key in ("source_ip", "destination_ip"):
            value = record.get(key)
            if value and value != "999.10.10.10":
                address = ipaddress.ip_address(value)
                assert address.is_private, value  # documentation ranges count as private
        domain = record.get("domain")
        if domain:
            assert domain.endswith((".example", ".test")), domain


def test_write_creates_dataset_files(tmp_path: Path) -> None:
    paths = write(generate(3), tmp_path)
    assert {p.name for p in paths.values()} == {"alerts.jsonl", "labels.json", "threat_intel.json"}
    labels = json.loads(paths["labels"].read_text(encoding="utf-8"))
    assert labels["meta"]["seed"] == 3
    assert "SYNTHETIC" in paths["threat_intel"].read_text(encoding="utf-8")


# --- runner -----------------------------------------------------------------------


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory):  # type: ignore[no-untyped-def]
    dataset = generate(42)
    paths = write(dataset, tmp_path_factory.mktemp("dataset"))
    return dataset, evaluate(dataset, paths["alerts"], repeats=1)


def test_results_are_internally_consistent(results) -> None:  # type: ignore[no-untyped-def]
    dataset, r = results
    malicious = sum(label.malicious for label in dataset.labels.values())
    valid = sum(label.valid for label in dataset.labels.values())
    for counts in r.detection.values():
        assert counts["tp"] + counts["fn"] == malicious
        assert counts["tp"] + counts["fp"] + counts["tn"] + counts["fn"] == valid
    assert r.ingestion["all_valid_alerts_ingested"]
    assert r.ingestion["no_malformed_record_ingested"]
    assert r.ingestion["invalid_reported"] == r.ingestion["expected_invalid"]
    assert r.ingestion["duplicates_reported"] == r.ingestion["expected_duplicates"]


def test_zero_error_rate_matches_main_run(results) -> None:  # type: ignore[no-untyped-def]
    _, r = results
    baseline = next(x for x in r.robustness if x["simulated_error_rate"] == 0.0)
    assert baseline["recall_any"] == r.detection["any finding"]["recall"]
    assert baseline["enrichment_success_rate"] == 1.0
    degraded = next(x for x in r.robustness if x["simulated_error_rate"] == 0.5)
    assert degraded["enrichment_success_rate"] < 1.0


def test_evasive_scenarios_are_reported_as_missed(results) -> None:  # type: ignore[no-untyped-def]
    _, r = results
    evasive = next(f for f in r.detection_by_family if f["family"] == "evasive_powershell")
    assert evasive["flagged_any"] == 0  # a known limitation, measured not hidden


def test_markdown_rendering(results) -> None:  # type: ignore[no-untyped-def]
    _, r = results
    md = render_markdown(r)
    for heading in ("## E1", "## E2", "## E3", "## E4", "## E5", "## E6"):
        assert heading in md


# --- CLI ----------------------------------------------------------------------------


def test_evaluate_command_writes_dataset_and_results(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        [
            "evaluate",
            "--seed", "5",
            "--repeats", "1",
            "--dataset-dir", str(tmp_path / "data"),
            "--output", str(tmp_path / "results"),
        ],
        env_file=None,
    )  # fmt: skip
    assert code == EXIT_OK
    assert (tmp_path / "data" / "alerts.jsonl").exists()
    payload = json.loads((tmp_path / "results" / "results.json").read_text(encoding="utf-8"))
    assert payload["dataset"]["seed"] == 5
    assert "precision" in capsys.readouterr().out


def test_evaluate_rejects_bad_arguments() -> None:
    assert main(["evaluate", "--repeats", "0"], env_file=None) == EXIT_UNUSABLE_INPUT
