import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from cybersentinel.pipeline import PipelineOptions, run_pipeline
from cybersentinel.reporting import (
    InvestigationReport,
    ReportWriteError,
    build_report,
    render,
    render_markdown,
    write_report,
)
from cybersentinel.reporting.markdown import block, code, text

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "alerts"
PHISHING = EXAMPLES / "phishing_defanged.json"
NOW = datetime(2026, 12, 1, tzinfo=UTC)


def report_for(*paths: Path, **options: Any) -> InvestigationReport:
    return build_report(run_pipeline(list(paths), PipelineOptions(**options), now=NOW))


# --- content ---------------------------------------------------------------


def test_summary_is_derived_from_findings() -> None:
    report = report_for(PHISHING)
    s = report.summary
    assert s.title.startswith("Executable run from a user's Downloads or Temp folder")
    assert s.severity is not None
    assert s.severity.value == "medium"
    assert "not likelihood" in s.severity_basis
    assert s.status.endswith("pending analyst review")
    assert any("3 alert(s) from 3 source(s)" in line for line in s.observed_activity)
    assert any(line.startswith("CS-WIN-005") for line in s.key_conclusions)


def test_facts_and_analysis_are_separate_sections() -> None:
    report = report_for(PHISHING)
    assert len(report.facts.alerts) == 3
    assert len(report.facts.indicators) == 6
    assert report.facts.inputs[0].sha256 == report.evidence_references.input_files[PHISHING.name]
    assert {f.rule_id for f in report.analysis.findings} == {"CS-WIN-005", "CS-TI-001"}
    assert [t.rule_ids for t in report.analysis.timeline][-1] == ["CS-WIN-005", "CS-TI-001"]


def test_recommendations_and_gaps_are_deduplicated_with_sources() -> None:
    report = report_for(PHISHING)
    texts = [r.text for r in report.recommendations]
    assert texts[0].startswith("Validate each finding")
    assert len(texts) == len(set(texts))
    reputation_gap = next(r for r in report.evidence_to_collect if "Reputation" in r.text)
    assert reputation_gap.from_rules == ["CS-TI-001"]


def test_limitations_reflect_what_happened() -> None:
    limitations = " ".join(report_for(PHISHING).limitations)
    assert "SYNTHETIC" in limitations
    assert "contextual links" in limitations
    assert "CS-TI-001: Reputation can be outdated" in limitations

    no_enrich = " ".join(report_for(PHISHING, enrich=False).limitations)
    assert "enrichment was disabled" in no_enrich

    invalid = " ".join(report_for(EXAMPLES / "mixed_batch.json").limitations)
    assert "1 invalid input record" in invalid
    assert "assumed to be UTC" in invalid


def test_no_findings_means_no_severity(tmp_path: Path) -> None:
    alert = {"timestamp": "2026-11-28T09:00:00Z", "source": "t", "severity": "low", "title": "ok"}
    path = tmp_path / "quiet.json"
    path.write_text(json.dumps(alert), encoding="utf-8")
    report = report_for(path)
    assert report.summary.severity is None
    assert report.summary.title == "No rule-based findings in 1 alert(s)"
    assert "not assigned" in report.summary.severity_basis
    assert "not evidence that the activity is benign" in render_markdown(report)


def test_long_command_lines_are_truncated(tmp_path: Path) -> None:
    alert = {
        "timestamp": "2026-11-28T09:00:00Z",
        "source": "t",
        "severity": "low",
        "title": "long",
        "command_line": "x" * 2000,
    }
    path = tmp_path / "long.json"
    path.write_text(json.dumps(alert), encoding="utf-8")
    fact = report_for(path).facts.alerts[0]
    assert fact.command_line is not None
    assert len(fact.command_line) == 500
    assert fact.command_line_truncated


# --- rendering -------------------------------------------------------------


def test_json_render_round_trips() -> None:
    report = report_for(PHISHING)
    restored = InvestigationReport.model_validate_json(render(report, "json"))
    assert restored == report


def test_markdown_has_all_sections() -> None:
    md = render_markdown(report_for(PHISHING))
    for heading in (
        "## 1. Summary",
        "### Observed activity (facts)",
        "### Key conclusions (automated analysis)",
        "## 2. Observed facts",
        "## 3. Analysis (automated conclusions)",
        "### 3.4 MITRE ATT&CK® techniques (v20.1)",
        "## 4. Recommendations",
        "## 5. Additional evidence to collect",
        "## 6. Limitations",
        "## 7. Evidence references",
        "## 8. Reproducibility",
    ):
        assert heading in md, heading
    assert "The MITRE Corporation" in md


# --- markdown injection ----------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "[click me](javascript:alert(1))",
        "![img](https://evil.example/x.png)",
        "https://evil.example/login",
        "www.evil.example",
        "billing@evil.example",
        "| fake | table |",
        "**bold** _it_ ~~strike~~",
    ],
)
def test_text_neutralises_active_markdown(payload: str) -> None:
    escaped = text(payload)
    assert "<" not in escaped
    assert "](" not in escaped.replace("\\]", "")  # no unescaped link syntax
    assert "s://" not in escaped  # the colon is escaped, so no auto-link
    assert "www." not in escaped.lower()
    assert "@" not in escaped.replace("\\@", "")
    assert "|" not in escaped.replace("\\|", "")


@pytest.mark.parametrize("payload", ["# Fake heading", "- fake item", "> quote", "1. one"])
def test_text_cannot_start_a_block(payload: str) -> None:
    # Either backslash-escaped, or (for ">") turned into the inert entity &gt;.
    assert text(payload).startswith(("\\", "&gt;"))


def test_text_collapses_newlines() -> None:
    assert "\n" not in text("line one\n## Injected section\r\nmore")


def test_code_span_survives_backticks_and_pipes() -> None:
    assert code("a`b") == "``a`b``"
    assert code("``x") == "``` ``x ```"
    assert code("a|b", table=True) == "`a\\|b`"


def test_block_fence_is_longer_than_content_runs() -> None:
    rendered = block("echo ```` done")
    assert rendered.startswith("`````text\n")
    assert rendered.endswith("\n`````")


def test_malicious_alert_fields_are_inert_in_report(tmp_path: Path) -> None:
    alert = {
        "timestamp": "2026-11-28T09:00:00Z",
        "source": "t",
        "severity": "low",
        "title": "<script>x</script> [link](https://evil.example)\n# Fake",
        "user": "a|b`c",
        "command_line": "cmd ```\n## not a heading",
    }
    path = tmp_path / "evil.json"
    path.write_text(json.dumps(alert), encoding="utf-8")
    md = render_markdown(report_for(path))
    assert "<script>" not in md
    assert "](https://evil" not in md
    assert "\n# Fake" not in md
    assert "\n## not a heading" in md  # only inside the fenced block...
    assert "````text\ncmd ```\n## not a heading\n````" in md  # ...which is closed safely


# --- writing ---------------------------------------------------------------


def test_write_report_creates_both_formats(tmp_path: Path) -> None:
    report = report_for(PHISHING)
    paths = write_report(report, tmp_path / "out", ["json", "markdown"])
    assert [p.suffix for p in paths] == [".json", ".md"]
    assert all(p.name.startswith(f"cybersentinel-report-{report.report_id}") for p in paths)
    assert json.loads(paths[0].read_text(encoding="utf-8"))["report_id"] == str(report.report_id)


def test_write_report_never_overwrites(tmp_path: Path) -> None:
    report = report_for(PHISHING)
    write_report(report, tmp_path, ["json"])
    with pytest.raises(ReportWriteError, match="already exists"):
        write_report(report, tmp_path, ["json"])


def test_write_report_rejects_file_as_directory(tmp_path: Path) -> None:
    target = tmp_path / "not-a-dir"
    target.write_text("x", encoding="utf-8")
    with pytest.raises(ReportWriteError, match="not a directory"):
        write_report(report_for(PHISHING), target, ["json"])
