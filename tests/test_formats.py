"""Tests for JSON and Markdown output formats."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from depaudit.cli import app
from depaudit.models import Dependency, ScanResult, Vulnerability
from depaudit.renderers.json_renderer import render_json
from depaudit.renderers.markdown_renderer import render_markdown


def _dep(name: str = "requests", version: str = "2.19.0") -> Dependency:
    return Dependency(name=name, version=version, ecosystem="PyPI", source_file="r.txt")


def _vuln() -> Vulnerability:
    return Vulnerability(
        id="GHSA-test-1234",
        summary="Test advisory",
        severity="HIGH",
        fixed_version="2.20.0",
        reference_url="https://example.com",
    )


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture()
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    fake = tmp_path / "home"
    monkeypatch.setattr(Path, "home", lambda: fake)
    return fake


# ---------------------------------------------------------------------------
# JSON renderer unit tests
# ---------------------------------------------------------------------------


def test_json_valid() -> None:
    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    text = render_json(results)
    data = json.loads(text)
    assert isinstance(data, dict)


def test_json_has_summary() -> None:
    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    data = json.loads(render_json(results))
    assert data["summary"]["total_packages"] == 1
    assert data["summary"]["vulnerable"] == 1


def test_json_has_results_array() -> None:
    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    data = json.loads(render_json(results))
    assert isinstance(data["results"], list)
    assert len(data["results"]) == 1
    assert data["results"][0]["package"] == "requests"


def test_json_has_grade() -> None:
    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    data = json.loads(render_json(results))
    assert "grade" in data
    assert data["grade"] == "D"  # HIGH vuln ->grade D


def test_json_includes_fixes_when_provided() -> None:
    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    fixes = [{"command": "pip install --upgrade requests==2.20.0", "reason": "fixes HIGH"}]
    data = json.loads(render_json(results, fixes=fixes))
    assert "fixes" in data
    assert len(data["fixes"]) == 1


def test_json_no_fixes_key_when_none() -> None:
    results = [ScanResult(dependency=_dep())]
    data = json.loads(render_json(results))
    assert "fixes" not in data


# ---------------------------------------------------------------------------
# Markdown renderer unit tests
# ---------------------------------------------------------------------------


def test_markdown_has_header() -> None:
    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    text = render_markdown(results)
    assert text.startswith("# depaudit Scan Report")


def test_markdown_has_table() -> None:
    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    text = render_markdown(results)
    assert "| Package |" in text
    assert "| requests |" in text


def test_markdown_clean_scan() -> None:
    results = [ScanResult(dependency=_dep())]
    text = render_markdown(results)
    assert "No known vulnerabilities found" in text


def test_markdown_includes_fixes() -> None:
    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    fixes = [{"command": "pip install --upgrade requests==2.20.0", "reason": "fixes HIGH"}]
    text = render_markdown(results, fixes=fixes)
    assert "## Suggested Fixes" in text


# ---------------------------------------------------------------------------
# CLI integration: --output flag
# ---------------------------------------------------------------------------


def test_output_writes_json_file(
    runner: CliRunner, fake_home: Path, tmp_path: Path
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("# empty\n", encoding="utf-8")
    out = tmp_path / "report.json"

    result = runner.invoke(
        app, ["scan", str(project), "--format", "json", "--output", str(out), "--no-cache"]
    )
    assert result.exit_code == 0
    assert out.exists()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "summary" in data


def test_output_writes_markdown_file(
    runner: CliRunner, fake_home: Path, tmp_path: Path
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("# empty\n", encoding="utf-8")
    out = tmp_path / "report.md"

    result = runner.invoke(
        app, ["scan", str(project), "--format", "markdown", "--output", str(out), "--no-cache"]
    )
    assert result.exit_code == 0
    assert out.exists()
    assert "# depaudit Scan Report" in out.read_text(encoding="utf-8")


def test_output_errors_on_table(
    runner: CliRunner, fake_home: Path, tmp_path: Path
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("# empty\n", encoding="utf-8")
    out = tmp_path / "report.txt"

    result = runner.invoke(
        app, ["scan", str(project), "--output", str(out), "--no-cache"]
    )
    assert result.exit_code == 1
    assert not out.exists()
