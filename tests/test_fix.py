"""Tests for the --fix flag and fix suggestion logic."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from depaudit.cli import _build_fixes, app
from depaudit.models import Dependency, ScanResult, Vulnerability


def _dep(name: str = "requests", version: str = "2.19.0", ecosystem: str = "PyPI") -> Dependency:
    return Dependency(name=name, version=version, ecosystem=ecosystem, source_file="r.txt")


def _vuln(
    severity: str = "HIGH",
    fixed_version: str | None = "2.20.0",
    vuln_id: str = "GHSA-test",
) -> Vulnerability:
    return Vulnerability(id=vuln_id, severity=severity, fixed_version=fixed_version)


def test_fix_pypi_suggests_upgrade() -> None:
    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    fixes = _build_fixes(results)
    assert len(fixes) == 1
    assert fixes[0]["command"] == "pip install --upgrade requests==2.20.0"


def test_fix_npm_suggests_install() -> None:
    results = [
        ScanResult(
            dependency=_dep("lodash", "4.17.0", "npm"),
            vulnerabilities=[_vuln(fixed_version="4.17.21")],
        )
    ]
    fixes = _build_fixes(results)
    assert len(fixes) == 1
    assert fixes[0]["command"] == "npm install lodash@4.17.21"


def test_fix_no_fix_available() -> None:
    results = [
        ScanResult(
            dependency=_dep(),
            vulnerabilities=[_vuln(fixed_version=None, vuln_id="GHSA-nope")],
        )
    ]
    fixes = _build_fixes(results)
    assert len(fixes) == 1
    assert "no fix available" in fixes[0]["reason"]
    assert "GHSA-nope" in fixes[0]["reason"]


def test_fix_multiple_vulns_uses_highest() -> None:
    results = [
        ScanResult(
            dependency=_dep(),
            vulnerabilities=[
                _vuln(fixed_version="2.20.0", vuln_id="GHSA-1"),
                _vuln(fixed_version="2.31.0", vuln_id="GHSA-2"),
            ],
        )
    ]
    fixes = _build_fixes(results)
    assert len(fixes) == 1
    assert "2.31.0" in fixes[0]["command"]


def test_fix_no_vulns_no_section() -> None:
    results = [ScanResult(dependency=_dep())]
    fixes = _build_fixes(results)
    assert fixes == []


def test_fix_in_json() -> None:
    """--format json --fix should include a fixes array."""
    import json

    from depaudit.renderers.json_renderer import render_json

    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    fixes = _build_fixes(results)
    data = json.loads(render_json(results, fixes=fixes))
    assert "fixes" in data
    assert len(data["fixes"]) == 1


def test_fix_in_markdown() -> None:
    """--format markdown --fix should include a Suggested Fixes section."""
    from depaudit.renderers.markdown_renderer import render_markdown

    results = [ScanResult(dependency=_dep(), vulnerabilities=[_vuln()])]
    fixes = _build_fixes(results)
    text = render_markdown(results, fixes=fixes)
    assert "## Suggested Fixes" in text


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture()
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    fake = tmp_path / "home"
    monkeypatch.setattr(Path, "home", lambda: fake)
    return fake


def test_fix_flag_parses(runner: CliRunner, fake_home: Path, tmp_path: Path) -> None:
    """Just verify --fix doesn't crash on an empty project."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("# empty\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(project), "--fix", "--no-cache"])
    assert result.exit_code == 0
