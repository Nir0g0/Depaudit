"""Tests for CLI helpers."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from depaudit.cache import Cache
from depaudit.cli import _parser_for_file, app
from depaudit.parsers.package_json import PackageJsonParser
from depaudit.parsers.pyproject import PyProjectParser
from depaudit.parsers.requirements import RequirementsParser


@pytest.mark.parametrize(
    "filename,expected_cls",
    [
        ("requirements.txt", RequirementsParser),
        ("requirements_dev.txt", RequirementsParser),
        ("requirements-prod.txt", RequirementsParser),
        ("pyproject.toml", PyProjectParser),
        ("package.json", PackageJsonParser),
        ("package-lock.json", PackageJsonParser),
    ],
)
def test_parser_for_file_inference(filename: str, expected_cls: type) -> None:
    parser = _parser_for_file(Path(filename))
    assert isinstance(parser, expected_cls)


@pytest.mark.parametrize(
    "filename",
    ["Pipfile", "Cargo.toml", "deps.yaml", "random.txt", "notes.md"],
)
def test_parser_for_file_unknown_returns_none(filename: str) -> None:
    assert _parser_for_file(Path(filename)) is None


# ---------------------------------------------------------------------------
# `depaudit cache` subcommands
# ---------------------------------------------------------------------------


@pytest.fixture()
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture()
def fake_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Redirect Path.home() so cache writes go into tmp_path."""
    fake = tmp_path / "home"
    monkeypatch.setattr(Path, "home", lambda: fake)
    return fake


def test_cache_stats_empty(runner: CliRunner, fake_home: Path) -> None:
    result = runner.invoke(app, ["cache", "stats"])
    assert result.exit_code == 0
    assert "Vulnerability entries: 0" in result.stdout
    assert "Registry entries:      0" in result.stdout


def test_cache_stats_reflects_contents(
    runner: CliRunner, fake_home: Path
) -> None:
    # Seed the cache directly, then verify the CLI reports it.
    with Cache() as cache:
        cache.set_vuln("requests", "2.19.0", "PyPI", {"vulns": []})
        cache.set_registry("requests", "PyPI", "2.31.0")

    result = runner.invoke(app, ["cache", "stats"])
    assert result.exit_code == 0
    assert "Vulnerability entries: 1" in result.stdout
    assert "Registry entries:      1" in result.stdout


def test_cache_clear_removes_all_entries(
    runner: CliRunner, fake_home: Path
) -> None:
    with Cache() as cache:
        cache.set_vuln("requests", "2.19.0", "PyPI", {"vulns": []})
        cache.set_registry("requests", "PyPI", "2.31.0")

    result = runner.invoke(app, ["cache", "clear"])
    assert result.exit_code == 0
    assert "Cleared cache" in result.stdout

    with Cache() as cache:
        stats = cache.stats()
    assert stats["vuln_entries"] == 0
    assert stats["registry_entries"] == 0


def test_scan_accepts_no_cache_flag(
    runner: CliRunner, fake_home: Path, tmp_path: Path
) -> None:
    """Just verify the flag parses and the scan short-circuits with no deps."""
    # Create an empty requirements file so parser selection succeeds but the
    # scan exits before making any HTTP calls.
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text("# empty\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(project), "--no-cache"])
    # Exit 0 because there are no pinned deps to scan.
    assert result.exit_code == 0
