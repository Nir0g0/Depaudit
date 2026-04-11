"""Tests for the compare command."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from depaudit.cli import app
from depaudit.compare import _enrich_compare, diff_dependencies
from depaudit.models import Dependency
from depaudit.scanners.osv import OSV_BATCH_URL, OSV_QUERY_URL

FIXTURES = Path(__file__).parent / "fixtures"


def _dep(
    name: str, version: str | None = "1.0.0", ecosystem: str = "PyPI", source: str = "r.txt"
) -> Dependency:
    return Dependency(name=name, version=version, ecosystem=ecosystem, source_file=source)


# ---------------------------------------------------------------------------
# Unit tests for diff_dependencies
# ---------------------------------------------------------------------------


def test_added_packages() -> None:
    source = [_dep("requests", "2.19.0")]
    target = [_dep("requests", "2.19.0"), _dep("httpx", "0.27.0")]
    result = diff_dependencies(source, target, "old.txt", "new.txt")
    added_names = [d.name for d in result.added]
    assert "httpx" in added_names
    assert len(result.added) == 1


def test_removed_packages() -> None:
    source = [_dep("requests", "2.19.0"), _dep("urllib3", "1.24.1")]
    target = [_dep("requests", "2.19.0")]
    result = diff_dependencies(source, target, "old.txt", "new.txt")
    removed_names = [d.name for d in result.removed]
    assert "urllib3" in removed_names
    assert len(result.removed) == 1


def test_changed_packages() -> None:
    source = [_dep("requests", "2.19.0")]
    target = [_dep("requests", "2.31.0")]
    result = diff_dependencies(source, target, "old.txt", "new.txt")
    assert len(result.changed) == 1
    assert result.changed[0].old_version == "2.19.0"
    assert result.changed[0].new_version == "2.31.0"


def test_unchanged_packages() -> None:
    source = [_dep("click", "8.1.7"), _dep("pyyaml", "6.0.1")]
    target = [_dep("click", "8.1.7"), _dep("pyyaml", "6.0.1")]
    result = diff_dependencies(source, target, "old.txt", "new.txt")
    assert len(result.unchanged) == 2
    assert len(result.added) == 0
    assert len(result.removed) == 0
    assert len(result.changed) == 0


def test_name_normalization() -> None:
    source = [_dep("my_package", "1.0.0")]
    target = [_dep("my-package", "2.0.0")]
    result = diff_dependencies(source, target, "old.txt", "new.txt")
    # Should be detected as changed, not added+removed.
    assert len(result.changed) == 1
    assert len(result.added) == 0
    assert len(result.removed) == 0


def test_identical_files() -> None:
    deps = [_dep("a", "1.0"), _dep("b", "2.0"), _dep("c", "3.0")]
    result = diff_dependencies(deps, deps, "same.txt", "same.txt")
    assert len(result.unchanged) == 3
    assert len(result.added) == 0
    assert len(result.removed) == 0
    assert len(result.changed) == 0


# ---------------------------------------------------------------------------
# Enrichment tests (mock OSV)
# ---------------------------------------------------------------------------

VULN_PAYLOAD = {
    "id": "GHSA-test-1234",
    "summary": "Test advisory",
    "database_specific": {"severity": "HIGH"},
    "affected": [
        {
            "package": {"name": "requests", "ecosystem": "PyPI"},
            "ranges": [
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "2.20.0"}],
                }
            ],
        }
    ],
    "references": [{"type": "ADVISORY", "url": "https://example.com"}],
}


@pytest.mark.asyncio
@respx.mock
async def test_fixed_vuln_detected() -> None:
    """Old version has a vuln, new version doesn't ->fixed_vulns populated."""

    source = [_dep("requests", "2.19.0")]
    target = [_dep("requests", "2.31.0")]
    base = diff_dependencies(source, target, "old.txt", "new.txt")

    # requests 2.19.0 ->has vulns, requests 2.31.0 ->no vulns
    call_count = 0

    def _batch_handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        import json as _json

        body = _json.loads(request.content)
        queries = body.get("queries", [])
        results = []
        for q in queries:
            if q.get("version") == "2.19.0":
                results.append({"vulns": [{"id": "GHSA-test-1234"}]})
            else:
                results.append({})
        return httpx.Response(200, json={"results": results})

    respx.post(OSV_BATCH_URL).mock(side_effect=_batch_handler)
    respx.post(OSV_QUERY_URL).mock(
        return_value=httpx.Response(200, json={"vulns": [VULN_PAYLOAD]})
    )

    enriched, _ = await _enrich_compare(base, source, target, cache=None, verbose=False)
    assert len(enriched.changed) == 1
    assert len(enriched.changed[0].fixed_vulns) == 1
    assert enriched.changed[0].fixed_vulns[0].id == "GHSA-test-1234"


@pytest.mark.asyncio
@respx.mock
async def test_new_vuln_detected() -> None:
    """New version introduces a vuln ->new_vulns populated."""

    source = [_dep("badpkg", "1.0.0")]
    target = [_dep("badpkg", "2.0.0")]
    base = diff_dependencies(source, target, "old.txt", "new.txt")

    new_vuln = {
        "id": "GHSA-new-0001",
        "summary": "New issue",
        "database_specific": {"severity": "MEDIUM"},
        "affected": [],
    }

    def _batch_handler(request: httpx.Request) -> httpx.Response:
        import json as _json

        body = _json.loads(request.content)
        queries = body.get("queries", [])
        results = []
        for q in queries:
            if q.get("version") == "2.0.0":
                results.append({"vulns": [{"id": "GHSA-new-0001"}]})
            else:
                results.append({})
        return httpx.Response(200, json={"results": results})

    respx.post(OSV_BATCH_URL).mock(side_effect=_batch_handler)
    respx.post(OSV_QUERY_URL).mock(
        return_value=httpx.Response(200, json={"vulns": [new_vuln]})
    )

    enriched, _ = await _enrich_compare(base, source, target, cache=None, verbose=False)
    assert len(enriched.changed[0].new_vulns) == 1
    assert enriched.changed[0].new_vulns[0].id == "GHSA-new-0001"


@pytest.mark.asyncio
@respx.mock
async def test_removed_vuln_package_noted() -> None:
    """Removed package that had vulns ->removed_vuln_counts populated."""

    source = [_dep("urllib3", "1.24.1")]
    target: list[Dependency] = []
    base = diff_dependencies(source, target, "old.txt", "new.txt")

    vuln = {
        "id": "GHSA-rem-0001",
        "summary": "old vuln",
        "database_specific": {"severity": "HIGH"},
        "affected": [],
    }

    respx.post(OSV_BATCH_URL).mock(
        return_value=httpx.Response(
            200, json={"results": [{"vulns": [{"id": "GHSA-rem-0001"}]}]}
        )
    )
    respx.post(OSV_QUERY_URL).mock(
        return_value=httpx.Response(200, json={"vulns": [vuln]})
    )

    _, removed_vulns = await _enrich_compare(base, source, target, cache=None, verbose=False)
    assert removed_vulns.get("urllib3") == 1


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


@respx.mock
def test_cli_runs(runner: CliRunner, fake_home: Path) -> None:
    """CliRunner: compare old.txt new.txt ->exit 0 with expected sections."""
    respx.post(OSV_BATCH_URL).mock(
        return_value=httpx.Response(200, json={"results": [{}, {}]})
    )

    result = runner.invoke(
        app,
        [
            "compare",
            str(FIXTURES / "requirements_old.txt"),
            str(FIXTURES / "requirements_new.txt"),
            "--no-cache",
        ],
    )
    assert result.exit_code == 0
    assert "Added" in result.stdout
    assert "Removed" in result.stdout
    assert "Changed" in result.stdout


def test_nonexistent_file(runner: CliRunner, fake_home: Path) -> None:
    result = runner.invoke(
        app,
        ["compare", str(FIXTURES / "requirements_old.txt"), "/nonexistent/file.txt"],
    )
    assert result.exit_code != 0


@respx.mock
def test_cross_ecosystem_warning(runner: CliRunner, fake_home: Path) -> None:
    """Comparing .txt to .json emits a warning."""
    respx.post(OSV_BATCH_URL).mock(
        return_value=httpx.Response(200, json={"results": []})
    )

    result = runner.invoke(
        app,
        [
            "compare",
            str(FIXTURES / "requirements_old.txt"),
            str(FIXTURES / "package_sample.json"),
            "--no-cache",
        ],
    )
    # Should still succeed but warn.
    assert result.exit_code == 0
    # Warning goes to stderr - CliRunner mixes stdout/stderr by default.
    assert "Warning" in (result.stdout + (result.stderr or ""))
