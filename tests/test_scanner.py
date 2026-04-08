"""Tests for the OSV scanner client."""

from __future__ import annotations

import httpx
import pytest
import respx

from depaudit.models import Dependency
from depaudit.scanners.osv import (
    OSV_BATCH_URL,
    OSV_QUERY_URL,
    OSVError,
    OSVScanner,
)


def _dep(name: str, version: str, ecosystem: str = "PyPI") -> Dependency:
    return Dependency(
        name=name, version=version, ecosystem=ecosystem, source_file="requirements.txt"
    )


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
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "2.20.0"},
                    ],
                }
            ],
        }
    ],
    "references": [{"type": "ADVISORY", "url": "https://example.com/ghsa-test"}],
}


@pytest.mark.asyncio
@respx.mock
async def test_scan_returns_vulnerability_for_known_package() -> None:
    respx.post(OSV_BATCH_URL).mock(
        return_value=httpx.Response(
            200,
            json={"results": [{"vulns": [{"id": "GHSA-test-1234"}]}]},
        )
    )
    respx.post(OSV_QUERY_URL).mock(
        return_value=httpx.Response(200, json={"vulns": [VULN_PAYLOAD]})
    )

    async with OSVScanner() as scanner:
        results = await scanner.scan([_dep("requests", "2.19.0")])

    assert len(results) == 1
    result = results[0]
    assert result.is_vulnerable
    assert len(result.vulnerabilities) == 1

    vuln = result.vulnerabilities[0]
    assert vuln.id == "GHSA-test-1234"
    assert vuln.severity == "HIGH"
    assert vuln.fixed_version == "2.20.0"
    assert vuln.reference_url == "https://example.com/ghsa-test"


@pytest.mark.asyncio
@respx.mock
async def test_scan_returns_empty_when_batch_has_no_vulns() -> None:
    respx.post(OSV_BATCH_URL).mock(
        return_value=httpx.Response(
            200, json={"results": [{}, {"vulns": None}]}
        )
    )

    async with OSVScanner() as scanner:
        results = await scanner.scan(
            [_dep("requests", "9.9.9"), _dep("flask", "9.9.9")]
        )

    assert len(results) == 2
    assert all(not r.is_vulnerable for r in results)


@pytest.mark.asyncio
@respx.mock
async def test_scan_skips_unpinned_dependencies() -> None:
    # No HTTP traffic should hit the network at all when nothing is pinned.
    route = respx.post(OSV_BATCH_URL).mock(return_value=httpx.Response(200, json={}))
    deps = [Dependency(name="x", version=None, ecosystem="PyPI", source_file="r.txt")]

    async with OSVScanner() as scanner:
        results = await scanner.scan(deps)

    assert len(results) == 1
    assert not results[0].is_vulnerable
    assert route.call_count == 0


@pytest.mark.asyncio
@respx.mock
async def test_scan_batches_large_dep_lists() -> None:
    # Build 150 deps to force two batch calls (BATCH_SIZE=100).
    deps = [_dep(f"pkg{i}", "1.0.0") for i in range(150)]

    def _empty_batch(request: httpx.Request) -> httpx.Response:
        body = request.read()
        # Just confirm the body parses; respond with an empty result list of
        # the right shape.
        import json

        payload = json.loads(body)
        return httpx.Response(
            200,
            json={"results": [{} for _ in payload.get("queries", [])]},
        )

    route = respx.post(OSV_BATCH_URL).mock(side_effect=_empty_batch)

    async with OSVScanner() as scanner:
        results = await scanner.scan(deps)

    assert len(results) == 150
    assert route.call_count == 2  # 100 + 50 split


@pytest.mark.asyncio
@respx.mock
async def test_scan_raises_osv_error_after_retries() -> None:
    respx.post(OSV_BATCH_URL).mock(return_value=httpx.Response(500, json={}))

    async with OSVScanner() as scanner:
        with pytest.raises(OSVError):
            await scanner.scan([_dep("requests", "2.19.0")])


@pytest.mark.asyncio
@respx.mock
async def test_scan_handles_timeout_with_retry_then_failure() -> None:
    respx.post(OSV_BATCH_URL).mock(side_effect=httpx.ConnectTimeout("boom"))

    async with OSVScanner() as scanner:
        with pytest.raises(OSVError):
            await scanner.scan([_dep("requests", "2.19.0")])


@pytest.mark.asyncio
@respx.mock
async def test_severity_falls_back_to_unknown_when_missing() -> None:
    payload = {
        "id": "GHSA-no-sev",
        "summary": "no severity field",
        "affected": [],
    }
    respx.post(OSV_BATCH_URL).mock(
        return_value=httpx.Response(
            200, json={"results": [{"vulns": [{"id": "GHSA-no-sev"}]}]}
        )
    )
    respx.post(OSV_QUERY_URL).mock(
        return_value=httpx.Response(200, json={"vulns": [payload]})
    )

    async with OSVScanner() as scanner:
        results = await scanner.scan([_dep("requests", "2.19.0")])

    vuln = results[0].vulnerabilities[0]
    assert vuln.severity == "UNKNOWN"
    assert vuln.fixed_version is None
