"""Async client for the OSV vulnerability database."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from depaudit.cache import Cache
from depaudit.models import Dependency, ScanResult, Vulnerability

logger = logging.getLogger(__name__)

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

# OSV documents a soft batch cap; staying well under it keeps responses snappy.
BATCH_SIZE = 100
MAX_RETRIES = 3
RETRY_BACKOFF_SECONDS = 1.0


class OSVError(Exception):
    """Raised when the OSV API cannot be reached or returns an error."""


def _normalize_severity(raw: Any) -> str:
    """Map an OSV severity payload to one of CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN."""
    if not raw:
        return "UNKNOWN"
    if isinstance(raw, str):
        value = raw.upper().strip()
    elif isinstance(raw, list):
        # OSV's top-level "severity" is a list of {type, score} entries. We
        # don't try to convert CVSS vectors here, but we'll honor a plain
        # severity tag if one is present.
        for entry in raw:
            if isinstance(entry, dict):
                tag = entry.get("severity") or entry.get("score")
                if isinstance(tag, str) and tag.upper() in {
                    "CRITICAL",
                    "HIGH",
                    "MEDIUM",
                    "MODERATE",
                    "LOW",
                }:
                    value = tag.upper()
                    break
        else:
            return "UNKNOWN"
    else:
        return "UNKNOWN"

    if value == "MODERATE":
        return "MEDIUM"
    if value in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return value
    return "UNKNOWN"


def _extract_severity(vuln: dict[str, Any]) -> str:
    db_specific = vuln.get("database_specific") or {}
    if isinstance(db_specific, dict):
        sev = db_specific.get("severity")
        result = _normalize_severity(sev)
        if result != "UNKNOWN":
            return result
    return _normalize_severity(vuln.get("severity"))


def _extract_fixed_version(vuln: dict[str, Any], package_name: str) -> str | None:
    """Walk affected[].ranges[].events[] looking for the first fixed event."""
    package_name_lower = package_name.lower()
    for affected in vuln.get("affected", []) or []:
        pkg = affected.get("package") or {}
        if (pkg.get("name") or "").lower() != package_name_lower:
            continue
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                if isinstance(event, dict) and "fixed" in event:
                    return str(event["fixed"])
    # Fallback: take the first fixed event we can find regardless of package
    # name (handy when name casing differs).
    for affected in vuln.get("affected", []) or []:
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                if isinstance(event, dict) and "fixed" in event:
                    return str(event["fixed"])
    return None


def _extract_reference(vuln: dict[str, Any]) -> str | None:
    refs = vuln.get("references") or []
    for ref in refs:
        if isinstance(ref, dict) and ref.get("url"):
            return str(ref["url"])
    return None


def _vuln_from_payload(payload: dict[str, Any], package_name: str) -> Vulnerability:
    return Vulnerability(
        id=payload.get("id", "UNKNOWN"),
        summary=payload.get("summary") or payload.get("details") or "",
        severity=_extract_severity(payload),
        fixed_version=_extract_fixed_version(payload, package_name),
        reference_url=_extract_reference(payload),
    )


class OSVScanner:
    """Query the OSV database for a list of dependencies.

    The scanner prefers ``/v1/querybatch`` for efficiency. Batch responses only
    contain vulnerability ids, so we follow up with single ``/v1/query`` calls
    to fetch full advisories for the matching packages.
    """

    def __init__(
        self,
        client: httpx.AsyncClient | None = None,
        *,
        timeout: float = 30.0,
        verbose: bool = False,
        cache: Cache | None = None,
    ) -> None:
        self._client = client
        self._owns_client = client is None
        self._timeout = timeout
        self.verbose = verbose
        self.cache = cache

    async def __aenter__(self) -> OSVScanner:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._timeout)
            self._owns_client = True
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()
            self._client = None

    async def scan(self, dependencies: list[Dependency]) -> list[ScanResult]:
        """Return a ScanResult per dependency, in input order.

        When a cache is attached, each pinned dependency is checked against it
        first. Cache hits skip HTTP entirely. Remaining deps are batched to
        ``/v1/querybatch`` and, for any hits, resolved with ``/v1/query`` —
        with the full response stored back in the cache for next time.
        """
        if not dependencies:
            return []

        client = self._client
        owns = False
        if client is None:
            client = httpx.AsyncClient(timeout=self._timeout)
            owns = True
        try:
            # Pre-fill the result list. Unpinned deps get an empty result, cache
            # hits get finalized on the spot, and misses leave a placeholder
            # that the HTTP pass will overwrite.
            results: list[ScanResult] = []
            miss_indices: list[int] = []
            miss_deps: list[Dependency] = []

            for dep in dependencies:
                if not dep.version:
                    results.append(ScanResult(dependency=dep, vulnerabilities=[]))
                    continue

                cached = None
                if self.cache is not None:
                    cached = self.cache.get_vuln(dep.name, dep.version, dep.ecosystem)

                if cached is not None:
                    if self.verbose:
                        logger.info(
                            "cache hit: %s==%s (%s)",
                            dep.name,
                            dep.version,
                            dep.ecosystem,
                        )
                    vulns = [
                        _vuln_from_payload(v, dep.name)
                        for v in (cached.get("vulns") or [])
                    ]
                    results.append(
                        ScanResult(dependency=dep, vulnerabilities=vulns)
                    )
                    continue

                if self.verbose and self.cache is not None:
                    logger.info(
                        "cache miss: %s==%s (%s)",
                        dep.name,
                        dep.version,
                        dep.ecosystem,
                    )
                results.append(ScanResult(dependency=dep, vulnerabilities=[]))
                miss_indices.append(len(results) - 1)
                miss_deps.append(dep)

            # Nothing to fetch — either everything was cached or everything
            # was unpinned.
            if not miss_deps:
                return results

            for start in range(0, len(miss_deps), BATCH_SIZE):
                chunk_deps = miss_deps[start : start + BATCH_SIZE]
                chunk_indices = miss_indices[start : start + BATCH_SIZE]
                batch_payload = {
                    "queries": [
                        {
                            "package": {
                                "name": dep.name,
                                "ecosystem": dep.ecosystem,
                            },
                            "version": dep.version,
                        }
                        for dep in chunk_deps
                    ]
                }
                batch_response = await self._post_with_retry(
                    client, OSV_BATCH_URL, batch_payload
                )
                batch_results = (batch_response or {}).get("results") or []

                for offset, entry in enumerate(batch_results):
                    if offset >= len(chunk_deps):
                        break
                    dep = chunk_deps[offset]
                    target_index = chunk_indices[offset]
                    vuln_stubs = (entry or {}).get("vulns") or []
                    if not vuln_stubs:
                        # Remember the "no vulns" verdict so the next scan
                        # skips even the batch call.
                        if self.cache is not None and dep.version is not None:
                            self.cache.set_vuln(
                                dep.name,
                                dep.version,
                                dep.ecosystem,
                                {"vulns": []},
                            )
                        continue
                    full = await self._fetch_full_vulns(client, dep)
                    results[target_index] = ScanResult(
                        dependency=dep,
                        vulnerabilities=full,
                    )
            return results
        finally:
            if owns:
                await client.aclose()

    async def _fetch_full_vulns(
        self, client: httpx.AsyncClient, dep: Dependency
    ) -> list[Vulnerability]:
        payload = {
            "package": {"name": dep.name, "ecosystem": dep.ecosystem},
            "version": dep.version,
        }
        data = await self._post_with_retry(client, OSV_QUERY_URL, payload)
        if self.cache is not None and dep.version is not None:
            self.cache.set_vuln(
                dep.name, dep.version, dep.ecosystem, data or {"vulns": []}
            )
        vulns = (data or {}).get("vulns") or []
        return [_vuln_from_payload(v, dep.name) for v in vulns]

    async def _post_with_retry(
        self,
        client: httpx.AsyncClient,
        url: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        last_error: Exception | None = None
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                if self.verbose:
                    logger.info("POST %s (attempt %d)", url, attempt)
                response = await client.post(url, json=payload)
                if response.status_code == 429 or response.status_code >= 500:
                    raise httpx.HTTPStatusError(
                        f"OSV returned {response.status_code}",
                        request=response.request,
                        response=response,
                    )
                response.raise_for_status()
                return response.json()
            except (httpx.HTTPError, ValueError) as exc:
                last_error = exc
                if attempt == MAX_RETRIES:
                    break
                await asyncio.sleep(RETRY_BACKOFF_SECONDS * attempt)
        raise OSVError(f"OSV request to {url} failed: {last_error}") from last_error
