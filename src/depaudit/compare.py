"""Compare two dependency manifests and report changes with vulnerability context."""

from __future__ import annotations

import asyncio

from depaudit.cache import Cache
from depaudit.models import (
    CompareResult,
    Dependency,
    DependencyDiff,
    Vulnerability,
    normalize_name,
)
from depaudit.scanners.osv import OSVScanner


def _build_dep_map(deps: list[Dependency]) -> dict[str, Dependency]:
    """Map normalized name ->Dependency (last wins if duplicates)."""
    return {normalize_name(d.name): d for d in deps}


def diff_dependencies(
    source: list[Dependency],
    target: list[Dependency],
    source_file: str,
    target_file: str,
) -> CompareResult:
    """Compute the structural diff (no vuln lookups yet)."""
    src_map = _build_dep_map(source)
    tgt_map = _build_dep_map(target)

    added: list[Dependency] = []
    removed: list[Dependency] = []
    changed: list[DependencyDiff] = []
    unchanged: list[Dependency] = []

    for norm, dep in tgt_map.items():
        if norm not in src_map:
            added.append(dep)

    for norm, dep in src_map.items():
        if norm not in tgt_map:
            removed.append(dep)
        else:
            tgt_dep = tgt_map[norm]
            if dep.version == tgt_dep.version:
                unchanged.append(dep)
            else:
                changed.append(
                    DependencyDiff(
                        name=dep.name,
                        ecosystem=dep.ecosystem,
                        old_version=dep.version or "",
                        new_version=tgt_dep.version or "",
                    )
                )

    return CompareResult(
        source_file=source_file,
        target_file=target_file,
        added=added,
        removed=removed,
        changed=changed,
        unchanged=unchanged,
    )


def _vulns_by_id(vulns: list[Vulnerability]) -> dict[str, Vulnerability]:
    return {v.id: v for v in vulns}


async def _enrich_compare(
    result: CompareResult,
    source_deps: list[Dependency],
    target_deps: list[Dependency],
    *,
    cache: Cache | None,
    verbose: bool,
) -> tuple[CompareResult, dict[str, int]]:
    """Query OSV for changed and removed packages to populate vuln diffs."""
    src_map = _build_dep_map(source_deps)
    tgt_map = _build_dep_map(target_deps)

    # Collect all (name, version, ecosystem) pairs we need to query.
    to_scan: list[Dependency] = []
    for diff in result.changed:
        norm = normalize_name(diff.name)
        old_dep = src_map.get(norm)
        new_dep = tgt_map.get(norm)
        if old_dep and old_dep.version:
            to_scan.append(old_dep)
        if new_dep and new_dep.version:
            to_scan.append(new_dep)
    for dep in result.removed:
        if dep.version:
            to_scan.append(dep)

    if not to_scan:
        return result, {}

    async with OSVScanner(verbose=verbose, cache=cache) as scanner:
        scan_results = await scanner.scan(to_scan)

    # Build lookup: (normalized_name, version) ->list[Vulnerability]
    vuln_lookup: dict[tuple[str, str], list[Vulnerability]] = {}
    for sr in scan_results:
        key = (normalize_name(sr.dependency.name), sr.dependency.version or "")
        vuln_lookup[key] = sr.vulnerabilities

    # Enrich changed entries.
    enriched_changed: list[DependencyDiff] = []
    for diff in result.changed:
        norm = normalize_name(diff.name)
        old_vulns = _vulns_by_id(vuln_lookup.get((norm, diff.old_version), []))
        new_vulns = _vulns_by_id(vuln_lookup.get((norm, diff.new_version), []))

        fixed = [v for vid, v in old_vulns.items() if vid not in new_vulns]
        introduced = [v for vid, v in new_vulns.items() if vid not in old_vulns]

        enriched_changed.append(
            DependencyDiff(
                name=diff.name,
                ecosystem=diff.ecosystem,
                old_version=diff.old_version,
                new_version=diff.new_version,
                fixed_vulns=fixed,
                new_vulns=introduced,
            )
        )

    # Enrich removed entries - attach vuln count so renderer can note it.
    removed_vuln_counts: dict[str, int] = {}
    for dep in result.removed:
        norm = normalize_name(dep.name)
        vulns = vuln_lookup.get((norm, dep.version or ""), [])
        if vulns:
            removed_vuln_counts[norm] = len(vulns)

    return CompareResult(
        source_file=result.source_file,
        target_file=result.target_file,
        added=result.added,
        removed=result.removed,
        changed=enriched_changed,
        unchanged=result.unchanged,
    ), removed_vuln_counts


def run_compare(
    source_deps: list[Dependency],
    target_deps: list[Dependency],
    source_file: str,
    target_file: str,
    *,
    cache: Cache | None = None,
    verbose: bool = False,
) -> tuple[CompareResult, dict[str, int]]:
    """Run the full compare pipeline synchronously.

    Returns ``(CompareResult, removed_vuln_counts)`` where
    ``removed_vuln_counts`` maps normalized package name ->number of vulns
    the removed package had.
    """
    result = diff_dependencies(source_deps, target_deps, source_file, target_file)
    enriched, removed_vulns = asyncio.run(
        _enrich_compare(
            result,
            source_deps,
            target_deps,
            cache=cache,
            verbose=verbose,
        )
    )
    return enriched, removed_vulns
