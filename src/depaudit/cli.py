"""Typer command-line interface for depaudit."""

from __future__ import annotations

import asyncio
import logging
from enum import StrEnum
from pathlib import Path

import typer
from packaging.version import InvalidVersion, Version
from rich.console import Console

from depaudit import __version__
from depaudit.cache import Cache, default_db_path
from depaudit.compare import run_compare
from depaudit.models import (
    SEVERITY_ORDER,
    CompareResult,
    Dependency,
    ScanResult,
    normalize_name,
)
from depaudit.parsers import (
    ALL_PARSERS,
    BaseParser,
    PackageJsonParser,
    PyProjectParser,
    RequirementsParser,
)
from depaudit.renderers import render_json, render_markdown, render_results
from depaudit.scanners.osv import OSVError, OSVScanner
from depaudit.scoring import compute_grade

app = typer.Typer(
    name="depaudit",
    help="Scan your project dependencies for known vulnerabilities.",
    no_args_is_help=True,
    add_completion=False,
)

cache_app = typer.Typer(help="Manage the local scan cache.", no_args_is_help=True)
app.add_typer(cache_app, name="cache")

console = Console()
err_console = Console(stderr=True)


class SeverityFilter(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class EcosystemChoice(StrEnum):
    pypi = "pypi"
    npm = "npm"
    auto = "auto"


class FormatChoice(StrEnum):
    table = "table"
    json = "json"
    markdown = "markdown"


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"depaudit {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool | None = typer.Option(
        None,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Print the depaudit version and exit.",
    ),
) -> None:
    """depaudit - scan project dependencies for known vulnerabilities."""


def _select_parsers(directory: Path) -> list[BaseParser]:
    parsers: list[BaseParser] = []
    for cls in ALL_PARSERS:
        instance = cls()
        if instance.can_parse(directory):
            parsers.append(instance)
    return parsers


def _parser_for_file(path: Path) -> BaseParser | None:
    """Return a parser instance based on the manifest filename, or None."""
    name = path.name.lower()
    if name == "pyproject.toml":
        return PyProjectParser()
    if name.startswith("requirements") and name.endswith(".txt"):
        return RequirementsParser()
    if name.startswith("package") and name.endswith(".json"):
        return PackageJsonParser()
    return None


def _filter_by_ecosystem(
    deps: list[Dependency], ecosystem: EcosystemChoice
) -> list[Dependency]:
    if ecosystem is EcosystemChoice.auto:
        return deps
    target = "PyPI" if ecosystem is EcosystemChoice.pypi else "npm"
    return [d for d in deps if d.ecosystem == target]


def _dedupe(deps: list[Dependency]) -> list[Dependency]:
    seen: set[tuple[str, str | None, str]] = set()
    unique: list[Dependency] = []
    for dep in deps:
        key = (dep.name.lower(), dep.version, dep.ecosystem)
        if key in seen:
            continue
        seen.add(key)
        unique.append(dep)
    return unique


def _filter_results_by_severity(
    results: list[ScanResult], min_severity: SeverityFilter | None
) -> list[ScanResult]:
    if min_severity is None:
        return results
    threshold = SEVERITY_ORDER[min_severity.value.upper()]
    filtered: list[ScanResult] = []
    for result in results:
        kept = [v for v in result.vulnerabilities if v.severity_rank() >= threshold]
        filtered.append(
            ScanResult(dependency=result.dependency, vulnerabilities=kept)
        )
    return filtered


def _build_fixes(results: list[ScanResult]) -> list[dict[str, str]]:
    """Build fix suggestions for vulnerable packages."""
    fixes: list[dict[str, str]] = []
    seen: set[str] = set()
    for result in results:
        if not result.is_vulnerable:
            continue
        dep = result.dependency
        if dep.name.lower() in seen:
            continue
        seen.add(dep.name.lower())

        # Find the highest fixed version across all vulns for this package.
        best_fix: str | None = None
        best_ver: Version | None = None
        no_fix_ids: list[str] = []
        for vuln in result.vulnerabilities:
            if vuln.fixed_version:
                try:
                    ver = Version(vuln.fixed_version)
                except InvalidVersion:
                    ver = None
                if ver is not None and (best_ver is None or ver > best_ver):
                    best_ver = ver
                    best_fix = vuln.fixed_version
            else:
                no_fix_ids.append(vuln.id)

        if best_fix:
            if dep.ecosystem == "npm":
                cmd = f"npm install {dep.name}@{best_fix}"
            else:
                cmd = f"pip install --upgrade {dep.name}=={best_fix}"
            sev_label = result.vulnerabilities[0].severity
            fixes.append({"command": cmd, "reason": f"fixes {sev_label} vulnerability"})

        for vid in no_fix_ids:
            fixes.append({"command": "", "reason": f"{dep.name}: no fix available for {vid}"})

    return fixes


async def _run_scan(
    deps: list[Dependency], *, verbose: bool, cache: Cache | None
) -> list[ScanResult]:
    async with OSVScanner(verbose=verbose, cache=cache) as scanner:
        return await scanner.scan(deps)


@app.command()
def scan(
    path: Path = typer.Argument(
        Path("."),
        exists=True,
        file_okay=False,
        dir_okay=True,
        resolve_path=True,
        help="Project directory to scan.",
    ),
    severity: SeverityFilter | None = typer.Option(
        None,
        "--severity",
        case_sensitive=False,
        help="Only show vulnerabilities at or above this severity.",
    ),
    ecosystem: EcosystemChoice = typer.Option(
        EcosystemChoice.auto,
        "--ecosystem",
        case_sensitive=False,
        help="Force a specific ecosystem instead of auto-detecting.",
    ),
    verbose: bool = typer.Option(
        False, "--verbose", help="Show debug information about parsing and API calls."
    ),
    file: Path | None = typer.Option(
        None,
        "--file",
        "-f",
        exists=True,
        file_okay=True,
        dir_okay=False,
        resolve_path=True,
        help="Scan a specific manifest file instead of auto-detecting one in PATH.",
    ),
    no_cache: bool = typer.Option(
        False,
        "--no-cache",
        help="Bypass the local cache and always fetch fresh data from OSV.",
    ),
    fmt: FormatChoice = typer.Option(
        FormatChoice.table,
        "--format",
        case_sensitive=False,
        help="Output format: table (default), json, or markdown.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write the report to a file (requires --format json or markdown).",
    ),
    fix: bool = typer.Option(
        False,
        "--fix",
        help="Show suggested upgrade commands for vulnerable packages.",
    ),
) -> None:
    """Scan a project directory for vulnerable dependencies."""
    if output is not None and fmt is FormatChoice.table:
        err_console.print(
            "[red]Error: --output requires --format json or --format markdown[/red]"
        )
        raise typer.Exit(code=1)

    if verbose:
        logging.basicConfig(level=logging.INFO, format="%(message)s")

    all_deps: list[Dependency] = []

    if file is not None:
        parser = _parser_for_file(file)
        if parser is None:
            err_console.print(
                f"[red]Cannot infer a parser from filename {file.name!r}.[/red] "
                "Supported: requirements*.txt, pyproject.toml, package*.json."
            )
            raise typer.Exit(code=1)
        if verbose:
            console.print(f"[dim]Using parser: {parser.name} (for {file})[/dim]")
        try:
            all_deps.extend(parser.parse_file(file))
        except Exception as exc:  # pragma: no cover - defensive
            err_console.print(
                f"[red]Failed to parse {file} with {parser.name}: {exc}[/red]"
            )
            raise typer.Exit(code=1) from exc
    else:
        parsers = _select_parsers(path)
        if not parsers:
            err_console.print(
                f"[red]No supported dependency manifest found in {path}.[/red]"
            )
            raise typer.Exit(code=1)

        if verbose:
            for parser in parsers:
                console.print(f"[dim]Using parser: {parser.name}[/dim]")

        for parser in parsers:
            try:
                all_deps.extend(parser.parse(path))
            except Exception as exc:  # pragma: no cover - defensive
                err_console.print(
                    f"[red]Failed to parse with {parser.name}: {exc}[/red]"
                )

    all_deps = _filter_by_ecosystem(all_deps, ecosystem)
    all_deps = _dedupe(all_deps)

    unpinned = [d for d in all_deps if d.version is None]
    pinned = [d for d in all_deps if d.version is not None]

    if verbose:
        console.print(
            f"[dim]Found {len(all_deps)} unique dependencies "
            f"({len(pinned)} pinned, {len(unpinned)} unpinned)[/dim]"
        )

    for dep in unpinned:
        err_console.print(
            f"[yellow]warning:[/yellow] {dep.name} is unpinned in "
            f"{dep.source_file}; skipping vulnerability check."
        )

    if not pinned:
        results: list[ScanResult] = []
    else:
        cache: Cache | None = None if no_cache else Cache()
        try:
            results = asyncio.run(
                _run_scan(pinned, verbose=verbose, cache=cache)
            )
        except OSVError as exc:
            err_console.print(f"[red]error:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        finally:
            if cache is not None:
                cache.close()

    results = _filter_results_by_severity(results, severity)

    fixes = _build_fixes(results) if fix else None

    # ---- Render output ----
    if fmt is FormatChoice.json:
        text = render_json(results, fixes=fixes)
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            err_console.print(f"Report saved to {output}")
        else:
            print(text)
    elif fmt is FormatChoice.markdown:
        text = render_markdown(results, fixes=fixes)
        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            err_console.print(f"Report saved to {output}")
        else:
            print(text)
    else:
        render_results(results, console=console)
        if fix and fixes:
            console.print()
            console.print("[bold]Suggested fixes:[/bold]")
            console.print()
            for f in fixes:
                if f.get("command"):
                    console.print(f"  [yellow]{f['command']}[/yellow]    # {f['reason']}")
                else:
                    console.print(f"  [dim]# {f['reason']}[/dim]")

    # ---- Grade line (table mode only) ----
    if fmt is FormatChoice.table:
        grade, grade_reason = compute_grade(results)
        grade_colors = {"A": "green", "C": "yellow", "D": "bright_red", "F": "bold red"}
        color = grade_colors.get(grade, "white")
        console.print(f"[{color}]Project Grade: {grade} ({grade_reason})[/{color}]")

    # Non-table formats are machine output -always exit 0 on success.
    if fmt is not FormatChoice.table:
        raise typer.Exit(code=0)

    has_vulns = any(r.is_vulnerable for r in results)
    raise typer.Exit(code=1 if has_vulns else 0)


@cache_app.command("clear")
def cache_clear() -> None:
    """Delete every entry in the local cache."""
    with Cache() as cache:
        cache.clear()
    console.print(f"[green]Cleared cache at {default_db_path()}[/green]")


@cache_app.command("stats")
def cache_stats() -> None:
    """Show how much data is currently cached."""
    with Cache() as cache:
        info = cache.stats()
    console.print(f"[bold]Cache location:[/bold] {default_db_path()}")
    console.print(f"  Vulnerability entries: {info['vuln_entries']}")
    console.print(f"  Registry entries:      {info['registry_entries']}")
    console.print(f"  DB size:               {info['db_size_kb']} KB")


# ---------------------------------------------------------------------------
# depaudit compare
# ---------------------------------------------------------------------------


def _render_compare(
    result: CompareResult,
    removed_vuln_counts: dict[str, int],
) -> None:
    """Print a Rich-formatted compare diff to the console."""
    console.print(
        f"\n[bold]Dependency Comparison:[/bold] {result.source_file} -> {result.target_file}\n"
    )

    if result.added:
        console.print(f"[bold]Added ({len(result.added)}):[/bold]")
        for dep in result.added:
            ver = f" {dep.version}" if dep.version else ""
            console.print(f"  [green]+[/green] {dep.name}{ver}")
        console.print()

    if result.removed:
        console.print(f"[bold]Removed ({len(result.removed)}):[/bold]")
        for dep in result.removed:
            ver = f" {dep.version}" if dep.version else ""
            norm = normalize_name(dep.name)
            vuln_count = removed_vuln_counts.get(norm, 0)
            note = ""
            if vuln_count:
                note = f" [green](had {vuln_count} known vulnerabilities)[/green]"
            console.print(f"  [red]-[/red] {dep.name}{ver}{note}")
        console.print()

    if result.changed:
        console.print(f"[bold]Changed ({len(result.changed)}):[/bold]")
        for diff in result.changed:
            line = f"  ^ {diff.name} {diff.old_version} -> {diff.new_version}"
            if diff.fixed_vulns:
                count = len(diff.fixed_vulns)
                if count == 1:
                    v = diff.fixed_vulns[0]
                    line += f"  [green][FIXED: {v.id} ({v.severity})][/green]"
                else:
                    line += f"  [green][FIXED: {count} vulnerabilities][/green]"
            if diff.new_vulns:
                count = len(diff.new_vulns)
                if count == 1:
                    v = diff.new_vulns[0]
                    line += f"  [red][NEW VULN: {v.id} ({v.severity})][/red]"
                else:
                    line += f"  [red][NEW VULN: {count} vulnerabilities][/red]"
            console.print(line)
        console.print()

    if result.unchanged:
        console.print(f"[bold]Unchanged ({len(result.unchanged)}):[/bold]")
        show = result.unchanged[:3] if len(result.unchanged) > 5 else result.unchanged
        for dep in show:
            ver = f" {dep.version}" if dep.version else ""
            console.print(f"  [dim]= {dep.name}{ver}[/dim]")
        remaining = len(result.unchanged) - len(show)
        if remaining > 0:
            console.print(f"  [dim]= ({remaining} more)[/dim]")
        console.print()

    # Summary line
    fixed_count = sum(len(d.fixed_vulns) for d in result.changed)
    new_count = sum(len(d.new_vulns) for d in result.changed)
    removed_vuln_total = sum(removed_vuln_counts.values())
    parts: list[str] = []
    if fixed_count:
        parts.append(f"{fixed_count} vulnerabilities fixed")
    if removed_vuln_total:
        parts.append(f"{removed_vuln_total} vulnerable package(s) removed")
    if new_count:
        parts.append(f"{new_count} new vulnerabilities introduced")
    if result.added:
        parts.append(f"{len(result.added)} packages added")
    if not parts:
        parts.append("No differences found")
    console.print(f"[bold]Summary:[/bold] {', '.join(parts)}")


@app.command()
def compare(
    source: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=False,
        resolve_path=True,
        help="Source manifest file.",
    ),
    target: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=False,
        resolve_path=True,
        help="Target manifest file.",
    ),
    no_cache: bool = typer.Option(
        False,
        "--no-cache",
        help="Bypass the local cache and always fetch fresh data from OSV.",
    ),
    verbose: bool = typer.Option(
        False, "--verbose", help="Show debug information about API calls."
    ),
) -> None:
    """Compare two dependency manifests and show what changed."""
    if verbose:
        logging.basicConfig(level=logging.INFO, format="%(message)s")

    src_parser = _parser_for_file(source)
    tgt_parser = _parser_for_file(target)

    if src_parser is None:
        err_console.print(f"[red]Error: Unsupported file format: {source.name}[/red]")
        raise typer.Exit(code=1)
    if tgt_parser is None:
        err_console.print(f"[red]Error: Unsupported file format: {target.name}[/red]")
        raise typer.Exit(code=1)

    source_deps = src_parser.parse_file(source)
    target_deps = tgt_parser.parse_file(target)

    # Cross-ecosystem warning.
    src_ecos = {d.ecosystem for d in source_deps}
    tgt_ecos = {d.ecosystem for d in target_deps}
    if src_ecos and tgt_ecos and src_ecos.isdisjoint(tgt_ecos):
        err_console.print(
            f"[yellow]Warning: Comparing across ecosystems "
            f"({', '.join(src_ecos)} vs {', '.join(tgt_ecos)}). "
            f"Packages are unlikely to overlap.[/yellow]"
        )

    cache: Cache | None = None if no_cache else Cache()
    try:
        comp_result, removed_vulns = run_compare(
            source_deps,
            target_deps,
            source.name,
            target.name,
            cache=cache,
            verbose=verbose,
        )
    except OSVError as exc:
        err_console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        if cache is not None:
            cache.close()

    _render_compare(comp_result, removed_vulns)
