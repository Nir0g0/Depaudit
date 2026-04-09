"""Typer command-line interface for depaudit."""

from __future__ import annotations

import asyncio
import logging
from enum import StrEnum
from pathlib import Path

import typer
from rich.console import Console

from depaudit import __version__
from depaudit.cache import Cache, default_db_path
from depaudit.models import SEVERITY_ORDER, Dependency, ScanResult
from depaudit.parsers import (
    ALL_PARSERS,
    BaseParser,
    PackageJsonParser,
    PyProjectParser,
    RequirementsParser,
)
from depaudit.renderers import render_results
from depaudit.scanners.osv import OSVError, OSVScanner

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
    """depaudit — scan project dependencies for known vulnerabilities."""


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
) -> None:
    """Scan a project directory for vulnerable dependencies."""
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
        console.print("[yellow]No pinned dependencies to scan.[/yellow]")
        raise typer.Exit(code=0)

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
    render_results(results, console=console)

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
