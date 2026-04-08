"""Rich-powered table renderer for scan results."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from depaudit.models import ScanResult

SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "red",
    "HIGH": "bright_red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "UNKNOWN": "white",
}


def _severity_text(severity: str) -> Text:
    color = SEVERITY_COLORS.get(severity.upper(), "white")
    return Text(severity.upper(), style=color)


def render_results(
    results: list[ScanResult],
    *,
    console: Console | None = None,
) -> None:
    """Print a colorized table of scan results to ``console``.

    Vulnerable packages are listed first; one row per (package, vulnerability)
    pair, visually grouped so multiple CVEs against the same package share the
    package name in the first column only.
    """
    console = console or Console()

    vulnerable = [r for r in results if r.is_vulnerable]
    total_vulns = sum(len(r.vulnerabilities) for r in vulnerable)
    total_packages = len(results)
    affected_packages = len(vulnerable)

    if not vulnerable:
        console.print(
            Text(
                f"\u2713 No known vulnerabilities found in {total_packages} packages.",
                style="bold green",
            )
        )
        console.print(
            f"Found 0 vulnerabilities in 0 packages ({total_packages} total packages scanned)"
        )
        return

    table = Table(
        title="Vulnerabilities",
        title_style="bold",
        header_style="bold",
        show_lines=False,
    )
    table.add_column("Package", style="cyan", no_wrap=True)
    table.add_column("Version", style="white", no_wrap=True)
    table.add_column("Vulnerability", style="white", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Fixed In", style="green", no_wrap=True)

    for result in vulnerable:
        dep = result.dependency
        # Sort vulns highest severity first so the worst is at the top of each
        # group.
        sorted_vulns = sorted(
            result.vulnerabilities,
            key=lambda v: v.severity_rank(),
            reverse=True,
        )
        for index, vuln in enumerate(sorted_vulns):
            table.add_row(
                dep.name if index == 0 else "",
                dep.version or "-" if index == 0 else "",
                vuln.id,
                _severity_text(vuln.severity),
                vuln.fixed_version or "-",
                end_section=(index == len(sorted_vulns) - 1),
            )

    console.print(table)
    console.print(
        f"Found {total_vulns} vulnerabilities in {affected_packages} packages "
        f"({total_packages} total packages scanned)"
    )
