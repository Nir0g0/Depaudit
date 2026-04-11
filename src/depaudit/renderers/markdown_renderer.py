"""Markdown renderer for scan results."""

from __future__ import annotations

from datetime import UTC, datetime

from depaudit.models import ScanResult
from depaudit.scoring import compute_grade


def render_markdown(
    results: list[ScanResult],
    *,
    fixes: list[dict[str, str]] | None = None,
) -> str:
    """Return a Markdown string representing the full scan report."""
    grade, _ = compute_grade(results)

    vulnerable = [r for r in results if r.is_vulnerable]
    total_vulns = sum(len(r.vulnerabilities) for r in vulnerable)
    today = datetime.now(UTC).strftime("%Y-%m-%d")

    lines: list[str] = [
        "# depaudit Scan Report",
        "",
        f"**Scanned:** {len(results)} packages "
        f"| **Vulnerabilities:** {total_vulns} "
        f"| **Grade:** {grade}  ",
        f"**Date:** {today}",
    ]

    if vulnerable:
        lines += [
            "",
            "## Vulnerabilities",
            "",
            "| Package | Version | Vuln ID | Severity | Fixed In |",
            "|---------|---------|---------|----------|----------|",
        ]
        for r in vulnerable:
            for v in r.vulnerabilities:
                fixed = v.fixed_version or "-"
                lines.append(
                    f"| {r.dependency.name} | {r.dependency.version or '-'} "
                    f"| {v.id} | {v.severity} | {fixed} |"
                )
    else:
        lines += ["", "No known vulnerabilities found."]

    if fixes:
        lines += [
            "",
            "## Suggested Fixes",
            "",
        ]
        for fix in fixes:
            if fix.get("command"):
                lines.append(f"- `{fix['command']}`  - {fix.get('reason', '')}")
            else:
                lines.append(f"- {fix.get('reason', '')}")

    lines.append("")
    return "\n".join(lines)
