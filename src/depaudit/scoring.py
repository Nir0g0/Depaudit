"""Risk grade based on worst vulnerability severity."""

from __future__ import annotations

from depaudit.models import ScanResult


def compute_grade(results: list[ScanResult]) -> tuple[str, str]:
    """Return ``(grade_letter, reason)`` based on the worst severity found.

    F - any CRITICAL vulnerability
    D - any HIGH vulnerability (no CRITICAL)
    C - any MEDIUM vulnerability (no HIGH+)
    A - no vulnerabilities (or only LOW/UNKNOWN)
    """
    worst = 0
    for result in results:
        for vuln in result.vulnerabilities:
            rank = vuln.severity_rank()
            if rank > worst:
                worst = rank

    if worst >= 4:
        return "F", "CRITICAL severity vulnerability found"
    if worst >= 3:
        return "D", "HIGH severity vulnerability found"
    if worst >= 2:
        return "C", "MEDIUM severity vulnerability found"
    return "A", "no vulnerabilities found"
