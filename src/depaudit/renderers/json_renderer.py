"""JSON renderer for scan results."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from depaudit.models import ScanResult
from depaudit.scoring import compute_grade


def render_json(
    results: list[ScanResult],
    *,
    fixes: list[dict[str, str]] | None = None,
) -> str:
    """Return a JSON string representing the full scan report."""
    grade, grade_reason = compute_grade(results)

    vulnerable = [r for r in results if r.is_vulnerable]
    total_vulns = sum(len(r.vulnerabilities) for r in vulnerable)

    report: dict[str, Any] = {
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "grade": grade,
        "grade_reason": grade_reason,
        "summary": {
            "total_packages": len(results),
            "vulnerable": len(vulnerable),
            "total_vulnerabilities": total_vulns,
        },
        "results": [
            {
                "package": r.dependency.name,
                "version": r.dependency.version,
                "ecosystem": r.dependency.ecosystem,
                "source_file": r.dependency.source_file,
                "vulnerabilities": [
                    {
                        "id": v.id,
                        "summary": v.summary,
                        "severity": v.severity,
                        "fixed_version": v.fixed_version,
                        "reference_url": v.reference_url,
                    }
                    for v in r.vulnerabilities
                ],
            }
            for r in results
        ],
    }

    if fixes is not None:
        report["fixes"] = fixes

    return json.dumps(report, indent=2)
