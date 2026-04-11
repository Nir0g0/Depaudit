"""Tests for the risk grade scoring."""

from __future__ import annotations

from depaudit.models import Dependency, ScanResult, Vulnerability
from depaudit.scoring import compute_grade


def _dep(name: str = "pkg", version: str = "1.0.0") -> Dependency:
    return Dependency(name=name, version=version, ecosystem="PyPI", source_file="r.txt")


def _vuln(severity: str, vuln_id: str = "GHSA-0000") -> Vulnerability:
    return Vulnerability(id=vuln_id, severity=severity)


def _result(severity: str) -> ScanResult:
    return ScanResult(dependency=_dep(), vulnerabilities=[_vuln(severity)])


def test_grade_f_critical() -> None:
    grade, reason = compute_grade([_result("CRITICAL")])
    assert grade == "F"
    assert "CRITICAL" in reason


def test_grade_d_high() -> None:
    grade, _ = compute_grade([_result("HIGH")])
    assert grade == "D"


def test_grade_c_medium() -> None:
    grade, _ = compute_grade([_result("MEDIUM")])
    assert grade == "C"


def test_grade_a_clean() -> None:
    grade, reason = compute_grade([ScanResult(dependency=_dep())])
    assert grade == "A"
    assert "no vulnerabilities" in reason


def test_grade_a_low_only() -> None:
    grade, _ = compute_grade([_result("LOW")])
    assert grade == "A"


def test_grade_uses_worst() -> None:
    results = [_result("MEDIUM"), _result("HIGH")]
    grade, _ = compute_grade(results)
    assert grade == "D"


def test_grade_empty_results() -> None:
    grade, _ = compute_grade([])
    assert grade == "A"
