"""Tests for the depaudit pydantic models."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from depaudit.models import Dependency, ScanResult, Vulnerability


class TestDependency:
    def test_required_fields(self) -> None:
        dep = Dependency(name="requests", version="2.19.0", ecosystem="PyPI", source_file="reqs.txt")
        assert dep.name == "requests"
        assert dep.version == "2.19.0"
        assert dep.ecosystem == "PyPI"
        assert dep.source_file == "reqs.txt"

    def test_version_optional(self) -> None:
        dep = Dependency(name="x", ecosystem="PyPI", source_file="reqs.txt")
        assert dep.version is None

    def test_missing_name_raises(self) -> None:
        with pytest.raises(ValidationError):
            Dependency(ecosystem="PyPI", source_file="reqs.txt")  # type: ignore[call-arg]

    def test_is_frozen(self) -> None:
        dep = Dependency(name="x", version="1.0", ecosystem="PyPI", source_file="r.txt")
        with pytest.raises(ValidationError):
            dep.name = "y"  # type: ignore[misc]


class TestVulnerability:
    def test_default_severity_unknown(self) -> None:
        vuln = Vulnerability(id="GHSA-1")
        assert vuln.severity == "UNKNOWN"
        assert vuln.summary == ""
        assert vuln.fixed_version is None

    @pytest.mark.parametrize(
        "severity,rank",
        [
            ("CRITICAL", 4),
            ("HIGH", 3),
            ("MEDIUM", 2),
            ("LOW", 1),
            ("UNKNOWN", 0),
            ("garbage", 0),
        ],
    )
    def test_severity_rank(self, severity: str, rank: int) -> None:
        vuln = Vulnerability(id="x", severity=severity)
        assert vuln.severity_rank() == rank


class TestScanResult:
    def test_is_vulnerable_false_when_empty(self) -> None:
        dep = Dependency(name="x", version="1.0", ecosystem="PyPI", source_file="r.txt")
        result = ScanResult(dependency=dep)
        assert result.is_vulnerable is False
        assert result.vulnerabilities == []

    def test_is_vulnerable_true_with_findings(self) -> None:
        dep = Dependency(name="x", version="1.0", ecosystem="PyPI", source_file="r.txt")
        result = ScanResult(
            dependency=dep,
            vulnerabilities=[Vulnerability(id="GHSA-1", severity="HIGH")],
        )
        assert result.is_vulnerable is True
