"""Pydantic data models for depaudit."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

SEVERITY_ORDER: dict[str, int] = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def normalize_name(name: str) -> str:
    """Normalize a package name for comparison (PEP 503)."""
    return name.lower().replace("_", "-")


class Dependency(BaseModel):
    """A single declared dependency from a manifest file."""

    model_config = ConfigDict(frozen=True)

    name: str
    version: str | None = None
    ecosystem: str  # "PyPI" or "npm"
    source_file: str


class Vulnerability(BaseModel):
    """A vulnerability advisory affecting a dependency."""

    id: str
    summary: str = ""
    severity: str = "UNKNOWN"
    fixed_version: str | None = None
    reference_url: str | None = None

    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity.upper(), 0)


class ScanResult(BaseModel):
    """Result of scanning a single dependency."""

    dependency: Dependency
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)

    @property
    def is_vulnerable(self) -> bool:
        return len(self.vulnerabilities) > 0


class DependencyDiff(BaseModel):
    """A version change for a single package between two manifests."""

    name: str
    ecosystem: str
    old_version: str
    new_version: str
    fixed_vulns: list[Vulnerability] = Field(default_factory=list)
    new_vulns: list[Vulnerability] = Field(default_factory=list)


class CompareResult(BaseModel):
    """Result of diffing two dependency manifests."""

    source_file: str
    target_file: str
    added: list[Dependency] = Field(default_factory=list)
    removed: list[Dependency] = Field(default_factory=list)
    changed: list[DependencyDiff] = Field(default_factory=list)
    unchanged: list[Dependency] = Field(default_factory=list)
