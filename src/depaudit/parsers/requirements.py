"""Parser for pip-style requirements.txt files."""

from __future__ import annotations

import re
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from depaudit.models import Dependency
from depaudit.parsers.base import BaseParser

FILENAME = "requirements.txt"

# Lines we always skip wholesale.
_SKIP_PREFIXES = ("-r", "-c", "-e", "--", "git+", "http://", "https://", "file:")


def _extract_pinned_version(req: Requirement) -> str | None:
    """Pull a single concrete version from a packaging Requirement specifier set."""
    for spec in req.specifier:
        # `==` is the only operator that gives us an exact pin. For loose
        # operators (>=, ~=, etc.) we still want to record *some* version so
        # OSV can give a useful answer, so we fall back to the bound's value.
        if spec.operator == "==":
            return spec.version
    for spec in req.specifier:
        if spec.operator in (">=", "~=", ">"):
            return spec.version
    return None


class RequirementsParser(BaseParser):
    name = "requirements.txt"

    def can_parse(self, directory: Path) -> bool:
        return (directory / FILENAME).is_file()

    def parse(self, directory: Path) -> list[Dependency]:
        return self.parse_file(directory / FILENAME)

    def parse_file(self, path: Path) -> list[Dependency]:
        deps: list[Dependency] = []
        seen: set[tuple[str, str | None]] = set()

        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            # Strip inline comments while preserving things like markers.
            line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
            if not line:
                continue
            if line.startswith(_SKIP_PREFIXES):
                continue
            try:
                req = Requirement(line)
            except InvalidRequirement:
                continue
            version = _extract_pinned_version(req)
            key = (req.name.lower(), version)
            if key in seen:
                continue
            seen.add(key)
            deps.append(
                Dependency(
                    name=req.name,
                    version=version,
                    ecosystem="PyPI",
                    source_file=str(path),
                )
            )
        return deps
