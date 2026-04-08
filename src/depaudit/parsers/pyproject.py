"""Parser for PEP 621 ``pyproject.toml`` ``[project.dependencies]``."""

from __future__ import annotations

import tomllib
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from depaudit.models import Dependency
from depaudit.parsers.base import BaseParser
from depaudit.parsers.requirements import _extract_pinned_version

FILENAME = "pyproject.toml"


class PyProjectParser(BaseParser):
    name = "pyproject.toml"

    def can_parse(self, directory: Path) -> bool:
        return (directory / FILENAME).is_file()

    def parse(self, directory: Path) -> list[Dependency]:
        return self.parse_file(directory / FILENAME)

    def parse_file(self, path: Path) -> list[Dependency]:
        with path.open("rb") as fh:
            data = tomllib.load(fh)

        project = data.get("project", {}) or {}
        raw_deps: list[str] = list(project.get("dependencies", []) or [])

        deps: list[Dependency] = []
        seen: set[tuple[str, str | None]] = set()
        for entry in raw_deps:
            if not isinstance(entry, str):
                continue
            try:
                req = Requirement(entry)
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
