"""Dependency manifest parsers."""

from auditr.parsers.base import BaseParser
from auditr.parsers.package_json import PackageJsonParser
from auditr.parsers.pyproject import PyProjectParser
from auditr.parsers.requirements import RequirementsParser

ALL_PARSERS: list[type[BaseParser]] = [
    RequirementsParser,
    PyProjectParser,
    PackageJsonParser,
]

__all__ = [
    "ALL_PARSERS",
    "BaseParser",
    "PackageJsonParser",
    "PyProjectParser",
    "RequirementsParser",
]
