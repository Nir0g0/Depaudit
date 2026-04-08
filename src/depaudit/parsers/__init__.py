"""Dependency manifest parsers."""

from depaudit.parsers.base import BaseParser
from depaudit.parsers.package_json import PackageJsonParser
from depaudit.parsers.pyproject import PyProjectParser
from depaudit.parsers.requirements import RequirementsParser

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
