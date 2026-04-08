"""Abstract base class for dependency manifest parsers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from depaudit.models import Dependency


class BaseParser(ABC):
    """Subclasses parse a particular kind of dependency manifest."""

    #: Human-readable name used in --verbose output.
    name: str = "base"

    @abstractmethod
    def can_parse(self, directory: Path) -> bool:
        """Return True if this parser can read a manifest from ``directory``."""

    @abstractmethod
    def parse(self, directory: Path) -> list[Dependency]:
        """Return the dependencies declared in ``directory``."""

    @abstractmethod
    def parse_file(self, path: Path) -> list[Dependency]:
        """Return the dependencies declared in the specific manifest at ``path``."""
