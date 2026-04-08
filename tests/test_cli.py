"""Tests for CLI helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from depaudit.cli import _parser_for_file
from depaudit.parsers.package_json import PackageJsonParser
from depaudit.parsers.pyproject import PyProjectParser
from depaudit.parsers.requirements import RequirementsParser


@pytest.mark.parametrize(
    "filename,expected_cls",
    [
        ("requirements.txt", RequirementsParser),
        ("requirements_dev.txt", RequirementsParser),
        ("requirements-prod.txt", RequirementsParser),
        ("pyproject.toml", PyProjectParser),
        ("package.json", PackageJsonParser),
        ("package-lock.json", PackageJsonParser),
    ],
)
def test_parser_for_file_inference(filename: str, expected_cls: type) -> None:
    parser = _parser_for_file(Path(filename))
    assert isinstance(parser, expected_cls)


@pytest.mark.parametrize(
    "filename",
    ["Pipfile", "Cargo.toml", "deps.yaml", "random.txt", "notes.md"],
)
def test_parser_for_file_unknown_returns_none(filename: str) -> None:
    assert _parser_for_file(Path(filename)) is None
