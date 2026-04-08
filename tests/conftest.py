"""Shared pytest fixtures for depaudit tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _stage(tmp_path: Path, fixture_name: str, target_name: str) -> Path:
    """Copy a fixture into ``tmp_path`` under ``target_name`` and return tmp_path."""
    shutil.copy(FIXTURES_DIR / fixture_name, tmp_path / target_name)
    return tmp_path


@pytest.fixture()
def vulnerable_requirements_dir(tmp_path: Path) -> Path:
    return _stage(tmp_path, "requirements_vulnerable.txt", "requirements.txt")


@pytest.fixture()
def clean_requirements_dir(tmp_path: Path) -> Path:
    return _stage(tmp_path, "requirements_clean.txt", "requirements.txt")


@pytest.fixture()
def pyproject_dir(tmp_path: Path) -> Path:
    return _stage(tmp_path, "pyproject_sample.toml", "pyproject.toml")


@pytest.fixture()
def package_json_dir(tmp_path: Path) -> Path:
    return _stage(tmp_path, "package_sample.json", "package.json")
