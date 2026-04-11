"""Tests for the dependency manifest parsers."""

from __future__ import annotations

from pathlib import Path

from depaudit.parsers.package_json import PackageJsonParser
from depaudit.parsers.pyproject import PyProjectParser
from depaudit.parsers.requirements import RequirementsParser


def _names(deps) -> list[str]:
    return [d.name.lower() for d in deps]


def _by_name(deps, name: str):
    for d in deps:
        if d.name.lower() == name.lower():
            return d
    raise AssertionError(f"{name!r} not present in {[d.name for d in deps]}")


class TestRequirementsParser:
    def test_can_parse_detects_requirements_txt(self, vulnerable_requirements_dir: Path) -> None:
        parser = RequirementsParser()
        assert parser.can_parse(vulnerable_requirements_dir) is True

    def test_can_parse_returns_false_for_empty_dir(self, tmp_path: Path) -> None:
        parser = RequirementsParser()
        assert parser.can_parse(tmp_path) is False

    def test_parses_pinned_versions(self, vulnerable_requirements_dir: Path) -> None:
        parser = RequirementsParser()
        deps = parser.parse(vulnerable_requirements_dir)
        names = _names(deps)
        assert names == ["requests", "urllib3", "flask", "pyyaml"]
        assert _by_name(deps, "requests").version == "2.19.0"
        assert _by_name(deps, "pyyaml").version == "5.3"
        for dep in deps:
            assert dep.ecosystem == "PyPI"

    def test_skips_comments_and_dash_includes(self, clean_requirements_dir: Path) -> None:
        parser = RequirementsParser()
        deps = parser.parse(clean_requirements_dir)
        names = _names(deps)
        # The "-r other-requirements.txt" line and bare comments must be ignored.
        assert "other-requirements.txt" not in names
        assert "requests" in names
        assert "flask" in names

    def test_unpinned_dependency_has_no_version(self, clean_requirements_dir: Path) -> None:
        parser = RequirementsParser()
        deps = parser.parse(clean_requirements_dir)
        unpinned = _by_name(deps, "unpinned-package")
        assert unpinned.version is None

    def test_parse_file_with_arbitrary_filename(self, tmp_path: Path) -> None:
        path = tmp_path / "requirements_vulnerable.txt"
        path.write_text("requests==2.19.0\nflask==0.12.2\n", encoding="utf-8")
        deps = RequirementsParser().parse_file(path)
        assert sorted(_names(deps)) == ["flask", "requests"]
        assert _by_name(deps, "requests").version == "2.19.0"

    def test_skips_url_and_editable_lines(self, tmp_path: Path) -> None:
        path = tmp_path / "requirements.txt"
        path.write_text(
            "\n".join(
                [
                    "# header",
                    "",
                    "good==1.0.0",
                    "-e git+https://example.com/repo.git#egg=ignored",
                    "https://example.com/wheels/ignored-1.0-py3-none-any.whl",
                    "another>=2.0.0",
                ]
            ),
            encoding="utf-8",
        )
        deps = RequirementsParser().parse(tmp_path)
        names = _names(deps)
        assert names == ["good", "another"]
        assert _by_name(deps, "good").version == "1.0.0"
        assert _by_name(deps, "another").version == "2.0.0"


class TestPyProjectParser:
    def test_can_parse_detects_pyproject(self, pyproject_dir: Path) -> None:
        assert PyProjectParser().can_parse(pyproject_dir) is True

    def test_extracts_project_dependencies(self, pyproject_dir: Path) -> None:
        deps = PyProjectParser().parse(pyproject_dir)
        names = _names(deps)
        assert sorted(names) == ["flask", "pydantic", "requests"]
        assert _by_name(deps, "requests").version == "2.19.0"
        # ~=2.0 should still produce a fall-back version string.
        assert _by_name(deps, "pydantic").version == "2.0"
        for dep in deps:
            assert dep.ecosystem == "PyPI"

    def test_parse_file_with_arbitrary_path(self, tmp_path: Path) -> None:
        odd = tmp_path / "alt-pyproject.toml"
        odd.write_text(
            '[project]\nname = "x"\nversion = "0.1"\n'
            'dependencies = ["requests==2.19.0"]\n',
            encoding="utf-8",
        )
        deps = PyProjectParser().parse_file(odd)
        assert _by_name(deps, "requests").version == "2.19.0"

    def test_handles_missing_dependencies_section(self, tmp_path: Path) -> None:
        (tmp_path / "pyproject.toml").write_text(
            "[project]\nname = 'empty'\nversion = '0.0.1'\n",
            encoding="utf-8",
        )
        deps = PyProjectParser().parse(tmp_path)
        assert deps == []


class TestPackageJsonParser:
    def test_can_parse_detects_package_json(self, package_json_dir: Path) -> None:
        assert PackageJsonParser().can_parse(package_json_dir) is True

    def test_strips_semver_prefixes(self, package_json_dir: Path) -> None:
        deps = PackageJsonParser().parse(package_json_dir)
        names = sorted(_names(deps))
        assert names == ["express", "lodash", "minimist", "mocha"]
        assert _by_name(deps, "lodash").version == "4.17.11"
        assert _by_name(deps, "express").version == "4.16.0"
        assert _by_name(deps, "minimist").version == "1.2.0"
        assert _by_name(deps, "mocha").version == "9.2.2"
        for dep in deps:
            assert dep.ecosystem == "npm"

    def test_parse_file_accepts_arbitrary_filename(self, tmp_path: Path) -> None:
        # A renamed package.json (e.g. a fixture) should still parse - the
        # file itself is treated as the manifest.
        odd = tmp_path / "package_sample.json"
        odd.write_text(
            '{"name":"x","version":"1.0.0","dependencies":{"lodash":"^4.17.11"}}',
            encoding="utf-8",
        )
        deps = PackageJsonParser().parse_file(odd)
        assert _by_name(deps, "lodash").version == "4.17.11"

    def test_parse_file_canonical_name(self, package_json_dir: Path) -> None:
        deps = PackageJsonParser().parse_file(package_json_dir / "package.json")
        assert sorted(_names(deps)) == ["express", "lodash", "minimist", "mocha"]

    def test_parse_file_lock_only(self, tmp_path: Path) -> None:
        lock = tmp_path / "package-lock.json"
        lock.write_text(
            '{\n'
            '  "name": "x",\n'
            '  "lockfileVersion": 2,\n'
            '  "packages": {\n'
            '    "node_modules/lodash": {"version": "4.17.21"}\n'
            '  }\n'
            '}',
            encoding="utf-8",
        )
        deps = PackageJsonParser().parse_file(lock)
        assert _by_name(deps, "lodash").version == "4.17.21"

    def test_lockfile_overrides_package_json(self, tmp_path: Path) -> None:
        (tmp_path / "package.json").write_text(
            '{"name":"x","version":"1.0.0","dependencies":{"lodash":"^4.17.11"}}',
            encoding="utf-8",
        )
        (tmp_path / "package-lock.json").write_text(
            '{\n'
            '  "name": "x",\n'
            '  "lockfileVersion": 2,\n'
            '  "packages": {\n'
            '    "node_modules/lodash": {"version": "4.17.21"}\n'
            '  }\n'
            '}',
            encoding="utf-8",
        )
        deps = PackageJsonParser().parse(tmp_path)
        assert _by_name(deps, "lodash").version == "4.17.21"
