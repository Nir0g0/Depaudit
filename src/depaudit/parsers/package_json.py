"""Parser for npm ``package.json`` (and optional ``package-lock.json``)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from depaudit.models import Dependency
from depaudit.parsers.base import BaseParser

PACKAGE_JSON = "package.json"
PACKAGE_LOCK = "package-lock.json"

# Strip ^, ~, >=, >, <=, <, =, v prefixes from semver values like "^1.2.3".
_SEMVER_PREFIX = re.compile(r"^[\^~><=v\s]+")


def _strip_semver(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = _SEMVER_PREFIX.sub("", value).strip()
    # Skip non-version specifiers like git URLs, file refs, tag names, or "*".
    if not cleaned or cleaned == "*":
        return None
    if cleaned.startswith(("git", "http", "file:", "npm:", "workspace:")):
        return None
    # Drop range tails like "1.2.3 - 2.0.0" and pre-release whitespace.
    cleaned = cleaned.split()[0]
    if not re.match(r"^\d", cleaned):
        return None
    return cleaned


class PackageJsonParser(BaseParser):
    name = "package.json"

    def can_parse(self, directory: Path) -> bool:
        return (directory / PACKAGE_JSON).is_file()

    def parse(self, directory: Path) -> list[Dependency]:
        return self.parse_file(directory / PACKAGE_JSON)

    def parse_file(self, path: Path) -> list[Dependency]:
        # Handle three input shapes:
        #   1. The canonical package.json - also pick up a sibling lockfile.
        #   2. A package-lock.json - use the sibling package.json if present,
        #      otherwise read the lockfile alone.
        #   3. Any other package*.json (e.g. a renamed fixture) - treat the
        #      file itself as the manifest, no lockfile lookup.
        if path.name == PACKAGE_LOCK:
            sibling = path.parent / PACKAGE_JSON
            if not sibling.is_file():
                return self._parse_lock_only(path)
            package_path = sibling
            lock_path = path
        elif path.name == PACKAGE_JSON:
            package_path = path
            lock_path = path.parent / PACKAGE_LOCK
        else:
            package_path = path
            lock_path = path.parent / PACKAGE_LOCK

        with package_path.open("r", encoding="utf-8") as fh:
            pkg = json.load(fh)

        declared: dict[str, str | None] = {}
        for section in ("dependencies", "devDependencies"):
            for name, value in (pkg.get(section) or {}).items():
                declared[name] = _strip_semver(value)

        # Prefer exact versions from the lockfile when present.
        if lock_path.is_file():
            try:
                with lock_path.open("r", encoding="utf-8") as fh:
                    lock = json.load(fh)
            except (OSError, json.JSONDecodeError):
                lock = None

            if isinstance(lock, dict):
                # npm v7+ lockfile (lockfileVersion >= 2/3) uses "packages".
                packages = lock.get("packages") or {}
                for pkg_path, meta in packages.items():
                    if not pkg_path or not isinstance(meta, dict):
                        continue
                    name = meta.get("name")
                    if not name and pkg_path.startswith("node_modules/"):
                        # Derive name from "node_modules/<name>" path.
                        name = pkg_path.split("node_modules/", 1)[1]
                    version = meta.get("version")
                    if name in declared and isinstance(version, str):
                        declared[name] = version

                # Older npm v1 lockfile uses "dependencies".
                for name, meta in (lock.get("dependencies") or {}).items():
                    if name in declared and isinstance(meta, dict):
                        version = meta.get("version")
                        if isinstance(version, str):
                            declared[name] = version

        source_file = str(lock_path if lock_path.is_file() else package_path)
        deps: list[Dependency] = []
        for name, version in declared.items():
            deps.append(
                Dependency(
                    name=name,
                    version=version,
                    ecosystem="npm",
                    source_file=source_file,
                )
            )
        return deps

    def _parse_lock_only(self, lock_path: Path) -> list[Dependency]:
        """Read deps directly from a lockfile when no package.json is alongside."""
        try:
            with lock_path.open("r", encoding="utf-8") as fh:
                lock = json.load(fh)
        except (OSError, json.JSONDecodeError):
            return []

        if not isinstance(lock, dict):
            return []

        declared: dict[str, str] = {}
        # npm v7+ lockfile.
        for pkg_path, meta in (lock.get("packages") or {}).items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = meta.get("name")
            if not name and pkg_path.startswith("node_modules/"):
                name = pkg_path.split("node_modules/", 1)[1]
            version = meta.get("version")
            if name and isinstance(version, str):
                declared[name] = version
        # npm v1 lockfile.
        for name, meta in (lock.get("dependencies") or {}).items():
            if isinstance(meta, dict):
                version = meta.get("version")
                if isinstance(version, str):
                    declared[name] = version

        source_file = str(lock_path)
        return [
            Dependency(
                name=name,
                version=version,
                ecosystem="npm",
                source_file=source_file,
            )
            for name, version in declared.items()
        ]
