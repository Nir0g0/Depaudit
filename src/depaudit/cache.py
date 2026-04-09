"""SQLite-backed cache for OSV and package-registry lookups.

The cache has two independent tables with their own TTLs. Scanners should call
:meth:`Cache.get_vuln` / :meth:`Cache.get_registry` before any HTTP request and
call the matching setter after a successful response.

The default database lives at ``~/.depaudit/cache.db`` and is created lazily on
first use. Tests can pass an explicit ``db_path`` to point at a temporary file.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from types import TracebackType
from typing import Any

#: How long OSV vulnerability responses are considered fresh (seconds).
VULN_TTL_SECONDS = 60 * 60  # 1 hour

#: How long registry "latest version" lookups are considered fresh (seconds).
REGISTRY_TTL_SECONDS = 6 * 60 * 60  # 6 hours

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vuln_cache (
    package TEXT,
    version TEXT,
    ecosystem TEXT,
    response_json TEXT,
    fetched_at REAL,
    PRIMARY KEY (package, version, ecosystem)
);

CREATE TABLE IF NOT EXISTS registry_cache (
    package TEXT,
    ecosystem TEXT,
    latest_version TEXT,
    fetched_at REAL,
    PRIMARY KEY (package, ecosystem)
);
"""


def default_db_path() -> Path:
    """Return the default cache database path (``~/.depaudit/cache.db``)."""
    return Path.home() / ".depaudit" / "cache.db"


class Cache:
    """A small SQLite wrapper that stores OSV and registry lookups.

    The connection is kept open for the lifetime of the instance. Use
    :meth:`close` (or the context manager protocol) to release it deterministically.
    """

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path: Path = Path(db_path) if db_path is not None else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection = sqlite3.connect(str(self.db_path))
        self._init_schema()

    # ------------------------------------------------------------------
    # Construction helpers
    # ------------------------------------------------------------------
    def _init_schema(self) -> None:
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # ------------------------------------------------------------------
    # OSV vulnerability responses
    # ------------------------------------------------------------------
    def get_vuln(
        self, package: str, version: str, ecosystem: str
    ) -> dict[str, Any] | None:
        """Return a cached OSV response, or ``None`` if missing/expired."""
        cutoff = time.time() - VULN_TTL_SECONDS
        row = self._conn.execute(
            "SELECT response_json, fetched_at FROM vuln_cache "
            "WHERE package = ? AND version = ? AND ecosystem = ?",
            (package.lower(), version, ecosystem),
        ).fetchone()
        if row is None:
            return None
        response_json, fetched_at = row
        if fetched_at < cutoff:
            return None
        loaded: dict[str, Any] = json.loads(response_json)
        return loaded

    def set_vuln(
        self,
        package: str,
        version: str,
        ecosystem: str,
        response: dict[str, Any],
    ) -> None:
        """Store an OSV response for ``(package, version, ecosystem)``."""
        self._conn.execute(
            "INSERT OR REPLACE INTO vuln_cache "
            "(package, version, ecosystem, response_json, fetched_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                package.lower(),
                version,
                ecosystem,
                json.dumps(response),
                time.time(),
            ),
        )
        self._conn.commit()

    # ------------------------------------------------------------------
    # Package registry latest-version lookups
    # ------------------------------------------------------------------
    def get_registry(self, package: str, ecosystem: str) -> str | None:
        """Return the cached latest version, or ``None`` if missing/expired."""
        cutoff = time.time() - REGISTRY_TTL_SECONDS
        row = self._conn.execute(
            "SELECT latest_version, fetched_at FROM registry_cache "
            "WHERE package = ? AND ecosystem = ?",
            (package.lower(), ecosystem),
        ).fetchone()
        if row is None:
            return None
        latest_version, fetched_at = row
        if fetched_at < cutoff:
            return None
        assert isinstance(latest_version, str)
        return latest_version

    def set_registry(
        self, package: str, ecosystem: str, latest_version: str
    ) -> None:
        """Store the current latest version for ``(package, ecosystem)``."""
        self._conn.execute(
            "INSERT OR REPLACE INTO registry_cache "
            "(package, ecosystem, latest_version, fetched_at) "
            "VALUES (?, ?, ?, ?)",
            (package.lower(), ecosystem, latest_version, time.time()),
        )
        self._conn.commit()

    # ------------------------------------------------------------------
    # Maintenance
    # ------------------------------------------------------------------
    def clear(self) -> None:
        """Delete every row from both cache tables."""
        self._conn.execute("DELETE FROM vuln_cache")
        self._conn.execute("DELETE FROM registry_cache")
        self._conn.commit()

    def stats(self) -> dict[str, Any]:
        """Return a summary dict for the ``cache stats`` CLI command."""
        vuln_count = self._conn.execute(
            "SELECT COUNT(*) FROM vuln_cache"
        ).fetchone()[0]
        reg_count = self._conn.execute(
            "SELECT COUNT(*) FROM registry_cache"
        ).fetchone()[0]
        size_bytes = self.db_path.stat().st_size if self.db_path.is_file() else 0
        return {
            "vuln_entries": int(vuln_count),
            "registry_entries": int(reg_count),
            "db_size_kb": round(size_bytes / 1024, 2),
        }

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def __enter__(self) -> Cache:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
