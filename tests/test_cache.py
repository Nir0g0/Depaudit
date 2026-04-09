"""Tests for the SQLite cache."""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from depaudit.cache import (
    REGISTRY_TTL_SECONDS,
    VULN_TTL_SECONDS,
    Cache,
    default_db_path,
)


@pytest.fixture()
def cache(tmp_path: Path) -> Iterator[Cache]:
    c = Cache(db_path=tmp_path / "test.db")
    try:
        yield c
    finally:
        c.close()


def test_set_and_get_vuln(cache: Cache) -> None:
    payload = {"vulns": [{"id": "GHSA-xxxx", "summary": "test advisory"}]}
    cache.set_vuln("requests", "2.19.0", "PyPI", payload)
    assert cache.get_vuln("requests", "2.19.0", "PyPI") == payload


def test_set_and_get_registry(cache: Cache) -> None:
    cache.set_registry("requests", "PyPI", "2.31.0")
    assert cache.get_registry("requests", "PyPI") == "2.31.0"


def test_package_name_is_case_insensitive(cache: Cache) -> None:
    cache.set_vuln("Requests", "2.19.0", "PyPI", {"vulns": []})
    # Same entry should be returned regardless of case.
    assert cache.get_vuln("requests", "2.19.0", "PyPI") == {"vulns": []}
    assert cache.get_vuln("REQUESTS", "2.19.0", "PyPI") == {"vulns": []}


def test_vuln_cache_expiry(cache: Cache) -> None:
    cache.set_vuln("requests", "2.19.0", "PyPI", {"vulns": []})
    # Roll fetched_at back past the TTL.
    stale_ts = time.time() - VULN_TTL_SECONDS - 1
    cache._conn.execute(
        "UPDATE vuln_cache SET fetched_at = ? WHERE package = ?",
        (stale_ts, "requests"),
    )
    cache._conn.commit()
    assert cache.get_vuln("requests", "2.19.0", "PyPI") is None


def test_registry_cache_expiry(cache: Cache) -> None:
    cache.set_registry("requests", "PyPI", "2.31.0")
    stale_ts = time.time() - REGISTRY_TTL_SECONDS - 1
    cache._conn.execute(
        "UPDATE registry_cache SET fetched_at = ? WHERE package = ?",
        (stale_ts, "requests"),
    )
    cache._conn.commit()
    assert cache.get_registry("requests", "PyPI") is None


def test_cache_miss_returns_none(cache: Cache) -> None:
    assert cache.get_vuln("nonexistent", "1.0.0", "PyPI") is None
    assert cache.get_registry("nonexistent", "PyPI") is None


def test_cache_clear(cache: Cache) -> None:
    cache.set_vuln("requests", "2.19.0", "PyPI", {"vulns": []})
    cache.set_registry("requests", "PyPI", "2.31.0")
    cache.clear()
    assert cache.get_vuln("requests", "2.19.0", "PyPI") is None
    assert cache.get_registry("requests", "PyPI") is None


def test_cache_stats(cache: Cache) -> None:
    cache.set_vuln("requests", "2.19.0", "PyPI", {"vulns": []})
    cache.set_vuln("flask", "0.12.2", "PyPI", {"vulns": []})
    cache.set_registry("requests", "PyPI", "2.31.0")
    stats = cache.stats()
    assert stats["vuln_entries"] == 2
    assert stats["registry_entries"] == 1
    assert stats["db_size_kb"] > 0


def test_set_vuln_replaces_existing_entry(cache: Cache) -> None:
    cache.set_vuln("requests", "2.19.0", "PyPI", {"vulns": [{"id": "old"}]})
    cache.set_vuln("requests", "2.19.0", "PyPI", {"vulns": [{"id": "new"}]})
    result = cache.get_vuln("requests", "2.19.0", "PyPI")
    assert result == {"vulns": [{"id": "new"}]}
    # Should still be exactly one row.
    assert cache.stats()["vuln_entries"] == 1


def test_default_db_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cache() with no args should use ~/.depaudit/cache.db and create the dir."""
    fake_home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", lambda: fake_home)
    assert default_db_path() == fake_home / ".depaudit" / "cache.db"

    c = Cache()
    try:
        assert c.db_path == fake_home / ".depaudit" / "cache.db"
        assert c.db_path.parent.is_dir()
    finally:
        c.close()


def test_context_manager_closes_connection(tmp_path: Path) -> None:
    with Cache(db_path=tmp_path / "ctx.db") as c:
        c.set_registry("x", "PyPI", "1.0.0")
        assert c.get_registry("x", "PyPI") == "1.0.0"
    # Connection should be closed; further ops raise ProgrammingError.
    import sqlite3

    with pytest.raises(sqlite3.ProgrammingError):
        c._conn.execute("SELECT 1")
