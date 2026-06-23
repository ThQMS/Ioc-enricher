"""SQLite connection management."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ioc_enricher.infrastructure.database.migrations import apply_migrations


class Database:
    """Owns the SQLite connection and applies migrations on first use.

    A single shared connection is used (the CLI is single-process and the
    workload is light). ``check_same_thread=False`` keeps it usable from the
    asyncio executor threads httpx may employ.
    """

    def __init__(self, path: str | Path) -> None:
        # Expand a leading "~" (but keep the special ":memory:" target intact).
        raw = str(path)
        self._path = raw if raw == ":memory:" else str(Path(raw).expanduser())
        self._connection: sqlite3.Connection | None = None

    @property
    def path(self) -> str:
        return self._path

    def connect(self) -> sqlite3.Connection:
        """Return the live connection, creating + migrating it if necessary."""
        if self._connection is None:
            if self._path != ":memory:":
                Path(self._path).parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self._path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            apply_migrations(conn)
            self._connection = conn
        return self._connection

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Context manager that commits on success and rolls back on error."""
        conn = self.connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def close(self) -> None:
        """Close the connection if open."""
        if self._connection is not None:
            self._connection.close()
            self._connection = None
