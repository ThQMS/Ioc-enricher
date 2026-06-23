"""Idempotent schema migrations driven by ``PRAGMA user_version``."""

from __future__ import annotations

import sqlite3

# Each migration is the SQL that moves the schema from version i to i+1.
_MIGRATIONS: tuple[str, ...] = (
    # 0 -> 1: initial schema
    """
    CREATE TABLE IF NOT EXISTS enrichments (
        id             TEXT    PRIMARY KEY,
        ioc_value      TEXT    NOT NULL,
        ioc_type       TEXT    NOT NULL,
        risk_score     INTEGER NOT NULL,
        classification TEXT    NOT NULL,
        from_cache     INTEGER NOT NULL DEFAULT 0,
        queried_at     TEXT    NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_enrichments_value
        ON enrichments (ioc_value, queried_at DESC);

    CREATE TABLE IF NOT EXISTS source_results (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        enrichment_id TEXT    NOT NULL,
        source_name   TEXT    NOT NULL,
        success       INTEGER NOT NULL,
        raw_score     INTEGER,
        error         TEXT,
        cached        INTEGER NOT NULL DEFAULT 0,
        queried_at    TEXT    NOT NULL,
        data_json     TEXT    NOT NULL DEFAULT '{}',
        FOREIGN KEY (enrichment_id) REFERENCES enrichments (id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_source_results_enrichment
        ON source_results (enrichment_id);

    CREATE TABLE IF NOT EXISTS ioc_cache (
        ioc_value    TEXT NOT NULL,
        source_name  TEXT NOT NULL,
        result_json  TEXT NOT NULL,
        created_at   REAL NOT NULL,
        expires_at   REAL NOT NULL,
        PRIMARY KEY (ioc_value, source_name)
    );
    CREATE INDEX IF NOT EXISTS idx_ioc_cache_expiry
        ON ioc_cache (expires_at);
    """,
)


def apply_migrations(conn: sqlite3.Connection) -> None:
    """Bring ``conn``'s schema up to the latest version."""
    current = conn.execute("PRAGMA user_version;").fetchone()[0]
    target = len(_MIGRATIONS)
    for version in range(current, target):
        conn.executescript(_MIGRATIONS[version])
        # user_version doesn't accept bound params; value is a trusted int.
        conn.execute(f"PRAGMA user_version = {version + 1};")  # noqa: S608
    conn.commit()


def schema_version(conn: sqlite3.Connection) -> int:
    """Return the current schema version."""
    return int(conn.execute("PRAGMA user_version;").fetchone()[0])
