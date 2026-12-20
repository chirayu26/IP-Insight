"""SQLite database connection management and schema initialization."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from flask import current_app, g

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def get_db_connection(db_path: str) -> sqlite3.Connection:
    """Open a SQLite connection with Row factory and ensured parent folder."""
    path_obj = Path(db_path)
    if str(db_path) != ":memory:":
        path_obj.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    return conn


def get_db() -> sqlite3.Connection:
    """Return the per-request database connection stored on Flask's g object."""
    if "db" not in g:
        g.db = get_db_connection(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    """Close the per-request database connection if it exists."""
    db: sqlite3.Connection | None = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(db_path: str | None = None) -> None:
    """Initialize SQLite tables from schema.sql."""
    target_path = db_path or current_app.config["DATABASE_PATH"]
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    conn = get_db_connection(target_path)
    try:
        conn.executescript(schema_sql)
        _migrate_lookup_columns(conn)
        conn.commit()
    finally:
        conn.close()


def _migrate_lookup_columns(conn: sqlite3.Connection) -> None:
    """Add anonymity columns to existing lookups databases without rebuilding data."""
    existing = {
        row["name"]
        for row in conn.execute("PRAGMA table_info(lookups)").fetchall()
    }
    columns = {
        "classification": "TEXT NOT NULL DEFAULT 'unknown'",
        "provider": "TEXT NOT NULL DEFAULT ''",
        "service_detail": "TEXT NOT NULL DEFAULT ''",
        "risk_level": "TEXT NOT NULL DEFAULT 'low'",
        "confidence": "TEXT NOT NULL DEFAULT 'low'",
        "bot_likelihood": "TEXT NOT NULL DEFAULT 'low'",
        "abuse_score": "REAL",
        "evidence_json": "TEXT NOT NULL DEFAULT '[]'",
    }
    for name, definition in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE lookups ADD COLUMN {name} {definition}")


if __name__ == "__main__":
    from config import Config

    init_db(Config.DATABASE_PATH)
    print(f"Database initialized at: {Config.DATABASE_PATH}")
