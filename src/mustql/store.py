"""SQLite store for an extracted MustQL database."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from mustql.extract import ExtractResult
from mustql.schema import TABLES

DEFAULT_DB_DIR = ".mustql"
DEFAULT_DB_NAME = "mustql.db"


def default_db_path(root: Path | None = None) -> Path:
    base = Path(root) if root else Path.cwd()
    return base / DEFAULT_DB_DIR / DEFAULT_DB_NAME


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def write_database(result: ExtractResult, db_path: Path, root: Path) -> Path:
    if db_path.exists():
        db_path.unlink()
    conn = connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE Meta (Key TEXT PRIMARY KEY, Value TEXT NOT NULL)"
        )
        meta = {
            "root": str(root.resolve()),
            "files_seen": result.files_seen,
            "files_extracted": result.files_extracted,
            "errors": result.errors,
        }
        for key, value in meta.items():
            conn.execute(
                "INSERT INTO Meta(Key, Value) VALUES (?, ?)",
                (key, json.dumps(value)),
            )
        for table, columns in TABLES.items():
            col_sql = ", ".join(f'"{col}"' for col in columns)
            conn.execute(f'CREATE TABLE "{table}" ({col_sql})')
            placeholders = ", ".join("?" for _ in columns)
            rows = result.tables[table]
            if rows:
                conn.executemany(
                    f'INSERT INTO "{table}" ({col_sql}) VALUES ({placeholders})',
                    [tuple(row.get(col) for col in columns) for row in rows],
                )
        conn.commit()
    finally:
        conn.close()
    return db_path


def replace_table(db_path: Path, table: str, rows: list[dict]) -> None:
    if table not in TABLES:
        raise KeyError(f"Unknown table '{table}'.")
    columns = TABLES[table]
    conn = connect(db_path)
    try:
        conn.execute(f'DELETE FROM "{table}"')
        if rows:
            placeholders = ", ".join("?" for _ in columns)
            col_sql = ", ".join(f'"{col}"' for col in columns)
            payload = []
            for index, row in enumerate(rows, start=1):
                item = dict(row)
                item["Id"] = index
                payload.append(tuple(item.get(col) for col in columns))
            conn.executemany(
                f'INSERT INTO "{table}" ({col_sql}) VALUES ({placeholders})',
                payload,
            )
        conn.commit()
    finally:
        conn.close()


def table_rows(db_path: Path, table: str) -> list[dict]:
    if table not in TABLES:
        raise KeyError(f"Unknown table '{table}'.")
    conn = connect(db_path)
    try:
        cur = conn.execute(f'SELECT * FROM "{table}"')
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def table_counts(db_path: Path) -> dict[str, int]:
    conn = connect(db_path)
    try:
        counts = {}
        for table in TABLES:
            cur = conn.execute(f'SELECT COUNT(*) AS n FROM "{table}"')
            counts[table] = int(cur.fetchone()["n"])
        return counts
    finally:
        conn.close()


def read_meta(db_path: Path) -> dict:
    conn = connect(db_path)
    try:
        cur = conn.execute("SELECT Key, Value FROM Meta")
        return {row["Key"]: json.loads(row["Value"]) for row in cur.fetchall()}
    finally:
        conn.close()
