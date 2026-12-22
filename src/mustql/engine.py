"""High-level MustQL operations."""

from __future__ import annotations

from pathlib import Path

from mustql.extract import extract
from mustql.lang import run_query
from mustql.packs import run_pack
from mustql.schema import TABLES
from mustql.store import default_db_path, read_meta, table_counts, table_rows, write_database


def extract_to_db(root: Path, db_path: Path | None = None) -> tuple[Path, dict]:
    root = root.resolve()
    db_path = db_path or default_db_path(root if root.is_dir() else root.parent)
    result = extract(root)
    write_database(result, db_path, root if root.is_dir() else root.parent)
    summary = {
        "database": str(db_path),
        "files_seen": result.files_seen,
        "files_extracted": result.files_extracted,
        "errors": result.errors,
        "counts": {name: len(result.tables[name]) for name in TABLES},
    }
    return db_path, summary


def load_tables(db_path: Path) -> dict[str, list[dict]]:
    return {name: table_rows(db_path, name) for name in TABLES}


def query_db(db_path: Path, text: str) -> list[dict]:
    return run_query(text, load_tables(db_path))


def scan_db(db_path: Path, pack: str = "security") -> list[dict]:
    return run_pack(pack, load_tables(db_path))


def database_status(db_path: Path) -> dict:
    return {"database": str(db_path), "meta": read_meta(db_path), "counts": table_counts(db_path)}
