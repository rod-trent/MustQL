"""High-level MustQL operations."""

from __future__ import annotations

import subprocess
from pathlib import Path

from mustql.baseline import (
    apply_filters,
    default_baseline_path,
    default_suppressions_path,
    load_baseline,
    load_suppressions,
    resolve_root,
    write_baseline,
)
from mustql.extract import extract
from mustql.intel import enrich_finding, threats_to_findings, update_intel
from mustql.lang import run_query
from mustql.packs import run_pack
from mustql.schema import TABLES
from mustql.store import default_db_path, read_meta, table_counts, table_rows, write_database


def ensure_database(
    root: Path,
    db_path: Path | None = None,
    *,
    refresh: bool = False,
    full: bool = False,
) -> Path:
    """Extract when the database is missing, or refresh it when asked."""
    root = root.resolve()
    db_path = db_path or default_db_path(root if root.is_dir() else root.parent)
    if refresh or full or not db_path.exists():
        extract_to_db(root, db_path, full=full)
    return db_path


def extract_to_db(root: Path, db_path: Path | None = None, full: bool = False) -> tuple[Path, dict]:
    root = root.resolve()
    db_path = db_path or default_db_path(root if root.is_dir() else root.parent)
    cache_path = db_path.parent / "extract-cache.json"
    result = extract(root, cache_path=cache_path, full=full)
    write_database(result, db_path, root if root.is_dir() else root.parent)
    summary = {
        "database": str(db_path),
        "files_seen": result.files_seen,
        "files_extracted": result.files_extracted,
        "cache_hits": result.cache_hits,
        "errors": result.errors,
        "counts": {name: len(result.tables[name]) for name in TABLES},
    }
    return db_path, summary


def load_tables(db_path: Path) -> dict[str, list[dict]]:
    return {name: table_rows(db_path, name) for name in TABLES}


def query_db(db_path: Path, text: str) -> list[dict]:
    return run_query(text, load_tables(db_path))


def scan_db(
    db_path: Path,
    pack: str = "security",
    *,
    intel: bool = False,
    offline: bool = False,
    intel_file: str | Path | None = None,
    baseline: bool = False,
    baseline_file: str | Path | None = None,
    suppressions_file: str | Path | None = None,
    diff: str | None = None,
) -> list[dict]:
    root = resolve_root(read_meta(db_path))
    tables = load_tables(db_path)
    findings = [enrich_finding(item) for item in run_pack(pack, tables, root=root)]
    if intel:
        update_intel(db_path, offline=offline, intel_file=intel_file)
        findings.extend(threats_to_findings(table_rows(db_path, "Threats")))
    if diff:
        findings = filter_diff(findings, root, diff)
    baseline_path = Path(baseline_file) if baseline_file else default_baseline_path(root)
    suppressions_path = (
        Path(suppressions_file) if suppressions_file else default_suppressions_path(root)
    )
    return apply_filters(
        findings,
        baseline=load_baseline(baseline_path) if baseline or baseline_file else set(),
        suppressions=load_suppressions(suppressions_path),
        comments=tables.get("Comments") or [],
    )


def write_scan_baseline(
    db_path: Path,
    pack: str = "security",
    baseline_file: str | Path | None = None,
) -> Path:
    root = resolve_root(read_meta(db_path))
    findings = scan_db(db_path, pack)
    path = Path(baseline_file) if baseline_file else default_baseline_path(root)
    return write_baseline(path, findings)


def database_status(db_path: Path) -> dict:
    return {"database": str(db_path), "meta": read_meta(db_path), "counts": table_counts(db_path)}


def changed_files(root: Path, ref: str) -> set[str]:
    commands = [
        ["git", "diff", "--name-only", f"{ref}...HEAD"],
        ["git", "diff", "--name-only", ref],
    ]
    last_error = ""
    for command in commands:
        result = subprocess.run(
            command,
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0:
            return {line.replace("\\", "/").strip() for line in result.stdout.splitlines() if line.strip()}
        last_error = (result.stderr or result.stdout or "").strip()
    raise RuntimeError(f"Could not list files changed against '{ref}'. {last_error}".strip())


def filter_diff(findings: list[dict], root: Path, ref: str) -> list[dict]:
    changed = changed_files(root, ref)
    if not changed:
        return []
    kept = []
    for finding in findings:
        path = str(finding.get("File") or "").replace("\\", "/")
        if path in changed or any(path.endswith("/" + item) or item.endswith("/" + path) for item in changed):
            kept.append(finding)
    return kept
