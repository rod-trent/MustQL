"""MustQL command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mustql import __version__
from mustql.engine import database_status, extract_to_db, query_db, scan_db
from mustql.lang import MustQLError
from mustql.output import render, to_sarif
from mustql.packs import available_packs, load_pack
from mustql.schema import TABLE_HELP, TABLES
from mustql.store import default_db_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mustql",
        description="Query code as data with a readable pipeline language.",
    )
    parser.add_argument("--version", action="version", version=f"MustQL {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    extract_p = sub.add_parser("extract", help="Extract a repository into a local MustQL database.")
    extract_p.add_argument("path", nargs="?", default=".", help="File or directory to extract.")
    extract_p.add_argument("--db", help="Database path. Defaults to <path>/.mustql/mustql.db.")

    query_p = sub.add_parser("query", help="Run a MustQL query against an extracted database.")
    query_p.add_argument("text", help="MustQL query text.")
    query_p.add_argument("--db", help="Database path.")
    query_p.add_argument("--path", default=".", help="Repository root used to find the default database.")
    query_p.add_argument("--format", choices=["table", "json", "csv"], default="table")

    scan_p = sub.add_parser("scan", help="Run a query pack and emit findings.")
    scan_p.add_argument("--pack", default="security")
    scan_p.add_argument("--db", help="Database path.")
    scan_p.add_argument("--path", default=".", help="Repository root used to find the default database.")
    scan_p.add_argument("--format", choices=["table", "json", "sarif"], default="table")

    sub.add_parser("tables", help="List queryable tables.")
    schema_p = sub.add_parser("schema", help="Show columns for one table or every table.")
    schema_p.add_argument("table", nargs="?")

    packs_p = sub.add_parser("packs", help="List query packs or queries in a pack.")
    packs_p.add_argument("name", nargs="?")

    status_p = sub.add_parser("status", help="Show database metadata and table counts.")
    status_p.add_argument("--db", help="Database path.")
    status_p.add_argument("--path", default=".")

    args = parser.parse_args(argv)
    try:
        return _dispatch(args)
    except (MustQLError, FileNotFoundError, KeyError) as exc:
        print(f"mustql: {exc}", file=sys.stderr)
        return 2


def _db_from_args(args: argparse.Namespace) -> Path:
    if getattr(args, "db", None):
        return Path(args.db)
    root = Path(getattr(args, "path", ".")).resolve()
    return default_db_path(root if root.is_dir() else root.parent)


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "extract":
        root = Path(args.path)
        db_path = Path(args.db) if args.db else default_db_path(root if root.is_dir() else root.parent)
        _, summary = extract_to_db(root, db_path)
        print(f"Extracted {summary['files_extracted']} files into {summary['database']}")
        for table, count in summary["counts"].items():
            print(f"  {table}: {count}")
        if summary["errors"]:
            print("Errors:")
            for error in summary["errors"]:
                print(f"  {error}")
        return 0

    if args.command == "query":
        db_path = _db_from_args(args)
        if not db_path.exists():
            raise FileNotFoundError(f"No database at {db_path}. Run 'mustql extract' first.")
        rows = query_db(db_path, args.text)
        print(render(rows, args.format))
        return 0

    if args.command == "scan":
        db_path = _db_from_args(args)
        if not db_path.exists():
            raise FileNotFoundError(f"No database at {db_path}. Run 'mustql extract' first.")
        findings = scan_db(db_path, args.pack)
        if args.format == "sarif":
            print(json.dumps(to_sarif(findings, __version__), indent=2))
        elif args.format == "json":
            slim = [{k: v for k, v in item.items() if k != "Row"} for item in findings]
            print(json.dumps(slim, indent=2, default=str))
        else:
            rows = [
                {
                    "Severity": item["Severity"],
                    "RuleId": item["RuleId"],
                    "File": item["File"],
                    "Line": item["Line"],
                    "Message": item["Message"],
                }
                for item in findings
            ]
            print(render(rows, "table"))
        return 1 if findings else 0

    if args.command == "tables":
        for name, help_text in TABLE_HELP.items():
            print(f"{name:12} {help_text}")
        return 0

    if args.command == "schema":
        names = [args.table] if args.table else list(TABLES)
        for name in names:
            if name not in TABLES:
                raise KeyError(f"Unknown table '{name}'.")
            print(name)
            print("  " + ", ".join(TABLES[name]))
        return 0

    if args.command == "packs":
        if not args.name:
            for name in available_packs():
                print(name)
            return 0
        for query in load_pack(args.name):
            print(f"{query.id}  {query.severity:8}  {query.name}")
        return 0

    if args.command == "status":
        db_path = _db_from_args(args)
        if not db_path.exists():
            raise FileNotFoundError(f"No database at {db_path}. Run 'mustql extract' first.")
        status = database_status(db_path)
        print(json.dumps(status, indent=2))
        return 0

    return 2
