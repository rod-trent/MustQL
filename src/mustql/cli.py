"""MustQL command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mustql import __version__
from mustql.engine import database_status, extract_to_db, query_db, scan_db, write_scan_baseline
from mustql.init import init_repo
from mustql.intel import update_intel
from mustql.lang import MustQLError
from mustql.output import render, to_sarif
from mustql.packs import available_packs, load_pack
from mustql.review import render_review, review_db
from mustql.schema import TABLE_HELP, TABLES
from mustql.siem import DESTINATIONS, FORMATS, normalize_findings, render_events, send_events
from mustql.store import default_db_path, read_meta

SCAN_FORMATS = ["table", "json", "ndjson", "csv", "sarif", "cef", "leef", "ocsf", "ecs", "syslog", "hec"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mustql",
        description="Query code as data with a readable pipeline language.",
    )
    parser.add_argument("--version", action="version", version=f"MustQL {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser("init", help="Write a starter mustql.yaml, repo pack, and GitHub workflow.")
    init_p.add_argument("path", nargs="?", default=".", help="Repository root to initialize.")

    extract_p = sub.add_parser("extract", help="Extract a repository into a local MustQL database.")
    extract_p.add_argument("path", nargs="?", default=".", help="File or directory to extract.")
    extract_p.add_argument("--db", help="Database path. Defaults to <path>/.mustql/mustql.db.")
    extract_p.add_argument("--full", action="store_true", help="Ignore the extract cache and reparse every file.")

    query_p = sub.add_parser("query", help="Run a MustQL query against an extracted database.")
    query_p.add_argument("text", nargs="?", help="MustQL query text.")
    query_p.add_argument("--file", help="Read the query from a .mql file.")
    query_p.add_argument("--db", help="Database path.")
    query_p.add_argument("--path", default=".", help="Repository root used to find the default database.")
    query_p.add_argument("--format", choices=["table", "json", "csv"], default="table")

    scan_p = sub.add_parser("scan", help="Run a query pack and emit findings.")
    scan_p.add_argument("--pack", default="security")
    scan_p.add_argument("--db", help="Database path.")
    scan_p.add_argument("--path", default=".", help="Repository root used to find the default database.")
    scan_p.add_argument("--format", choices=SCAN_FORMATS, default="table")
    scan_p.add_argument("--out", help="Write formatted findings to a file.")
    scan_p.add_argument("--send", choices=DESTINATIONS, help="Send findings to a SIEM destination.")
    scan_p.add_argument("--url", help="Webhook, Splunk HEC, Elastic, or Sentinel DCE URL.")
    scan_p.add_argument("--intel", action="store_true", help="Match dependencies and imports against CVEs and threat intelligence.")
    scan_p.add_argument("--offline", action="store_true", help="Use cached OSV data and local intel only.")
    scan_p.add_argument("--intel-file", help="Local threat intelligence JSON file.")
    scan_p.add_argument("--baseline", action="store_true", help="Hide findings already stored in the baseline.")
    scan_p.add_argument("--baseline-file", help="Baseline JSON path. Defaults to <repo>/.mustql/baseline.json.")
    scan_p.add_argument("--suppressions", help="Suppressions JSON path. Defaults to <repo>/.mustql/suppressions.json.")
    scan_p.add_argument("--diff", help="Only report findings in files changed against this git ref.")

    baseline_p = sub.add_parser("baseline", help="Write a findings baseline for later scans.")
    baseline_sub = baseline_p.add_subparsers(dest="baseline_command", required=True)
    baseline_write = baseline_sub.add_parser("write", help="Write the current scan findings to a baseline file.")
    baseline_write.add_argument("--pack", default="security")
    baseline_write.add_argument("--db", help="Database path.")
    baseline_write.add_argument("--path", default=".")
    baseline_write.add_argument("--baseline-file", help="Baseline JSON path.")

    intel_p = sub.add_parser("intel", help="Update or inspect CVE and threat-intelligence matches.")
    intel_sub = intel_p.add_subparsers(dest="intel_command", required=True)
    intel_update = intel_sub.add_parser("update", help="Refresh CVE and threat-intelligence matches.")
    intel_update.add_argument("--db", help="Database path.")
    intel_update.add_argument("--path", default=".", help="Repository root used to find the default database.")
    intel_update.add_argument("--offline", action="store_true", help="Use cached OSV data and local intel only.")
    intel_update.add_argument("--intel-file", help="Local threat intelligence JSON file.")
    intel_status = intel_sub.add_parser("status", help="Show stored threat matches.")
    intel_status.add_argument("--db", help="Database path.")
    intel_status.add_argument("--path", default=".")

    send_p = sub.add_parser("send", help="Send previously written findings to a SIEM.")
    send_p.add_argument("--input", required=True, help="JSON or NDJSON findings file.")
    send_p.add_argument("--to", required=True, choices=DESTINATIONS)
    send_p.add_argument("--format", choices=FORMATS, default="json")
    send_p.add_argument("--out", help="Output path when --to file.")
    send_p.add_argument("--url", help="Destination URL.")

    review_p = sub.add_parser("review", help="Review engine findings. Optional AI can draft a query; findings still come from the engine.")
    review_p.add_argument("--pack", default="security")
    review_p.add_argument("--db", help="Database path.")
    review_p.add_argument("--path", default=".", help="Repository root used to find the default database.")
    review_p.add_argument("--prompt", help="MustQL query, or a review request when --ai is set.")
    review_p.add_argument("--ai", action="store_true", help="Allow an optional model to draft a query and commentary.")
    review_p.add_argument("--intel", action="store_true", help="Include CVE and threat-intelligence findings.")
    review_p.add_argument("--offline", action="store_true", help="Use cached OSV data and local intel only.")
    review_p.add_argument("--intel-file", help="Local threat intelligence JSON file.")
    review_p.add_argument("--format", choices=["text", "json"], default="text")

    sub.add_parser("tables", help="List queryable tables.")
    schema_p = sub.add_parser("schema", help="Show columns for one table or every table.")
    schema_p.add_argument("table", nargs="?")

    packs_p = sub.add_parser("packs", help="List query packs or queries in a pack.")
    packs_p.add_argument("name", nargs="?")
    packs_p.add_argument("--path", default=".", help="Repository root used to find repo packs.")

    sub.add_parser("siems", help="List SIEM formats and destinations.")

    status_p = sub.add_parser("status", help="Show database metadata and table counts.")
    status_p.add_argument("--db", help="Database path.")
    status_p.add_argument("--path", default=".")

    args = parser.parse_args(argv)
    try:
        return _dispatch(args)
    except (MustQLError, FileNotFoundError, KeyError, ValueError, RuntimeError) as exc:
        print(f"mustql: {exc}", file=sys.stderr)
        return 2


def _db_from_args(args: argparse.Namespace) -> Path:
    if getattr(args, "db", None):
        return Path(args.db)
    root = Path(getattr(args, "path", ".")).resolve()
    return default_db_path(root if root.is_dir() else root.parent)


def _repo_from_db(db_path: Path, fallback: str) -> str:
    try:
        meta = read_meta(db_path)
        return str(meta.get("root") or fallback)
    except Exception:
        return fallback


def _render_scan(findings: list[dict], events: list[dict], fmt: str) -> str:
    if fmt == "table":
        rows = [
            {
                "Severity": item["Severity"],
                "RuleId": item["RuleId"],
                "File": item["File"],
                "Line": item["Line"],
                "Cwe": item.get("Cwe", ""),
                "Cve": item.get("Cve", ""),
                "Message": item["Message"],
            }
            for item in findings
        ]
        return render(rows, "table")
    if fmt == "csv":
        rows = [{k: v for k, v in event.items() if k != "RuleId"} for event in events]
        return render(rows, "csv")
    if fmt == "sarif":
        return json.dumps(to_sarif(findings, __version__), indent=2)
    return render_events(events, fmt)


def _load_events(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        if not isinstance(data, list):
            raise ValueError("Findings JSON must be an array.")
        return data
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "init":
        written = init_repo(Path(args.path))
        if written:
            print("Wrote:")
            for path in written:
                print(f"  {path}")
        else:
            print("MustQL files already exist.")
        return 0

    if args.command == "extract":
        root = Path(args.path)
        db_path = Path(args.db) if args.db else default_db_path(root if root.is_dir() else root.parent)
        _, summary = extract_to_db(root, db_path, full=args.full)
        print(f"Extracted {summary['files_extracted']} files into {summary['database']}")
        if summary.get("cache_hits"):
            print(f"  cache hits: {summary['cache_hits']}")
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
        text = args.text
        if args.file:
            text = Path(args.file).read_text(encoding="utf-8")
        if not text:
            raise ValueError("Provide a query or --file.")
        rows = query_db(db_path, text)
        print(render(rows, args.format))
        return 0

    if args.command == "scan":
        db_path = _db_from_args(args)
        if not db_path.exists():
            raise FileNotFoundError(f"No database at {db_path}. Run 'mustql extract' first.")
        findings = scan_db(
            db_path,
            args.pack,
            intel=args.intel,
            offline=args.offline,
            intel_file=args.intel_file,
            baseline=args.baseline,
            baseline_file=args.baseline_file,
            suppressions_file=args.suppressions,
            diff=args.diff,
        )
        events = normalize_findings(
            findings,
            repo=_repo_from_db(db_path, getattr(args, "path", ".")),
            pack=args.pack,
        )
        rendered = _render_scan(findings, events, args.format)
        if args.out:
            Path(args.out).write_text(rendered + ("\n" if rendered else ""), encoding="utf-8")
        else:
            print(rendered)
        if args.send:
            result = send_events(events, args.send, fmt=args.format if args.format in FORMATS else "json", output=args.out, url=args.url)
            print(json.dumps(result), file=sys.stderr)
        return 1 if findings else 0

    if args.command == "send":
        events = _load_events(Path(args.input))
        result = send_events(events, args.to, fmt=args.format, output=args.out, url=args.url)
        print(json.dumps(result, indent=2))
        return 0

    if args.command == "review":
        db_path = _db_from_args(args)
        if not db_path.exists():
            raise FileNotFoundError(f"No database at {db_path}. Run 'mustql extract' first.")
        result = review_db(
            db_path,
            pack=args.pack,
            prompt=args.prompt,
            use_ai=args.ai,
            intel=args.intel,
            offline=args.offline,
            intel_file=args.intel_file,
        )
        if args.format == "json":
            print(json.dumps(result, indent=2, default=str))
        else:
            print(render_review(result))
        return 1 if result["findings"] or result["rows"] else 0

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
        root = Path(getattr(args, "path", ".")).resolve()
        if not args.name:
            for name in available_packs(root):
                print(name)
            return 0
        for query in load_pack(args.name, root=root):
            print(f"{query.id}  {query.severity:8}  {query.name}")
        return 0

    if args.command == "baseline":
        db_path = _db_from_args(args)
        if not db_path.exists():
            raise FileNotFoundError(f"No database at {db_path}. Run 'mustql extract' first.")
        path = write_scan_baseline(db_path, args.pack, args.baseline_file)
        print(f"Wrote baseline to {path}")
        return 0

    if args.command == "siems":
        print("Formats: " + ", ".join(FORMATS))
        print("Destinations: " + ", ".join(DESTINATIONS))
        return 0

    if args.command == "intel":
        db_path = _db_from_args(args)
        if not db_path.exists():
            raise FileNotFoundError(f"No database at {db_path}. Run 'mustql extract' first.")
        if args.intel_command == "update":
            summary = update_intel(db_path, offline=args.offline, intel_file=args.intel_file)
            print(json.dumps(summary, indent=2))
            return 0
        threats = query_db(db_path, "Threats")
        print(render(threats, "table"))
        return 1 if threats else 0

    if args.command == "status":
        db_path = _db_from_args(args)
        if not db_path.exists():
            raise FileNotFoundError(f"No database at {db_path}. Run 'mustql extract' first.")
        status = database_status(db_path)
        print(json.dumps(status, indent=2))
        return 0

    return 2
