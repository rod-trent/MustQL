from pathlib import Path

from mustql.deps import collect_dependencies
from mustql.engine import extract_to_db, query_db, scan_db
from mustql.lang import run_query


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "vulnerable"


def test_rust_kotlin_swift_extract(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    langs = {row["Language"] for row in query_db(db, "Files | project Language")}
    assert {"rust", "kotlin", "swift"} <= langs
    rust_calls = query_db(db, 'Calls | where File == "app.rs" | project Callee')
    kotlin_calls = query_db(db, 'Calls | where File == "App.kt" | project Callee')
    swift_calls = query_db(db, 'Calls | where File == "App.swift" | project Callee')
    assert rust_calls
    assert any("exec" in row["Callee"] for row in kotlin_calls)
    assert any(row["Callee"] == "eval" for row in swift_calls)


def test_lockfiles(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "poetry.lock").write_text(
        '[[package]]\nname = "flask"\nversion = "2.0.0"\n',
        encoding="utf-8",
    )
    (repo / "Pipfile.lock").write_text(
        '{"default": {"flask": {"version": "==2.0.0"}}, "develop": {}}',
        encoding="utf-8",
    )
    (repo / "uv.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.19.0"\n',
        encoding="utf-8",
    )
    (repo / "yarn.lock").write_text(
        'lodash@^4.17.15:\n  version "4.17.15"\n',
        encoding="utf-8",
    )
    (repo / "pnpm-lock.yaml").write_text(
        "packages:\n  /lodash@4.17.15:\n    resolution: {integrity: sha512-x}\n",
        encoding="utf-8",
    )
    (repo / "Cargo.lock").write_text(
        '[[package]]\nname = "smallvec"\nversion = "0.6.13"\n',
        encoding="utf-8",
    )
    rows = collect_dependencies(repo)
    names = {(row["Ecosystem"], row["Name"], row["Version"]) for row in rows}
    assert ("PyPI", "flask", "2.0.0") in names
    assert ("PyPI", "requests", "2.19.0") in names
    assert ("npm", "lodash", "4.17.15") in names
    assert ("crates.io", "smallvec", "0.6.13") in names


def test_parameterized_functions():
    tables = {
        "Flows": [
            {"File": "a.py", "SinkKind": "sql", "Function": "lookup"},
            {"File": "a.py", "SinkKind": "code", "Function": "search"},
        ]
    }
    rows = run_query(
        'fn RemoteTo(kind) { Flows | where SinkKind == kind }; RemoteTo("sql") | project Function',
        tables,
    )
    assert rows == [{"Function": "lookup"}]


def test_incremental_extract(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("def ping():\n    return 1\n", encoding="utf-8")
    (repo / "b.py").write_text("def pong():\n    return 2\n", encoding="utf-8")
    db = tmp_path / "mustql.db"
    _, first = extract_to_db(repo, db)
    assert first["cache_hits"] == 0
    _, second = extract_to_db(repo, db)
    assert second["cache_hits"] == 2
    (repo / "b.py").write_text("def pong():\n    return 3\n", encoding="utf-8")
    _, third = extract_to_db(repo, db)
    assert third["cache_hits"] == 1
    rows = query_db(db, 'Functions | project Name | sort by Name asc')
    assert [row["Name"] for row in rows] == ["ping", "pong"]


def test_routes_and_missing_authz(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    routes = query_db(db, 'Routes | where Path == "/search" | where Function == "search" | project Function, Method, Path')
    assert routes
    assert routes[0]["Function"] == "search"
    findings = scan_db(db, "security")
    assert any(item["RuleId"] == "mustql/missing-authz" and item["Function"] == "search" for item in findings)
