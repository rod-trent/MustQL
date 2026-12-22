from pathlib import Path

from mustql.engine import extract_to_db, query_db, scan_db


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "vulnerable"


def test_extract_and_query_eval(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    rows = query_db(db, 'Calls | where Callee == "eval" | project File, Function, Callee')
    files = {row["File"] for row in rows}
    assert "app.py" in files
    assert "server.js" in files
    go_rows = query_db(db, 'Calls | where File == "handler.go" | project Callee')
    java_rows = query_db(db, 'Calls | where File == "App.java" | project Callee')
    assert any("Command" in row["Callee"] or row["Callee"] == "eval" for row in go_rows)
    assert any(row["Callee"].endswith("exec") for row in java_rows)
    langs = {row["Language"] for row in query_db(db, "Files | project Language")}
    assert {"python", "javascript", "go", "java", "csharp", "ruby", "php", "c", "cpp"} <= langs


def test_remote_eval_flow(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    rows = query_db(
        db,
        'Flows | where SinkCall == "eval" | where SourceKind == "remote" | where Sanitized == false',
    )
    functions = {row["Function"] for row in rows}
    assert "search" in functions
    assert "handle" in functions
    assert "safe_search" not in functions
    helper = query_db(db, 'Flows | where Function == "search_via_helper"')
    assert helper
    secrets = query_db(db, 'Literals | where Value contains "AKIA"')
    assert secrets
    classes = query_db(db, 'Classes | where Name == "App"')
    assert classes


def test_sanitized_flow_is_marked(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    rows = query_db(db, 'Flows | where Function == "safe_search"')
    assert rows == []


def test_security_pack_finds_command_and_sql(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    findings = scan_db(db, "security")
    rule_ids = {item["RuleId"] for item in findings}
    assert "mustql/remote-to-eval" in rule_ids
    assert "mustql/remote-to-command" in rule_ids
    assert "mustql/remote-to-sql" in rule_ids
    assert "mustql/hardcoded-secret" in rule_ids
    assert "mustql/remote-to-helper" in rule_ids
    helper_functions = {item["Function"] for item in findings if item["RuleId"] == "mustql/remote-to-helper"}
    assert "search_via_helper" in helper_functions
    assert "search_deep" in helper_functions
    assert "search" not in helper_functions
