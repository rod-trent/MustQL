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
