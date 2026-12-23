from pathlib import Path

from mustql.cli import main
from mustql.engine import extract_to_db, query_db, scan_db
from mustql.hunt import hunt_query


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "vulnerable"


def test_scan_extracts_when_database_is_missing(tmp_path, capsys):
    code = main(["scan", "--path", str(SAMPLE), "--format", "json"])
    captured = capsys.readouterr()
    assert code == 1
    assert "mustql/remote-to-eval" in captured.out
    assert (SAMPLE / ".mustql" / "mustql.db").exists()


def test_hunt_plain_request(tmp_path, capsys):
    query = hunt_query("show remote input that reaches eval")
    assert "Flows" in query
    assert 'SinkKind == "code"' in query
    code = main(["hunt", "show", "remote", "input", "that", "reaches", "eval", "--path", str(SAMPLE), "--format", "json"])
    captured = capsys.readouterr()
    assert code == 1
    assert "eval" in captured.out


def test_dynamic_call_and_request_param(tmp_path):
    (tmp_path / "app.py").write_text(
        """
def handle(request):
    run = eval
    return run(request)
""".strip()
        + "\n",
        encoding="utf-8",
    )
    db = tmp_path / "mustql.db"
    extract_to_db(tmp_path, db)
    sinks = query_db(db, 'Sinks | where Callee == "eval" or ResolvedCallee == "eval"')
    calls = query_db(db, 'Calls | where Callee == "eval" or ResolvedCallee == "eval"')
    sources = query_db(db, 'Sources | where Name == "request"')
    assert calls or sinks
    assert sources


def test_kubernetes_privileged_and_html_report(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    rows = query_db(db, 'Iac | where Kind == "kubernetes" and Value contains "privileged"')
    assert rows
    findings = scan_db(db, "security")
    assert any(item["RuleId"] == "mustql/k8s-privileged" for item in findings)
    assert any(item.get("Fix") for item in findings)
    report = tmp_path / "review.html"
    code = main(["scan", "--db", str(db), "--path", str(SAMPLE), "--no-extract", "--format", "html", "--out", str(report)])
    assert code == 1
    html = report.read_text(encoding="utf-8")
    assert "MustQL findings" in html
    assert "Fix" in html
