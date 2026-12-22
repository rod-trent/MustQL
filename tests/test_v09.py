import json
import subprocess
from pathlib import Path

from mustql.cli import main
from mustql.engine import extract_to_db, query_db, scan_db
from mustql.lang import run_query
from mustql.output import to_sarif


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "vulnerable"


def test_field_and_index_taint(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    accesses = query_db(db, 'Accesses | where Path == "payload.cmd" | project Kind, Path')
    assert any(row["Kind"] == "write" for row in accesses)
    field_flows = query_db(db, 'Flows | where Function == "search_field" | where SinkCall == "eval"')
    slot_flows = query_db(db, 'Flows | where Function == "search_slot" | where SinkCall == "eval"')
    assert field_flows
    assert slot_flows


def test_flow_operator(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    rows = query_db(
        db,
        'Sources | where Kind == "remote" | flow to (Sinks | where Kind == "code") | where Function == "search"',
    )
    assert rows
    named = query_db(db, 'flow from Sources to Sinks | where Function == "search_field"')
    assert named


def test_branches_and_guards(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    branches = query_db(db, 'Branches | where Function == "guarded_eval" | where Kind == "if"')
    guards = query_db(db, 'Guards | where Function == "guarded_eval"')
    assert branches
    assert guards
    unguarded = query_db(
        db,
        'Sinks | where Kind == "code" | join kind=leftanti (Guards) on FunctionId | where Function == "search"',
    )
    guarded = query_db(
        db,
        'Sinks | where Kind == "code" | join kind=leftanti (Guards) on FunctionId | where Function == "guarded_eval"',
    )
    assert unguarded
    assert guarded == []


def test_new_flow_packs(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    findings = scan_db(db, "security")
    rule_ids = {item["RuleId"] for item in findings}
    assert "mustql/remote-to-path" in rule_ids
    assert "mustql/remote-to-html" in rule_ids
    assert "mustql/remote-to-ssrf" in rule_ids
    assert "mustql/remote-to-ssti" in rule_ids
    assert "mustql/remote-to-xxe" in rule_ids
    assert "mustql/remote-to-redirect" in rule_ids
    assert "mustql/insecure-crypto" in rule_ids
    assert "mustql/insecure-tls" in rule_ids
    assert "mustql/unguarded-code-sink" in rule_ids


def test_sarif_fingerprints_and_diff(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import request\n\ndef search():\n    q = request.args.get('q')\n    return eval(q)\n",
        encoding="utf-8",
    )
    (repo / "safe.py").write_text("def ping():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.email=mustql@example.com", "-c", "user.name=MustQL", "commit", "-m", "init"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    (repo / "safe.py").write_text("def ping():\n    return 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "safe.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.email=mustql@example.com", "-c", "user.name=MustQL", "commit", "-m", "safe"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    db = tmp_path / "mustql.db"
    extract_to_db(repo, db)
    all_findings = scan_db(db, "security")
    assert all_findings
    diff_findings = scan_db(db, "security", diff="HEAD~1")
    assert diff_findings == []
    sarif = to_sarif(all_findings, "0.9.0")
    prints = sarif["runs"][0]["results"][0]["partialFingerprints"]
    assert prints["mustqlFindingV1"]
    assert prints["primaryLocationLineHash"]


def test_cli_diff(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import request\n\ndef search():\n    q = request.args.get('q')\n    return eval(q)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.email=mustql@example.com", "-c", "user.name=MustQL", "commit", "-m", "init"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    db = repo / ".mustql" / "mustql.db"
    extract_to_db(repo, db)
    capsys.readouterr()
    code = main(["scan", "--path", str(repo), "--diff", "HEAD", "--format", "json"])
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out) == []


def test_query_flow_language_unit():
    tables = {
        "Sources": [
            {
                "File": "a.py",
                "Function": "search",
                "FunctionId": 1,
                "Kind": "remote",
                "Name": "q",
                "StartLine": 2,
            }
        ],
        "Sinks": [
            {
                "File": "a.py",
                "Function": "search",
                "FunctionId": 1,
                "Kind": "code",
                "Callee": "eval",
                "StartLine": 3,
                "Text": "eval(q)",
            }
        ],
        "Assignments": [
            {"FunctionId": 1, "Target": "q", "Value": "request.args.get('q')", "StartLine": 2}
        ],
        "Sanitizers": [],
        "Calls": [],
        "Arguments": [],
        "Parameters": [],
        "CallEdges": [],
    }
    rows = run_query("flow from Sources to Sinks", tables)
    assert rows
    assert rows[0]["SinkCall"] == "eval"
