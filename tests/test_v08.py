import json
from pathlib import Path

from mustql.cli import main
from mustql.engine import extract_to_db, query_db, scan_db, write_scan_baseline
from mustql.intel import update_intel
from mustql.lang import run_query
from mustql.packs import available_packs, load_pack


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "vulnerable"


def test_query_functions():
    tables = {
        "Calls": [
            {"File": "a.py", "Callee": "eval", "Function": "search"},
            {"File": "a.py", "Callee": "print", "Function": "search"},
        ]
    }
    rows = run_query(
        'fn Dangerous() { Calls | where Callee == "eval" }; Dangerous | project File, Callee',
        tables,
    )
    assert rows == [{"File": "a.py", "Callee": "eval"}]
    called = run_query(
        'fn Dangerous() = Calls | where Callee == "eval"; Dangerous() | take 1',
        tables,
    )
    assert called[0]["Callee"] == "eval"


def test_repo_pack(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    names = available_packs(SAMPLE)
    assert "security" in names
    assert "local" in names
    queries = load_pack("local", root=SAMPLE)
    assert any(query.id == "local/remote-eval" for query in queries)
    findings = scan_db(db, "local")
    assert any(item["RuleId"] == "local/remote-eval" for item in findings)


def test_baseline_and_suppressions(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "from flask import request\n\ndef search():\n    q = request.args.get('q')\n    return eval(q)\n",
        encoding="utf-8",
    )
    db = tmp_path / "mustql.db"
    extract_to_db(repo, db)
    first = scan_db(db, "security")
    assert first
    write_scan_baseline(db, "security", repo / ".mustql" / "baseline.json")
    assert scan_db(db, "security", baseline=True) == []

    (repo / "app.py").write_text(
        "from flask import request\n\ndef search():\n    q = request.args.get('q')\n    return eval(q)  # mustql:ignore\n",
        encoding="utf-8",
    )
    extract_to_db(repo, db)
    ignored = scan_db(db, "security")
    assert all(item["RuleId"] != "mustql/remote-to-eval" for item in ignored)

    extract_to_db(repo, db)
    (repo / ".mustql").mkdir(exist_ok=True)
    (repo / ".mustql" / "suppressions.json").write_text(
        json.dumps({"suppressions": [{"rule": "mustql/dangerous-eval", "file": "app.py"}]}),
        encoding="utf-8",
    )
    suppressed = scan_db(db, "security")
    assert all(item["RuleId"] != "mustql/dangerous-eval" for item in suppressed)


def test_api_reachability(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    update_intel(db, offline=True, intel_file=SAMPLE / "mustql-intel.json")
    threats = query_db(db, "Threats | project ThreatId, Package, Reachable, ApiReachable, ApiEvidence")
    yaml_threat = next(row for row in threats if row["ThreatId"] == "CVE-2020-14343")
    lodash_threat = next(row for row in threats if row["Package"] == "lodash")
    assert yaml_threat["ApiReachable"] in {True, 1, "true"}
    assert "yaml.load" in str(yaml_threat["ApiEvidence"])
    assert lodash_threat["ApiReachable"] in {False, 0, "false", None, ""}


def test_cli_baseline_and_local_pack(tmp_path, capsys):
    db = tmp_path / "mustql.db"
    assert main(["extract", str(SAMPLE), "--db", str(db)]) == 0
    baseline = tmp_path / "baseline.json"
    assert main(["baseline", "write", "--db", str(db), "--baseline-file", str(baseline)]) == 0
    capsys.readouterr()
    code = main(["scan", "--db", str(db), "--baseline", "--baseline-file", str(baseline), "--format", "json"])
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out.strip() == "[]"
    local = main(["scan", "--db", str(db), "--pack", "local", "--format", "json"])
    captured = capsys.readouterr()
    assert local == 1
    assert "local/remote-eval" in captured.out
