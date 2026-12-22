import json
from pathlib import Path

from mustql.cli import main
from mustql.engine import extract_to_db, query_db, scan_db
from mustql.init import init_repo
from mustql.output import to_sarif


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "vulnerable"


def test_iac_extract_and_packs(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    workflows = query_db(db, 'Workflows | where Uses contains "checkout@main"')
    docker = query_db(db, 'Docker | where Instruction == "USER"')
    shell = query_db(db, 'Shell | where Text contains "curl"')
    iac = query_db(db, 'Iac | where Value contains "public-read"')
    assert workflows
    assert docker
    assert shell
    assert iac
    mixed = query_db(
        db,
        'union (Docker | where Instruction == "NOPE"), (Shell | where Text contains "curl") | project File, StartLine, Value, Text',
    )
    assert mixed
    assert all("Value" in row for row in mixed)
    assert any(row.get("Text") for row in mixed)
    findings = scan_db(db, "security")
    rule_ids = {item["RuleId"] for item in findings}
    assert "mustql/unpinned-action" in rule_ids
    assert "mustql/curl-pipe-shell" in rule_ids
    assert "mustql/privileged-container" in rule_ids
    assert "mustql/docker-root-user" in rule_ids
    assert "mustql/public-exposure" in rule_ids


def test_sarif_code_flows(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    findings = [item for item in scan_db(db, "security") if item.get("Path")]
    assert findings
    sarif = to_sarif(findings, "0.11.0")
    flows = [item for item in sarif["runs"][0]["results"] if item.get("codeFlows")]
    assert flows
    steps = flows[0]["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(steps) >= 2


def test_init_writes_starter_files(tmp_path):
    written = init_repo(tmp_path)
    assert (tmp_path / "mustql.yaml").exists()
    assert (tmp_path / ".mustql" / "packs" / "local" / "remote-eval.mql").exists()
    workflow = (tmp_path / ".github" / "workflows" / "mustql.yml").read_text(encoding="utf-8")
    assert "git+https://github.com/rod-trent/MustQL.git@v0.11.0" in workflow
    assert written
    again = init_repo(tmp_path)
    assert again == []


def test_cli_init(tmp_path, capsys):
    code = main(["init", str(tmp_path)])
    captured = capsys.readouterr()
    assert code == 0
    assert "mustql.yaml" in captured.out
