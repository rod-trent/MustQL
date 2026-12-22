import json
from pathlib import Path

from mustql.cli import main
from mustql.deps import collect_dependencies
from mustql.engine import extract_to_db, query_db, scan_db
from mustql.intel import enrich_finding, match_local_intel, update_intel
from mustql.siem import normalize_findings, to_ecs


INTEL = {
    "advisories": [
        {
            "id": "CVE-2020-14343",
            "aliases": ["GHSA-8q59-q68h-6hv4"],
            "ecosystem": "PyPI",
            "package": "PyYAML",
            "versions": ["5.3.1"],
            "severity": "critical",
            "summary": "Unsafe YAML load.",
            "cwe": ["CWE-502"],
            "published": "2020-07-21T00:00:00Z",
        },
        {
            "id": "CVE-2099-0001",
            "aliases": [],
            "ecosystem": "npm",
            "package": "lodash",
            "versions": ["4.17.15"],
            "severity": "high",
            "summary": "Newly published sample advisory.",
            "cwe": ["CWE-1321"],
            "published": "2099-01-01T00:00:00Z",
        },
    ],
    "packages": [
        {
            "id": "intel/blocked-pkg",
            "ecosystem": "npm",
            "name": "blocked-pkg",
            "reason": "Package is listed in local threat intelligence.",
            "severity": "critical",
        }
    ],
    "indicators": [
        {
            "id": "intel/suspicious-import",
            "kind": "import",
            "value": "suspiciousmod",
            "summary": "Import matched a threat indicator.",
            "severity": "high",
        }
    ],
}


def _write_repo(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text(
        "import suspiciousmod\nimport yaml\nfrom flask import request\n\ndef search():\n    q = request.args.get('q')\n    return eval(q)\n",
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("PyYAML==5.3.1\nflask==2.0.0\n", encoding="utf-8")
    (root / "package.json").write_text(
        json.dumps({"dependencies": {"lodash": "4.17.15", "blocked-pkg": "1.0.0"}}),
        encoding="utf-8",
    )
    intel_path = root / "mustql-intel.json"
    intel_path.write_text(json.dumps(INTEL), encoding="utf-8")
    return intel_path


def test_collect_dependencies(tmp_path):
    _write_repo(tmp_path)
    rows = collect_dependencies(tmp_path)
    names = {(row["Ecosystem"], row["Name"], row["Version"]) for row in rows}
    assert ("PyPI", "PyYAML", "5.3.1") in names
    assert ("npm", "lodash", "4.17.15") in names


def test_extract_dependencies_table(tmp_path):
    _write_repo(tmp_path)
    db = tmp_path / "mustql.db"
    extract_to_db(tmp_path, db)
    rows = query_db(db, 'Dependencies | where Name == "PyYAML" | project Name, Version, Ecosystem')
    assert rows == [{"Name": "PyYAML", "Version": "5.3.1", "Ecosystem": "PyPI"}]


def test_offline_intel_matches_old_and_new_cves(tmp_path):
    intel_path = _write_repo(tmp_path)
    db = tmp_path / "mustql.db"
    extract_to_db(tmp_path, db)
    summary = update_intel(db, offline=True, intel_file=intel_path)
    assert summary["threats"] >= 3
    threats = query_db(db, "Threats | project ThreatId, Package, Kind, Reachable, Evidence")
    ids = {row["ThreatId"] for row in threats}
    assert "CVE-2020-14343" in ids
    assert "CVE-2099-0001" in ids
    assert "intel/blocked-pkg" in ids
    assert "intel/suspicious-import" in ids
    yaml_threat = next(row for row in threats if row["ThreatId"] == "CVE-2020-14343")
    lodash_threat = next(row for row in threats if row["ThreatId"] == "CVE-2099-0001")
    assert yaml_threat["Reachable"] in {True, 1, "true"}
    assert lodash_threat["Reachable"] in {False, 0, "false", None, ""}


def test_scan_intel_emits_cve_findings(tmp_path):
    intel_path = _write_repo(tmp_path)
    db = tmp_path / "mustql.db"
    extract_to_db(tmp_path, db)
    findings = scan_db(db, "security", intel=True, offline=True, intel_file=intel_path)
    rule_ids = {item["RuleId"] for item in findings}
    assert "mustql/remote-to-eval" in rule_ids
    assert "CVE-2020-14343" in rule_ids
    eval_finding = next(item for item in findings if item["RuleId"] == "mustql/remote-to-eval")
    assert "CWE-95" in eval_finding["Cwe"]
    cve_finding = next(item for item in findings if item["RuleId"] == "CVE-2020-14343")
    assert cve_finding["Cve"] == "CVE-2020-14343"


def test_cli_scan_intel_offline(tmp_path, capsys):
    intel_path = _write_repo(tmp_path)
    db = tmp_path / "mustql.db"
    assert main(["extract", str(tmp_path), "--db", str(db)]) == 0
    code = main(
        [
            "scan",
            "--db",
            str(db),
            "--intel",
            "--offline",
            "--intel-file",
            str(intel_path),
            "--format",
            "json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "CVE-2020-14343" in captured.out
    assert "CVE-2099-0001" in captured.out


def test_cwe_enrichment_and_ecs():
    finding = enrich_finding(
        {
            "RuleId": "mustql/remote-to-sql",
            "RuleName": "Remote input reaches SQL",
            "Severity": "error",
            "Message": "Remote input flows to SQL.",
            "File": "app.py",
            "Line": 12,
            "Function": "lookup",
            "Path": "request.args.get -> name -> execute",
        }
    )
    assert finding["Cwe"] == "CWE-89"
    event = normalize_findings([finding], repo="demo")[0]
    ecs = to_ecs(event)
    assert event["cwe"] == "CWE-89"
    assert ecs["vulnerability"]["classification"] == "CWE-89"


def test_local_intel_version_filter():
    threats = match_local_intel(
        [{"Ecosystem": "PyPI", "Name": "PyYAML", "Version": "6.0.1", "File": "requirements.txt"}],
        [],
        INTEL,
    )
    assert threats == []
