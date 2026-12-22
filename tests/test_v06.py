from pathlib import Path

from mustql.cli import main
from mustql.engine import extract_to_db, query_db
from mustql.intel import update_intel
from mustql.review import review_db


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "vulnerable"


def test_new_languages_extract(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    files = {row["Path"]: row["Language"] for row in query_db(db, "Files | project Path, Language")}
    assert files["App.cs"] == "csharp"
    assert files["app.rb"] == "ruby"
    assert files["app.php"] == "php"
    assert files["app.c"] == "c"
    assert files["app.cpp"] == "cpp"
    ruby = query_db(db, 'Calls | where File == "app.rb" | project Callee')
    php = query_db(db, 'Calls | where File == "app.php" | project Callee')
    csharp = query_db(db, 'Calls | where File == "App.cs" | project Callee')
    c_calls = query_db(db, 'Calls | where File == "app.c" | project Callee')
    cpp = query_db(db, 'Calls | where File == "app.cpp" | project Callee')
    assert any(row["Callee"] == "eval" for row in ruby)
    assert any(row["Callee"] == "eval" for row in php)
    assert any("Process.Start" in row["Callee"] or row["Callee"].endswith("Start") for row in csharp)
    assert any(row["Callee"] == "system" for row in c_calls)
    assert any(row["Callee"] == "system" for row in cpp)
    params = query_db(db, 'Parameters | where File in ("app.c", "app.cpp", "App.cs", "app.php", "app.rb") | project File, Name')
    names = {(row["File"], row["Name"]) for row in params}
    assert ("app.c", "cmd") in names
    assert ("app.cpp", "cmd") in names
    assert ("App.cs", "unused") in names
    assert ("app.php", "$unused") in names or ("app.php", "unused") in names
    assert ("app.rb", "unused") in names


def test_alias_resolution_and_deep_flows(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    aliases = query_db(
        db,
        'Calls | where Function == "search_alias" | project Callee, ResolvedCallee',
    )
    assert any(
        row["Callee"] == "run_code" and str(row["ResolvedCallee"]).endswith("eval")
        for row in aliases
    )
    deep = query_db(db, 'Flows | where Function == "search_deep"')
    returned = query_db(db, 'Flows | where Function == "search_return"')
    crossed = query_db(db, 'Flows | where Function == "search_cross_file"')
    aliased = query_db(db, 'Flows | where Function == "search_alias"')
    assert deep
    assert returned
    assert crossed
    assert aliased


def test_cve_reachability(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    update_intel(db, offline=True, intel_file=SAMPLE / "mustql-intel.json")
    threats = query_db(db, "Threats | project ThreatId, Package, Reachable, Evidence")
    by_pkg = {row["Package"]: row for row in threats}
    assert by_pkg["PyYAML"]["Reachable"] in {True, 1, "true"}
    assert "yaml" in str(by_pkg["PyYAML"]["Evidence"]).lower()
    assert by_pkg["lodash"]["Reachable"] in {False, 0, "false", None, ""}


def test_review_uses_engine_findings(tmp_path, capsys):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    result = review_db(db)
    assert result["source"] == "engine"
    assert result["ai"] is False
    assert any(item["RuleId"] == "mustql/remote-to-eval" for item in result["findings"])
    code = main(["review", "--db", str(db)])
    captured = capsys.readouterr()
    assert code == 1
    assert "Findings come from MustQL" in captured.out
    query_result = review_db(db, prompt='Calls | where Callee == "eval" | take 3')
    assert query_result["source"] == "query"
    assert query_result["rows"]
