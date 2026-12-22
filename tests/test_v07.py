from pathlib import Path

from mustql.deps import collect_dependencies
from mustql.engine import extract_to_db, query_db
from mustql.lang import run_query


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "vulnerable"


def test_polyglot_manifests(tmp_path):
    (tmp_path / "go.mod").write_text(
        "module example.com/demo\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.6.3\n",
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>org.apache.logging.log4j</groupId>"
        "<artifactId>log4j-core</artifactId>"
        "<version>2.14.1</version>"
        "</dependency></dependencies></project>",
        encoding="utf-8",
    )
    (tmp_path / "Demo.csproj").write_text(
        '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" />'
        "</ItemGroup></Project>",
        encoding="utf-8",
    )
    (tmp_path / "Gemfile.lock").write_text(
        "GEM\n  specs:\n    rack (2.0.6)\n",
        encoding="utf-8",
    )
    (tmp_path / "composer.lock").write_text(
        '{"packages":[{"name":"twig/twig","version":"v1.42.0"}],"packages-dev":[]}',
        encoding="utf-8",
    )
    rows = collect_dependencies(tmp_path)
    names = {(row["Ecosystem"], row["Name"], row["Version"]) for row in rows}
    assert ("Go", "github.com/gin-gonic/gin", "1.6.3") in names
    assert ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1") in names
    assert ("NuGet", "Newtonsoft.Json", "12.0.1") in names
    assert ("RubyGems", "rack", "2.0.6") in names
    assert ("Packagist", "twig/twig", "v1.42.0") in names


def test_argument_aware_flows(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    args = query_db(db, 'Arguments | where Function == "search_wrong_arg" | project Callee, Index, Value')
    assert any(row["Index"] == 1 and row["Value"] == "q" for row in args)
    wrong = query_db(db, 'Flows | where Function == "search_wrong_arg"')
    right = query_db(db, 'Flows | where Function == "search_right_arg"')
    assert wrong == []
    assert right


def test_import_aware_call_resolution(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    edges = query_db(
        db,
        'CallEdges | where Caller == "search_cross_file" | project Callee, CalleeFile, Match',
    )
    match = next(row for row in edges if row["Callee"] == "sink_eval")
    assert match["CalleeFile"] == "helpers.py"
    assert match["Match"] == "import"


def test_repo_models(tmp_path):
    (tmp_path / "app.py").write_text(
        "def handle():\n    q = read_user_value()\n    return run_user_code(q)\n",
        encoding="utf-8",
    )
    (tmp_path / "mustql.yaml").write_text(
        "sources:\n  read_user_value: remote\nsinks:\n  run_user_code: code\n",
        encoding="utf-8",
    )
    db = tmp_path / "mustql.db"
    extract_to_db(tmp_path, db)
    sinks = query_db(db, 'Sinks | where Callee == "run_user_code"')
    flows = query_db(db, 'Flows | where SinkCall == "run_user_code"')
    assert sinks
    assert flows


def test_graph_walk(tmp_path):
    db = tmp_path / "mustql.db"
    extract_to_db(SAMPLE, db)
    rows = query_db(
        db,
        'Functions | where Name == "search_deep" | graph Caller to Callee depth 4',
    )
    ends = {row["End"] for row in rows}
    assert "hop1" in ends
    assert "hop2" in ends
    local = run_query(
        "CallEdges | where Caller == \"search_deep\" | graph Caller to Callee",
        {
            "CallEdges": [
                {"Caller": "search_deep", "Callee": "hop1"},
                {"Caller": "hop1", "Callee": "hop2"},
            ]
        },
    )
    assert any(row["Path"] == "search_deep -> hop1 -> hop2" for row in local)
