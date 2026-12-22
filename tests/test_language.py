from mustql.lang import MustQLError, run_query


TABLES = {
    "Calls": [
        {"File": "a.py", "Callee": "eval", "StartLine": 4, "Function": "search"},
        {"File": "a.py", "Callee": "print", "StartLine": 8, "Function": "search"},
        {"File": "b.js", "Callee": "eval", "StartLine": 2, "Function": "handle"},
    ],
    "Flows": [
        {
            "File": "a.py",
            "Function": "search",
            "SourceKind": "remote",
            "SinkCall": "eval",
            "Sanitized": False,
            "FunctionId": 1,
        }
    ],
    "Sources": [
        {"File": "a.py", "FunctionId": 1, "Kind": "remote", "Name": "request.args.get"}
    ],
}


def test_where_project_sort():
    rows = run_query(
        'Calls | where Callee == "eval" | project File, StartLine | sort by File asc',
        TABLES,
    )
    assert rows == [
        {"File": "a.py", "StartLine": 4},
        {"File": "b.js", "StartLine": 2},
    ]


def test_in_and_take():
    rows = run_query('Calls | where Callee in ("eval", "exec") | take 1', TABLES)
    assert len(rows) == 1
    assert rows[0]["Callee"] == "eval"


def test_summarize():
    rows = run_query("Calls | summarize Count = count() by Callee | sort by Count desc", TABLES)
    assert rows[0]["Callee"] == "eval"
    assert rows[0]["Count"] == 2


def test_join():
    rows = run_query(
        'Flows | join kind=inner (Sources | where Kind == "remote") on FunctionId',
        TABLES,
    )
    assert len(rows) == 1
    assert rows[0]["Name"] == "request.args.get"


def test_let_functions_and_union():
    rows = run_query(
        'let Dangerous = Calls | where Callee == "eval"; Dangerous | extend Name = toupper(Callee) | project File, Name',
        TABLES,
    )
    assert rows[0]["Name"] == "EVAL"
    unioned = run_query("union Calls, Sources | count", TABLES)
    assert unioned == [{"Count": 4}]


def test_search_top_and_project_away():
    rows = run_query('search "eval" | top 2 by StartLine desc', TABLES)
    assert len(rows) == 2
    trimmed = run_query("Calls | project-away Function | take 1", TABLES)
    assert "Function" not in trimmed[0]
    assert "Callee" in trimmed[0]


def test_unknown_table():
    try:
        run_query("Widgets | take 1", TABLES)
    except MustQLError as exc:
        assert "Unknown table" in str(exc)
    else:
        raise AssertionError("expected MustQLError")
