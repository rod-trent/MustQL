from pathlib import Path

from mustql.cli import main


SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "vulnerable"


def test_cli_extract_query_scan(tmp_path, capsys):
    db = tmp_path / "mustql.db"
    assert main(["extract", str(SAMPLE), "--db", str(db)]) == 0
    assert main(["query", 'Calls | where Callee == "eval"', "--db", str(db), "--format", "json"]) == 0
    captured = capsys.readouterr()
    assert "eval" in captured.out
    code = main(["scan", "--db", str(db), "--format", "json"])
    captured = capsys.readouterr()
    assert "mustql/remote-to-eval" in captured.out
    assert code == 1
