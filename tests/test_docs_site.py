from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def test_docs_site_build(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "scripts" / "build_docs.py")], check=True, cwd=ROOT)
    site = ROOT / "site"
    home = (site / "index.html").read_text(encoding="utf-8")
    schema = (site / "schema.html").read_text(encoding="utf-8")
    language = (site / "language.html").read_text(encoding="utf-8")
    assert "Query code as data" in home
    assert "python -m pip install mustql" in home
    assert 'href="/getting-started.html"' in home
    assert "<table>" in schema
    assert "Flows" in schema
    assert "mustql" in language
    assert (site / "static" / "site.css").exists()
    assert (site / "404.html").exists()
