"""Scaffold MustQL files for a repository."""

from __future__ import annotations

from pathlib import Path

MODELS = """sources:
  read_user_value: remote
sinks:
  run_user_code: code
sanitizers:
  - scrub_user_value
guards:
  - require_login
"""

PACK = """// @id local/remote-eval
// @name Remote input reaches eval
// @severity error
// @description Remote input flows to eval.
fn RemoteEval() {
  Flows
  | where SinkCall == "eval"
  | where Sanitized == false
}
RemoteEval
| project File, Function, Path, StartLine, SinkLine
"""

WORKFLOW = """name: MustQL

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install MustQL
        run: python -m pip install "git+https://github.com/rod-trent/MustQL.git@v0.11.1"
      - name: Extract
        run: mustql extract .
      - name: Scan
        run: mustql scan --pack security --format sarif --out mustql.sarif
        continue-on-error: true
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mustql.sarif
          category: mustql
"""


def init_repo(root: Path) -> list[str]:
    root = root.resolve()
    written: list[str] = []
    written.extend(_write_if_missing(root / "mustql.yaml", MODELS))
    pack_dir = root / ".mustql" / "packs" / "local"
    pack_dir.mkdir(parents=True, exist_ok=True)
    written.extend(_write_if_missing(pack_dir / "remote-eval.mql", PACK))
    workflow_dir = root / ".github" / "workflows"
    workflow_dir.mkdir(parents=True, exist_ok=True)
    written.extend(_write_if_missing(workflow_dir / "mustql.yml", WORKFLOW))
    return written


def _write_if_missing(path: Path, text: str) -> list[str]:
    if path.exists():
        return []
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return [str(path)]
