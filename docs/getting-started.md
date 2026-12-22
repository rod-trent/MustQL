# Getting started

MustQL has three steps: extract, query, scan.

## 1. Install

```bash
python -m pip install -e .
```

Python 3.11 or later is required.

## 2. Extract

```bash
mustql extract path/to/repo
```

This writes `path/to/repo/.mustql/mustql.db`. Extraction uses tree-sitter, so the target project does not need to compile.

Supported suffixes: `.py`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`.

## 3. Query

```bash
mustql query 'Calls | where Callee == "eval" | project File, Function, StartLine'
```

Start with a table name. Add operators with `|`.

## 4. Scan

```bash
mustql scan --pack security
mustql scan --pack security --format sarif
mustql scan --format ndjson --out findings.ndjson
```

See [SIEM integration](siem.md) to send those findings to Splunk, Sentinel, Elastic, QRadar, or any webhook collector.

`scan` exits with code `1` when it finds rows, so CI can fail the build.

## Sample

The repository includes a small vulnerable sample:

```bash
mustql extract examples/vulnerable
mustql query 'Flows | where SourceKind == "remote" | project File, Function, Path'
```

You should see flows from request data to `eval`, `os.system`, `cursor.execute`, and JavaScript `eval` / `exec`.
