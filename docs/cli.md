# CLI

```text
mustql extract [path] [--db PATH]
mustql query TEXT [--path PATH] [--db PATH] [--format table|json|csv]
mustql scan [--pack NAME] [--path PATH] [--db PATH] [--format table|json|sarif]
mustql tables
mustql schema [table]
mustql packs [name]
mustql status [--path PATH] [--db PATH]
```

## extract

Parse a file or directory and write a SQLite database.

Default database: `<path>/.mustql/mustql.db`

## query

Run one MustQL query. The database must already exist.

## scan

Run every query in a pack. Default pack: `security`.

Exit codes:

- `0` no findings
- `1` one or more findings
- `2` query, pack, or database error

## tables and schema

List tables and columns. These commands do not need a database.

## packs

List packs, or list queries in one pack.

## status

Print database metadata and row counts.
