# Architecture

MustQL has these layers.

1. **Extract.** tree-sitter parsers walk Python, JavaScript, TypeScript, Go, and Java and emit shared tables. Manifests become `Dependencies`. Call edges and helper flows are resolved after the walk.
2. **Store.** Tables are written to a local SQLite database.
3. **Query.** The MustQL pipeline language filters, joins, and summarizes those tables.
4. **Packs.** Saved queries produce findings and SARIF.
5. **Threat intelligence.** Dependencies and imports are matched to OSV CVEs and local intel, then stored as `Threats`.
6. **SIEM export.** Findings are normalized and sent as JSON, CEF, LEEF, OCSF, ECS, syslog, HEC, or a webhook.

```text
source repo
  -> extract tables
  -> local SQLite database
  -> MustQL query or pack
  -> CVE and threat-intelligence matches
  -> table / JSON / CSV / SARIF / CEF / LEEF / OCSF
  -> Splunk, Sentinel, Elastic, QRadar, CrowdStrike Falcon Next-Gen SIEM, or any syslog/webhook collector
```

## Why tables

CodeQL stores a program as a database and queries it with QL. MustQL keeps that model and uses a pipeline language that reads like a hunt:

```mustql
Sources
| where Kind == "remote"
| join kind=inner (Sinks | where Kind == "code") on FunctionId
```

Language adapters map each syntax onto the same columns. A query written against `Calls` or `Flows` does not need a Python-specific or JavaScript-specific dialect.

## Flow tracking

The current engine tracks taint inside one function, then adds one helper hop:

1. A modeled source marks a value.
2. Assignments carry that mark forward.
3. A modeled sanitizer marks the value as sanitized.
4. A modeled sink with a tainted argument emits a `Flows` row.
5. If a tainted argument is passed to another function whose parameter reaches a sink, MustQL emits a cross-function `Flows` row.

This is enough to hunt the sample app, helper wrappers, and many local bugs. It is not a whole-program dataflow engine.

## AI

The core does not call a model. A later optional layer can inspect schema, write a MustQL query, run it, and draft a review from the returned rows. Findings still have to come from the engine.
