# Architecture

MustQL has these layers.

1. **Extract.** tree-sitter parsers walk Python, JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, C, C++, Rust, Kotlin, and Swift and emit shared tables, including `Accesses`, `Branches`, `Guards`, and `Routes`. GitHub Actions workflows are parsed as YAML. Dockerfiles are parsed as instructions and stages. Shell scripts are parsed as commands with simple local expansion. Terraform is parsed into blocks and attributes, then locals, defaults, and local module inputs are interpolated. Kubernetes, Helm, CloudFormation, Bicep, and Ansible are extracted into `Iac`. Assigned callees and `getattr` lookups are resolved before flows are built. Unchanged files are reused from the extract cache. Manifests and lockfiles become `Dependencies`. Repo models, import aliases, argument rows, call edges, and program flows are resolved after the walk.
2. **Store.** Tables are written to a local SQLite database.
3. **Query.** The MustQL pipeline language filters, joins, and summarizes those tables.
4. **Packs.** Built-in and repo packs produce findings and SARIF, including `codeFlows` when a finding has a path. Baselines and suppressions can hide known findings.
5. **Threat intelligence.** Dependencies and imports are matched to OSV CVEs and local intel, then stored as `Threats` with reachability.
6. **SIEM export.** Findings are normalized and sent as JSON, CEF, LEEF, OCSF, ECS, syslog, HEC, or a webhook.
7. **Review.** `mustql review` summarizes engine findings. Optional AI can draft a query; the engine still produces the rows.

```text
source repo
  -> extract tables
  -> resolve aliases and program flows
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

The engine tracks taint inside one function, then walks the call graph:

1. A modeled source marks a value.
2. Assignments carry that mark forward, including field and index writes.
3. A modeled sanitizer marks the value as sanitized.
4. A modeled sink with a tainted argument emits a `Flows` row.
5. Import aliases rewrite call names so `run_code` can resolve to `eval`.
6. Call edges prefer the imported file, then the same file.
7. Helper hops use the tainted argument index, then returned sources, returned parameters, and cross-file calls emit further `Flows` rows.

This is a bounded program-flow pass. It is enough to hunt wrappers, short helper chains, and many local bugs. Queries can also run `flow` to match sources and sinks at query time.

## AI

The core does not call a model. `mustql review --ai` can inspect schema, write a MustQL query, run it, and draft commentary from the returned rows. Findings still have to come from the engine.
