# MustQL

MustQL lets you query code as data with a readable pipeline language.

Extract a repository into language-agnostic tables, then hunt with queries that read top to bottom:

```mustql
Flows
| where SourceKind == "remote"
| where SinkCall in ("eval", "exec", "Function")
| where Sanitized == false
| project File, Function, Source, SinkCall, Path
```

The engine is AI-free. Extraction, queries, packs, and SARIF all run locally.

## Install

```bash
git clone https://github.com/rod-trent/MustQL.git
cd MustQL
python -m pip install -e .
```

## Quick start

```bash
mustql extract examples/vulnerable
mustql query "Calls | where Callee == \"eval\" | project File, Function, StartLine"
mustql scan --pack security
```

On Windows PowerShell, keep the query in single quotes:

```powershell
mustql query 'Calls | where Callee == "eval" | project File, Function, StartLine'
```

## What version 0.1 does

- Extracts Python, JavaScript, and TypeScript into tables: `Files`, `Functions`, `Calls`, `Imports`, `Assignments`, `Sources`, `Sinks`, `Sanitizers`, `Flows`
- Runs a KQL-inspired pipeline language
- Ships a security pack for remote-to-eval, command, and SQL flows
- Emits table, JSON, CSV, and SARIF

Flow tracking in 0.1 is intra-function. It follows assignments inside one function. It does not yet trace across function or file boundaries.

## Docs

- [Getting started](docs/getting-started.md)
- [Language](docs/language.md)
- [Schema](docs/schema.md)
- [CLI](docs/cli.md)
- [Packs](docs/packs.md)
- [Architecture](docs/architecture.md)
- [Limits](docs/limits.md)

## License

MIT
