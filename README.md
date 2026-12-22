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

The engine is AI-free. Extraction, queries, packs, SARIF, and SIEM export all run locally. An optional review layer can draft a query or commentary; findings still come from the engine.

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
mustql intel update
mustql scan --intel
mustql review
mustql baseline write --path examples/vulnerable
mustql scan --path examples/vulnerable --baseline
mustql scan --format cef --out findings.cef
mustql scan --send webhook --url https://siem.example/ingest
mustql scan --send crowdstrike
```

On Windows PowerShell, keep the query in single quotes:

```powershell
mustql query 'Calls | where Callee == "eval" | project File, Function, StartLine'
```

## What version 0.8 does

- Extracts Python, JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, C, and C++ into shared tables
- Reads Python, npm, Go, Maven, Gradle, NuGet, RubyGems, and Composer manifests
- Tracks argument-aware flows, resolves imported callees, and walks the call graph
- Loads repo models from `mustql.yaml` and repo packs from `.mustql/packs` or `mustql-packs`
- Supports `fn` query functions, baselines, suppressions, and `mustql:ignore` comments
- Matches CVEs and marks package reachability plus known vulnerable API calls
- Ships a GitHub Action that uploads SARIF to code scanning
- Emits SARIF and SIEM formats, including CrowdStrike Falcon Next-Gen SIEM
- Offers `mustql review` for an engine-backed summary, with optional AI that can draft a query

## Docs

- [Getting started](docs/getting-started.md)
- [Language](docs/language.md)
- [Schema](docs/schema.md)
- [CLI](docs/cli.md)
- [Packs](docs/packs.md)
- [Baselines and suppressions](docs/baseline.md)
- [CI and GitHub code scanning](docs/ci.md)
- [SIEM integration](docs/siem.md)
- [Threat intelligence and CVEs](docs/intel.md)
- [Review](docs/review.md)
- [Architecture](docs/architecture.md)
- [Limits](docs/limits.md)

## License

MIT
