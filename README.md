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
mustql scan --format cef --out findings.cef
mustql scan --send webhook --url https://siem.example/ingest
mustql scan --send crowdstrike
```

On Windows PowerShell, keep the query in single quotes:

```powershell
mustql query 'Calls | where Callee == "eval" | project File, Function, StartLine'
```

## What version 0.6 does

- Extracts Python, JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, C, and C++ into tables such as `Files`, `Functions`, `Classes`, `Parameters`, `Calls`, `CallEdges`, `Literals`, `Flows`, `Dependencies`, and `Threats`
- Resolves import aliases onto `Calls.ResolvedCallee`
- Tracks helper, return, multi-hop, and cross-file source-to-sink flows
- Matches dependencies against CVEs and marks whether the package is imported or called
- Ships a security pack for injection, helper flows, secrets, path, HTML, and outbound-request sinks
- Emits table, JSON, CSV, SARIF, CEF, LEEF, OCSF, ECS, syslog, and HEC
- Sends findings to Splunk, Microsoft Sentinel, Elastic, QRadar, CrowdStrike Falcon Next-Gen SIEM, or any webhook/syslog collector
- Offers `mustql review` for an engine-backed summary, with optional AI that can draft a query

## Docs

- [Getting started](docs/getting-started.md)
- [Language](docs/language.md)
- [Schema](docs/schema.md)
- [CLI](docs/cli.md)
- [Packs](docs/packs.md)
- [SIEM integration](docs/siem.md)
- [Threat intelligence and CVEs](docs/intel.md)
- [Review](docs/review.md)
- [Architecture](docs/architecture.md)
- [Limits](docs/limits.md)

## License

MIT
