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

The engine is AI-free. Extraction, queries, packs, SARIF, and SIEM export all run locally. Findings can go to Splunk, Microsoft Sentinel, Elastic, QRadar, CrowdStrike Falcon Next-Gen SIEM, or any webhook or syslog collector. An optional review layer can draft a query or commentary; findings still come from the engine.

## Install

```bash
python -m pip install mustql
```

Python 3.11 or later is required.

From a clone:

```bash
git clone https://github.com/rod-trent/MustQL.git
cd MustQL
python -m pip install -e .
```

## Quick start

```bash
mustql init
mustql scan --path examples/vulnerable
mustql hunt "show remote input that reaches eval" --path examples/vulnerable
mustql query "Calls | where Callee == \"eval\" | project File, Function, StartLine" --path examples/vulnerable
mustql scan --pack security --format html --out mustql-review.html
mustql intel update
mustql scan --intel
mustql review
mustql baseline write --path examples/vulnerable
mustql scan --path examples/vulnerable --baseline
mustql scan --path examples/vulnerable --diff origin/main
mustql scan --format cef --out findings.cef
mustql scan --send webhook --url https://siem.example/ingest
mustql scan --send crowdstrike
```

On Windows PowerShell, keep the query in single quotes:

```powershell
mustql query 'Calls | where Callee == "eval" | project File, Function, StartLine'
```

## What version 0.13 does

- Extracts Python, JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, C, C++, Rust, Kotlin, and Swift
- Parses GitHub Actions workflows, Dockerfiles, shell scripts, Terraform, Kubernetes, Helm, CloudFormation, Bicep, and Ansible
- Records workflow expressions, Docker build stages, simple shell expansion, and local Terraform module inputs
- Resolves assigned callees, `getattr` lookups, and request-like parameters
- Runs `scan`, `query`, `hunt`, and `review` without a separate extract step
- Accepts a plain hunt request and shows the engine rows
- Writes review notes and an HTML findings report with CWE and fix guidance
- Hunts unpinned actions, curl-to-shell, privileged containers, root users, public exposure, and framework-specific sinks
- Writes SARIF `codeFlows` from finding paths
- Scaffolds `mustql.yaml`, a local pack, and a GitHub workflow with `mustql init`
- Reads lockfiles including Poetry, Pipfile, uv, Yarn, pnpm, and Cargo
- Reuses unchanged files during extract and reparses only what changed
- Supports parameterized query functions such as `fn RemoteTo(kind)`
- Records HTTP `Routes` and hunts handlers that reach a sink with no modeled guard
- Tracks field-sensitive flows, query-time `flow`, branches, guards, and CVE reachability
- Supports CI SARIF, baselines, suppressions, and repo packs
- Emits table, JSON, CSV, SARIF, CEF, LEEF, OCSF, ECS, syslog, and HEC
- Sends findings to Splunk, Microsoft Sentinel, Elastic, QRadar, CrowdStrike Falcon Next-Gen SIEM, or any webhook or syslog collector

## Docs

Published documentation: [https://mustql-seven.vercel.app](https://mustql-seven.vercel.app)

The same pages are in this repository. Build the static site with `python scripts/build_docs.py`.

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
- [Release](docs/release.md)

## License

MIT
