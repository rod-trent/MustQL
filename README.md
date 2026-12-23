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
git clone https://github.com/rod-trent/MustQL.git
cd MustQL
python -m pip install -e .
```

Until the package is on PyPI:

```bash
python -m pip install "git+https://github.com/rod-trent/MustQL.git@v0.11.1"
```

The package name is `mustql`. After the 0.11.1 release is published to PyPI, install with `python -m pip install mustql`.

## Quick start

```bash
mustql init
mustql extract examples/vulnerable
mustql query "Calls | where Callee == \"eval\" | project File, Function, StartLine"
mustql scan --pack security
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

## What version 0.11 does

- Extracts Python, JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, C, C++, Rust, Kotlin, and Swift
- Extracts GitHub Actions workflows, Dockerfiles, shell scripts, and Terraform into `Workflows`, `Docker`, `Shell`, and `Iac`
- Hunts unpinned actions, curl-to-shell, privileged containers, root users, and public exposure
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

The same pages are published as a static site. Build them with `python scripts/build_docs.py`.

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
