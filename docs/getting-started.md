# Getting started

MustQL can scan a repository in one command. Extract is still available when you want to inspect the database first.

## 1. Install

```bash
python -m pip install mustql
```

Python 3.11 or later is required.

From a clone:

```bash
python -m pip install -e .
```

Scaffold a repository with:

```bash
mustql init
```

That writes `mustql.yaml`, a local pack under `.mustql/packs/local/`, and `.github/workflows/mustql.yml` when those files are missing. The starter workflow installs MustQL with `python -m pip install mustql`.

## 2. Scan

```bash
mustql scan --path path/to/repo
mustql hunt "show remote input that reaches eval" --path path/to/repo
mustql scan --path path/to/repo --format html --out mustql-review.html
```

`scan`, `query`, `hunt`, and `review` extract the repository when needed. `scan` exits with code `1` when it finds rows, so CI can fail the build.

## 3. Extract

```bash
mustql extract path/to/repo
```

This writes `path/to/repo/.mustql/mustql.db`. Extraction uses tree-sitter, so the target project does not need to compile.

Supported suffixes: `.py`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.go`, `.java`, `.cs`, `.rb`, `.php`, `.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hpp`, `.rs`, `.kt`, `.kts`, `.swift`, `.sh`, `.bash`, `.tf`, `.bicep`. Extract also reads `Dockerfile`, `Dockerfile.*`, `.github/workflows/*.yml`, Kubernetes and Helm YAML, CloudFormation, and Ansible playbooks.

## 4. Query

```bash
mustql query 'Calls | where Callee == "eval" | project File, Function, StartLine'
```

Start with a table name. Add operators with `|`.

## 5. Scan options

```bash
mustql scan --pack security
mustql scan --pack security --format sarif
mustql scan --format ndjson --out findings.ndjson
```

See [SIEM integration](siem.md) to send those findings to Splunk, Sentinel, Elastic, QRadar, CrowdStrike Falcon Next-Gen SIEM, or any webhook collector.

Match dependencies against CVEs and threat intelligence:

```bash
mustql intel update --offline
mustql scan --intel --offline
```

Omit `--offline` to query OSV for current advisories, including newly published CVEs. See [Threat intelligence and CVEs](intel.md).

`scan` exits with code `1` when it finds rows, so CI can fail the build.

## Sample

The repository includes a small vulnerable sample:

```bash
mustql extract examples/vulnerable
mustql query 'Flows | where SourceKind == "remote" | project File, Function, Path'
```

You should see flows from request data to `eval`, `os.system`, `cursor.execute`, and JavaScript `eval` / `exec`. You should also see helper, return, multi-hop, alias, argument-aware, field, index, and cross-file flows, plus C#, Ruby, PHP, C, and C++ call sites, a hardcoded sample key, and IaC rows from the sample workflow, Dockerfile, shell script, and Terraform.

```bash
mustql query 'Workflows | where Uses contains "checkout@main"'
mustql query 'Docker | where Instruction == "USER"'
mustql query 'Iac | where Value contains "public-read"'
```

Walk the sample call graph:

```bash
mustql query 'Functions | where Name == "search_deep" | graph Caller to Callee depth 4'
mustql query 'Sources | where Kind == "remote" | flow to (Sinks | where Kind == "code")'
```

A repository can add models in `mustql.yaml`:

```yaml
sources:
  read_user_value: remote
sinks:
  run_user_code: code
sanitizers:
  - scrub_user_value
guards:
  - require_login
```

The sample also pins packages with public CVEs, including `log4j-core` 2.14.1. Dependabot leaves those fixture pins in place.

```bash
mustql intel update --path examples/vulnerable --offline
mustql query "Threats | project ThreatId, Package, Version, Reachable, Evidence, Summary" --path examples/vulnerable
mustql review --path examples/vulnerable
mustql scan --path examples/vulnerable --pack local
```
