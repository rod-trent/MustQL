# Changelog

## 0.13.0

- Extract automatically for `scan`, `query`, `hunt`, `review`, `intel`, and `baseline`.
- Add `mustql hunt` for plain requests that become MustQL queries.
- Resolve assigned callees, `getattr` lookups, and request-like parameters.
- Extract Kubernetes, Helm, CloudFormation, Bicep, and Ansible into `Iac`.
- Add framework and platform rules to the security pack.
- Write findings as review notes and as an HTML report with CWE and fix guidance.

## 0.12.0

- Point install docs, PyPI metadata, and the documentation site at `python -m pip install mustql`.
- Publish the docs at `https://mustql-seven.vercel.app`.
- Parse GitHub Actions workflows as YAML, including job names, step names, and recorded expressions.
- Parse Dockerfiles as instructions with continued lines and build stages.
- Expand simple local shell assignments when recording commands.
- Parse Terraform blocks and attributes, and interpolate locals, variable defaults, and local module inputs.
- Pin the starter workflow and CI docs to current action versions.

## 0.11.2

- Install MustQL from PyPI with `python -m pip install mustql`.
- Write that same install line from `mustql init`.

## 0.11.1

- Prepare the first PyPI release of `mustql`.
- Publish from a GitHub Release through PyPI trusted publishing.
- Point the temporary git install and `mustql init` workflow at the `v0.11.1` tag until the package is on PyPI.
- Keep the README summary of supported SIEM destinations.
- Restore the vulnerable sample Maven pin and keep Dependabot from updating that fixture.

## 0.11.0

- Extract Python, JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, C, C++, Rust, Kotlin, and Swift.
- Extract GitHub Actions workflows, Dockerfiles, shell scripts, and Terraform.
- Hunt unpinned actions, curl-to-shell, privileged containers, root users, and public exposure.
- Write SARIF `codeFlows` from finding paths.
- Scaffold `mustql.yaml`, a local pack, and a GitHub workflow with `mustql init`.
- Read Poetry, Pipfile, uv, Yarn, pnpm, and Cargo lockfiles.
- Reuse unchanged files during extract.
- Support parameterized query functions, HTTP route hunts, field-sensitive flows, query-time `flow`, branches, guards, and CVE reachability.
- Support CI SARIF, baselines, suppressions, and repo packs.
- Export findings to Splunk, Microsoft Sentinel, Elastic, QRadar, CrowdStrike Falcon Next-Gen SIEM, or any webhook or syslog collector.
