# Threat intelligence and CVEs

MustQL can identify known threats in a repository by matching declared dependencies and imports against CVE advisories and local threat intelligence. This covers older published CVEs and newly published ones.

The engine stays AI-free. CVE matching uses public OSV records and any local intel file you provide.

## What gets checked

1. **Dependencies.** MustQL reads Python, npm, Go, Maven, Gradle, NuGet, RubyGems, and Composer manifests and lockfiles.
2. **OSV.** Each package and version is queried against [OSV.dev](https://osv.dev), which aggregates CVE, GHSA, and ecosystem advisories.
3. **Local intel.** A JSON file can add advisories, blocked packages, and import indicators. This is the offline and air-gapped path.
4. **CWE mapping.** Code findings from the security pack are tagged with CWE IDs such as `CWE-78` and `CWE-89`.

Exact versions from lockfiles match best. Version ranges such as `^4.17.15` are reduced to a concrete version when possible.

## Commands

Extract first so `Dependencies` is populated:

```bash
mustql extract path/to/repo
mustql intel update --path path/to/repo
mustql query "Threats | project ThreatId, Package, Version, Severity, Reachable, ApiReachable, Evidence, ApiEvidence, Summary" --path path/to/repo
mustql scan --path path/to/repo --intel
```

`intel update` writes matches into the `Threats` table and caches OSV records in `.mustql/intel-cache.json`. The next update reports newly seen threat IDs, including advisories published after the previous refresh.

Offline or air-gapped:

```bash
mustql intel update --path path/to/repo --offline --intel-file mustql-intel.json
mustql scan --path path/to/repo --intel --offline --intel-file mustql-intel.json
```

`--offline` uses the local intel file and any cached OSV records. It does not call the network.

## Local intel file

MustQL looks for `.mustql/intel.json` or `mustql-intel.json` in the repository root. You can also pass `--intel-file`.

```json
{
  "advisories": [
    {
      "id": "CVE-2020-14343",
      "aliases": ["GHSA-8q59-q68h-6hv4"],
      "ecosystem": "PyPI",
      "package": "PyYAML",
      "versions": ["5.3.1"],
      "severity": "critical",
      "summary": "PyYAML 5.3.1 allows arbitrary code execution through unsafe loading.",
      "cwe": ["CWE-502"],
      "published": "2020-07-21T00:00:00Z"
    }
  ],
  "packages": [
    {
      "id": "intel/blocked-pkg",
      "ecosystem": "npm",
      "name": "blocked-pkg",
      "reason": "Package is listed in local threat intelligence."
    }
  ],
  "indicators": [
    {
      "id": "intel/suspicious-import",
      "kind": "import",
      "value": "suspiciousmod",
      "summary": "Import matched a threat indicator."
    }
  ]
}
```

If `versions` is omitted, any version of that package matches.

## Hunt the matches

```mustql
Threats
| where Kind == "cve"
| project ThreatId, Package, Version, Severity, Reachable, Evidence, Published, Summary
```

```mustql
Threats
| where Kind in ("malicious-package", "indicator")
| project ThreatId, Package, File, Summary
```

## Sample

The vulnerable sample pins packages with public CVEs and includes `mustql-intel.json`:

```bash
mustql extract examples/vulnerable
mustql intel update --path examples/vulnerable --offline
mustql scan --path examples/vulnerable --intel --offline
```

You should see code findings plus CVE matches for the pinned packages.

## SIEM fields

Intel findings keep the same export path as code findings. Normalized events include `cve` and `cwe`. CEF uses `cs4`/`cs5`, ECS uses `vulnerability.id` and `vulnerability.classification`, and OCSF includes a `vulnerabilities` object.

## Limits

- Matching is based on declared package name and version.
- `Reachable` is true when MustQL sees a matching import or call.
- `ApiReachable` is true when a known vulnerable API for that advisory is called, such as `yaml.load` for CVE-2020-14343. That is still name-based evidence.
- Unpinned ranges are best-effort.
- OSV coverage depends on the public advisory databases.
- Import indicators are name matches.
- Re-run `mustql extract` after upgrading from MustQL 0.2 so the database includes `Dependencies` and `Threats`.
