# CLI

```text
mustql init [path]
mustql extract [path] [--db PATH] [--full]
mustql query [TEXT] [--file FILE] [--path PATH] [--db PATH] [--format table|json|csv] [--no-extract]
mustql hunt TEXT [--path PATH] [--db PATH] [--format table|json|csv] [--no-extract]
mustql scan [--pack NAME] [--path PATH] [--db PATH] [--format FORMAT] [--out FILE] [--send DEST] [--url URL] [--intel] [--offline] [--intel-file FILE] [--baseline] [--baseline-file FILE] [--suppressions FILE] [--diff REF] [--no-extract]
mustql baseline write [--pack NAME] [--path PATH] [--db PATH] [--baseline-file FILE]
mustql intel update [--path PATH] [--db PATH] [--offline] [--intel-file FILE]
mustql intel status [--path PATH] [--db PATH]
mustql review [--pack NAME] [--path PATH] [--db PATH] [--prompt TEXT] [--ai] [--intel] [--offline] [--intel-file FILE] [--format text|notes|html|json] [--out FILE] [--no-extract]
mustql send --input FILE --to DEST [--format FORMAT] [--out FILE] [--url URL]
mustql tables
mustql schema [table]
mustql packs [name]
mustql siems
mustql status [--path PATH] [--db PATH]
```

## init

Write a starter `mustql.yaml`, a local pack, and a GitHub workflow. Existing files are left in place.

## extract

Parse a file or directory and write a SQLite database.

Default database: `<path>/.mustql/mustql.db`

Extract hashes each source file and reuses unchanged rows from `.mustql/extract-cache.json`. Pass `--full` to reparse every file.

## query

Run one MustQL query. MustQL extracts the repository first unless `--no-extract` is set. Pass the query text, or `--file` to read a `.mql` file.

## hunt

Turn a plain request into a MustQL query, run it, and print the engine rows. If the text is already a MustQL query, `hunt` runs it as written.

```bash
mustql hunt "show remote input that reaches eval"
mustql hunt "find privileged kubernetes pods"
```

## scan

Run every query in a pack. Default pack: `security`. MustQL extracts the repository first unless `--no-extract` is set.

Formats: `table`, `notes`, `html`, `json`, `ndjson`, `csv`, `sarif`, `cef`, `leef`, `ocsf`, `ecs`, `syslog`, `hec`.

`--out` writes the formatted findings to a file. `--send` delivers normalized events to a SIEM destination. `--intel` also matches dependencies and imports against CVEs and threat intelligence. `--offline` skips the network and uses cache plus local intel. `--baseline` hides findings already stored in the baseline. `--diff REF` keeps findings in files changed against that git ref. `--pack local` runs repo packs.

## baseline

`baseline write` stores the current scan findings in `.mustql/baseline.json`. See [Baselines and suppressions](baseline.md).

## review

Summarize engine findings. `--prompt` without `--ai` runs a MustQL query. `--ai` lets an optional model draft a query and commentary. Findings still come from the engine. See [Review](review.md).

## intel

`intel update` refreshes the `Threats` table from OSV and local intelligence. `intel status` prints the stored matches. See [Threat intelligence and CVEs](intel.md).

Exit codes:

- `0` no findings
- `1` one or more findings
- `2` query, pack, database, or send error

## send

Send a JSON or NDJSON findings file to `file`, `webhook`, `syslog`, `splunk`, `elastic`, `sentinel`, `qradar`, or `crowdstrike`.

## siems

List supported SIEM formats and destinations. See [SIEM integration](siem.md).

## tables and schema

List tables and columns. These commands do not need a database.

## packs

List packs, or list queries in one pack. `--path` includes repo packs.

## status

Print database metadata and row counts.
