# Limits

MustQL 0.13 is a working code-query engine. It is broader than the first hunter, and it is still honest about what the extractor can see.

## Extraction

- No build step. Incomplete or invalid files are parsed best-effort.
- Python, JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, C, C++, Rust, Kotlin, and Swift are extracted.
- GitHub Actions workflows are parsed as YAML. Job names, step names, `uses`, and `run` are recorded. `${{ }}` expressions are kept as written. MustQL does not interpolate secrets or runtime context.
- Dockerfiles are parsed as instructions, including continued lines and named or numbered build stages. MustQL does not run a build or expand `ARG` values from the environment.
- Shell scripts are split into commands, including continued lines. Simple local assignments such as `FETCH=curl` are expanded in later commands. MustQL does not execute the script or expand command substitution.
- Terraform is parsed into blocks and attributes. Locals, variable defaults, and local module inputs are interpolated after extract. Remote modules are recorded by source and are not downloaded.
- Kubernetes, Helm, CloudFormation, Bicep, and Ansible are extracted into `Iac`. MustQL records the values it sees. It does not render Helm charts or evaluate CloudFormation conditions.
- Extract hashes each file and reuses unchanged rows, then rebuilds aliases, call edges, flows, and Terraform interpolation.
- tree-sitter sees syntax. Import aliases are resolved by name. Assigned callees, `getattr` lookups, and request-like parameter names are resolved. Full type inference is still best-effort.
- Call edges prefer an imported file, then the same file, then a same-language name match.

## Flows

- Intra-function taint follows assignments inside one function, including field and index writes such as `obj.cmd` and `args[0]`.
- Cross-function flows use call arguments and parameter indexes.
- The `flow` operator matches sources to sinks at query time with the same name-based taint.
- Helper hops, returned sources, returned parameters, and cross-file calls are included when names resolve.
- The program-flow pass repeats for a bounded number of hops.
- Source, sink, and sanitizer models are name-based. A repository can add names in `mustql.yaml`.
- A sanitized flow is marked `Sanitized == true`. Packs currently keep unsanitized flows.

## Language

- The query language is a KQL-inspired pipeline language with `let`, `fn`, parameterized functions, `union`, `search`, `graph`, `flow`, and several join kinds.
- `union` fills missing columns with empty values so mixed tables can be projected together.
- `graph` walks `CallEdges`. It is a bounded reachability walk.
- `Branches` and `Guards` record control flow and modeled auth checks. Guard matching is name-based.

## Threat intelligence

- CVE matching uses declared package names and versions from the supported manifests.
- `Threats.Reachable` is true when MustQL sees a matching import or call for that package.
- `Threats.ApiReachable` is true when a catalogued vulnerable API for that advisory is called.
- Reachability is name-based. It does not prove the vulnerable function in the advisory is the one that ran.
- Lockfiles pin versions when present, including Poetry, Pipfile, uv, Yarn, pnpm, and Cargo.
- Version ranges are reduced best-effort when a lockfile is missing.
- Local indicators match import names.

## Review

- `mustql review` reports engine findings.
- Optional AI can draft a query or commentary. It does not create findings.

## What this means for review

Use MustQL to hunt and to explain a path. Confirm high-severity findings in the source. Treat a clean scan as evidence for the models and languages this version understands.
