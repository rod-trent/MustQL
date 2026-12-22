# Limits

MustQL 0.6 is a working code-query engine. It is broader than the first hunter, and it is still honest about what the extractor can see.

## Extraction

- No build step. Incomplete or invalid files are parsed best-effort.
- Python, JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, C, and C++ are extracted.
- tree-sitter sees syntax. Import aliases are resolved by name. Types and dynamic calls are still best-effort.
- Call edges resolve by function name, preferring the same file.

## Flows

- Intra-function taint follows assignments inside one function.
- Cross-function flows cover helper hops, returned sources, returned parameters, and cross-file calls when names resolve.
- The program-flow pass repeats for a bounded number of hops.
- Source, sink, and sanitizer models are name-based.
- A sanitized flow is marked `Sanitized == true`. Packs currently keep unsanitized flows.

## Language

- The query language is a KQL-inspired pipeline language with `let`, functions, `union`, `search`, and several join kinds.
- It is a readable hunt language with a focused operator set.

## Threat intelligence

- CVE matching uses declared package names and versions.
- `Threats.Reachable` is true when MustQL sees a matching import or call for that package.
- Reachability is name-based. It does not prove the vulnerable function in the advisory is the one that ran.
- Version ranges are reduced best-effort when a lockfile is missing.
- Local indicators match import names.

## Review

- `mustql review` reports engine findings.
- Optional AI can draft a query or commentary. It does not create findings.

## What this means for review

Use MustQL to hunt and to explain a path. Confirm high-severity findings in the source. Treat a clean scan as evidence for the models and languages this version understands.
