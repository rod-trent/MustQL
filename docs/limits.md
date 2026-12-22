# Limits

MustQL 0.5 is a working code-query engine. It is broader than the first hunter, and it is still honest about what the extractor can see.

## Extraction

- No build step. Incomplete or invalid files are parsed best-effort.
- Python, JavaScript, TypeScript, Go, and Java are extracted.
- tree-sitter sees syntax. It does not resolve every import, type, or dynamic call.
- Call edges resolve by function name, preferring the same file.

## Flows

- Intra-function taint follows assignments inside one function.
- Cross-function flows cover one helper hop when a tainted argument is passed to a function whose parameter reaches a sink.
- Deeper whole-program dataflow is not emitted yet.
- Source, sink, and sanitizer models are name-based.
- A sanitized flow is marked `Sanitized == true`. Packs currently keep unsanitized flows.

## Language

- The query language is a KQL-inspired pipeline language with `let`, functions, `union`, `search`, and several join kinds.
- It is not a full KQL or QL implementation.
- There is no user-defined function yet.

## Threat intelligence

- CVE matching uses declared package names and versions.
- A CVE match does not prove the vulnerable API is reached in this codebase.
- Version ranges are reduced best-effort when a lockfile is missing.
- Local indicators match import names.

## What this means for review

Use MustQL to hunt and to explain a path. Confirm high-severity findings in the source. Treat a clean scan as evidence for the models and languages this version understands.
