# Limits

MustQL 0.4 is a working hunter. It is not a full replacement for a compiler-grade analysis engine.

## Extraction

- No build step. Incomplete or invalid files are parsed best-effort.
- Only Python, JavaScript, and TypeScript are extracted.
- tree-sitter sees syntax. It does not resolve every import, type, or dynamic call.

## Flows

- Taint is tracked inside one function.
- Cross-function and cross-file flows are not emitted yet.
- Source, sink, and sanitizer models are name-based.
- A sanitized flow is marked `Sanitized == true`. Packs currently keep unsanitized flows.

## Language

- The query language is a focused pipeline subset, not full KQL.
- Joins support `inner` and `leftouter`.
- There is no `let` binding yet.

## Threat intelligence

- CVE matching uses declared package names and versions.
- A CVE match does not prove the vulnerable API is reached in this codebase.
- Version ranges are reduced best-effort when a lockfile is missing.
- Local indicators match import names.

## What this means for review

Use MustQL to hunt and to explain a path. Confirm high-severity findings in the source. Treat a clean scan as evidence for the models and languages this version understands.
