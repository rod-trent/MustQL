# Schema

Every supported language is extracted into the same tables. Queries target these tables, so one hunt can run across Python, JavaScript, and TypeScript.

| Table | What a row is |
| --- | --- |
| `Files` | One source file |
| `Functions` | One function or method |
| `Calls` | One call site |
| `Imports` | One import or `require` |
| `Assignments` | One assignment |
| `Sources` | External or attacker-controlled input |
| `Sinks` | A sensitive operation |
| `Sanitizers` | A modeled barrier such as `html.escape` |
| `Flows` | An intra-function source-to-sink path |

## Files

`Id`, `Path`, `Language`, `Lines`, `Bytes`

## Functions

`Id`, `FileId`, `File`, `Language`, `Name`, `StartLine`, `EndLine`, `ParameterCount`, `Parameters`

## Calls

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Callee`, `ArgCount`, `StartLine`, `EndLine`, `Text`

## Imports

`Id`, `FileId`, `File`, `Language`, `Module`, `Name`, `Alias`, `StartLine`

## Assignments

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Target`, `Value`, `StartLine`

## Sources

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Kind`, `Name`, `StartLine`, `Text`

`Kind` is `remote`, `local`, or `env`.

## Sinks

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Kind`, `Callee`, `StartLine`, `Text`

`Kind` is `code`, `command`, `sql`, `deserialize`, or `html`.

## Sanitizers

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Name`, `StartLine`, `Text`

## Flows

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `SourceKind`, `Source`, `SinkKind`, `SinkCall`, `Sanitized`, `StartLine`, `SinkLine`, `Path`

`Path` is a readable chain such as `request.args.get("q") -> q -> eval`.

Inspect the live schema with:

```bash
mustql tables
mustql schema Flows
```
