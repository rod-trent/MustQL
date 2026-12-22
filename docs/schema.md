# Schema

Every supported language is extracted into the same tables. Queries target these tables, so one hunt can run across Python, JavaScript, TypeScript, Go, and Java.

| Table | What a row is |
| --- | --- |
| `Files` | One source file |
| `Functions` | One function or method |
| `Classes` | One class or type declaration |
| `Parameters` | One function parameter |
| `Calls` | One call site |
| `CallEdges` | A resolved caller-to-callee edge |
| `Imports` | One import or `require` |
| `Assignments` | One assignment |
| `Returns` | One return statement |
| `Literals` | One string or numeric literal |
| `Comments` | One comment |
| `Sources` | External or attacker-controlled input |
| `Sinks` | A sensitive operation |
| `Sanitizers` | A modeled barrier such as `html.escape` |
| `Flows` | A source-to-sink path, including helper hops |
| `Dependencies` | A declared package from a manifest or lockfile |
| `Threats` | A CVE or threat-intelligence match |

## Files

`Id`, `Path`, `Language`, `Lines`, `Bytes`

## Functions

`Id`, `FileId`, `File`, `Language`, `Name`, `StartLine`, `EndLine`, `ParameterCount`, `Parameters`

## Classes

`Id`, `FileId`, `File`, `Language`, `Name`, `StartLine`, `EndLine`

## Parameters

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Name`, `Index`, `StartLine`

## Calls

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Callee`, `ArgCount`, `StartLine`, `EndLine`, `Text`

## CallEdges

`Id`, `File`, `Language`, `CallerId`, `Caller`, `Callee`, `CalleeId`, `CalleeFile`, `StartLine`

## Imports

`Id`, `FileId`, `File`, `Language`, `Module`, `Name`, `Alias`, `StartLine`

## Assignments

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Target`, `Value`, `StartLine`

## Returns

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Value`, `StartLine`

## Literals

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Kind`, `Value`, `StartLine`

`Kind` is `string` or `number`.

## Comments

`Id`, `FileId`, `File`, `Language`, `Text`, `StartLine`

## Sources

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Kind`, `Name`, `StartLine`, `Text`

`Kind` is `remote`, `local`, or `env`.

## Sinks

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Kind`, `Callee`, `StartLine`, `Text`

`Kind` is `code`, `command`, `sql`, `deserialize`, `html`, `path`, or `ssrf`.

## Sanitizers

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Name`, `StartLine`, `Text`

## Flows

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `SourceKind`, `Source`, `SinkKind`, `SinkCall`, `Sanitized`, `StartLine`, `SinkLine`, `Path`

`Path` is a readable chain such as `request.args.get("q") -> q -> eval` or `q -> run_eval(code) -> eval`.

## Dependencies

`Id`, `File`, `Ecosystem`, `Name`, `Version`, `Direct`

## Threats

`Id`, `Kind`, `ThreatId`, `Aliases`, `Severity`, `Summary`, `File`, `Package`, `Version`, `Ecosystem`, `Source`, `Cwe`, `Published`, `Modified`, `FirstSeen`

Inspect the live schema with:

```bash
mustql tables
mustql schema Flows
```
