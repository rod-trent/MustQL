# Query packs

A pack is a folder of `.mql` files. Each file is a MustQL query with metadata comments:

```mustql
// @id mustql/remote-to-eval
// @name Remote input reaches eval
// @severity error
// @description Remote or external input flows to eval, exec, or Function.
Flows
| where SourceKind in ("remote", "local")
| where SinkKind == "code"
| where Sanitized == false
| project File, Function, Source, SinkCall, StartLine, SinkLine, Path
```

## Built-in security pack

| Id | What it finds |
| --- | --- |
| `mustql/remote-to-eval` | Remote or local input flows to `eval`, `exec`, or `Function` |
| `mustql/remote-to-command` | Input flows to a command sink |
| `mustql/remote-to-sql` | Input flows to SQL `execute` |
| `mustql/dangerous-eval` | Any `eval`, `exec`, or `Function` call |
| `mustql/dangerous-deserialize` | `pickle` or unsafe YAML load |
| `mustql/command-sinks` | Command execution APIs |
| `mustql/remote-to-helper` | Remote input passed into a helper that reaches a sink |
| `mustql/hardcoded-secret` | Secret-like string literals |
| `mustql/path-sinks` | File open and read APIs |
| `mustql/html-sinks` | HTML write APIs such as `innerHTML` |
| `mustql/ssrf-sinks` | Outbound HTTP APIs |

```bash
mustql packs
mustql packs security
mustql scan --pack security --format sarif
```

Pack queries are ordinary MustQL. You can copy one and run it with `mustql query`.

## Repo packs

Put team queries in `.mustql/packs/<name>/` or `mustql-packs/`:

```bash
mustql packs --path .
mustql scan --pack local
mustql scan --pack myteam
```

`local` runs every repo pack. A named repo pack wins over a built-in pack with the same name.
