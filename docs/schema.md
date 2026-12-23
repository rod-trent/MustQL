# Schema

Every supported language is extracted into the same tables. Queries target these tables, so one hunt can run across Python, JavaScript, TypeScript, Go, Java, C#, Ruby, PHP, C, C++, Rust, Kotlin, Swift, GitHub Actions, Docker, shell, Terraform, Kubernetes, Helm, CloudFormation, Bicep, and Ansible.

| Table | What a row is |
| --- | --- |
| `Files` | One source file, including a content hash |
| `Functions` | One function or method |
| `Classes` | One class or type declaration |
| `Parameters` | One function parameter |
| `Calls` | One call site, including the resolved callee |
| `Arguments` | One call argument |
| `CallEdges` | A resolved caller-to-callee edge |
| `Imports` | One import or `require` |
| `Assignments` | One assignment |
| `Returns` | One return statement |
| `Literals` | One string or numeric literal |
| `Comments` | One comment |
| `Sources` | External or attacker-controlled input |
| `Sinks` | A sensitive operation |
| `Sanitizers` | A modeled barrier such as `html.escape` |
| `Flows` | A source-to-sink path, including helper, return, and multi-hop flows |
| `Dependencies` | A declared package from a manifest or lockfile |
| `Threats` | A CVE or threat-intelligence match, with reachability |
| `Accesses` | An attribute or index read or write |
| `Branches` | A control-flow branch such as `if`, `switch`, or `try` |
| `Guards` | A modeled auth, permission, or check site |
| `Routes` | An HTTP route handler |
| `Workflows` | A GitHub Actions job, `uses` step, or `run` step |
| `Docker` | A Dockerfile instruction, including the build stage |
| `Shell` | A shell script command |
| `Iac` | A Terraform, Kubernetes, Helm, CloudFormation, Bicep, or Ansible fact |

## Files

`Id`, `Path`, `Language`, `Lines`, `Bytes`, `Hash`

## Functions

`Id`, `FileId`, `File`, `Language`, `Name`, `StartLine`, `EndLine`, `ParameterCount`, `Parameters`

## Classes

`Id`, `FileId`, `File`, `Language`, `Name`, `StartLine`, `EndLine`

## Parameters

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Name`, `Index`, `StartLine`

## Calls

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Callee`, `ResolvedCallee`, `ArgCount`, `StartLine`, `EndLine`, `Text`

`ResolvedCallee` is the call name after import aliases such as `eval as run_code`.

## Arguments

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `CallId`, `Callee`, `Index`, `Value`, `StartLine`

## CallEdges

`Id`, `File`, `Language`, `CallerId`, `Caller`, `Callee`, `CalleeId`, `CalleeFile`, `Match`, `StartLine`

`Match` is `import`, `same-file`, or `name`.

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

`Kind` is `code`, `command`, `sql`, `deserialize`, `html`, `path`, `ssrf`, `ssti`, `xxe`, `redirect`, `crypto`, or `tls`.

## Sanitizers

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Name`, `StartLine`, `Text`

## Flows

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `SourceKind`, `Source`, `SinkKind`, `SinkCall`, `Sanitized`, `StartLine`, `SinkLine`, `Path`

`Path` is a readable chain such as `request.args.get("q") -> q -> eval`, `q -> run_eval(code) -> eval`, or `request.args.get -> hop1 -> hop2(code) -> eval`.

## Dependencies

`Id`, `File`, `Ecosystem`, `Name`, `Version`, `Direct`

## Threats

`Id`, `Kind`, `ThreatId`, `Aliases`, `Severity`, `Summary`, `File`, `Package`, `Version`, `Ecosystem`, `Source`, `Cwe`, `Published`, `Modified`, `FirstSeen`, `Reachable`, `Evidence`, `ApiReachable`, `ApiEvidence`

`Reachable` is true when a matching import or call is present. `Evidence` lists those imports and calls. `ApiReachable` is true when a known vulnerable API for that advisory is called. `ApiEvidence` lists those calls.

## Accesses

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Kind`, `Object`, `Name`, `Path`, `StartLine`

`Kind` is `read` or `write`. `Path` is the full access such as `payload.cmd` or `slots[0]`.

## Branches

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Kind`, `Condition`, `StartLine`, `EndLine`

`Kind` is `if`, `elif`, `else`, `unless`, `switch`, `case`, `try`, `catch`, `for`, or `while`.

## Guards

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Kind`, `Name`, `Condition`, `StartLine`

`Kind` is `auth` or `check`.

## Routes

`Id`, `FileId`, `File`, `Language`, `FunctionId`, `Function`, `Method`, `Path`, `StartLine`

## Workflows

`Id`, `FileId`, `File`, `Job`, `Step`, `Uses`, `Run`, `StartLine`

## Docker

`Id`, `FileId`, `File`, `Stage`, `Instruction`, `Value`, `StartLine`

`Stage` is the `AS` name from `FROM`, or the stage number when the Dockerfile does not name the stage.

## Shell

`Id`, `FileId`, `File`, `Command`, `Text`, `StartLine`

When a later command uses a local assignment such as `FETCH=curl`, `Text` keeps the original command and appends the expanded form.

## Iac

`Id`, `FileId`, `File`, `Kind`, `Name`, `Value`, `StartLine`

`Name` is a Terraform address such as `resource.aws_s3_bucket_acl.public.acl` or `module.bucket.source`. After extract, MustQL interpolates `var`, `local`, and local module inputs into `Value`.

Inspect the live schema with:

```bash
mustql tables
mustql schema Flows
```
