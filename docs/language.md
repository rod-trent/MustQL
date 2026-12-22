# MustQL language

A query starts with a table, `union`, `search`, or `flow`, then applies pipeline operators. `let` bindings can name intermediate results.

```mustql
let Dangerous =
  Calls | where Callee in ("eval", "exec");
Dangerous
| extend Name = toupper(Callee)
| project File, Function, Name, StartLine
| sort by File asc, StartLine asc
| take 20
```

Keywords are case-insensitive. Column names are case-sensitive and match the schema.

## Comments

```mustql
// this is a comment
Calls | take 5
```

## let

```mustql
let Remote = Sources | where Kind == "remote";
Flows | join kind=inner (Remote) on FunctionId
```

Separate `let` statements with `;`.

## Functions

```mustql
fn RemoteEval() {
  Flows
  | where SinkCall == "eval"
  | where Sanitized == false
}
RemoteEval
| project File, Function, Path
```

`fn Name() { ... }` or `fn Name() = ...` defines a reusable query. Call it as `Name` or `Name()`.

```mustql
fn RemoteTo(kind) {
  Flows | where SinkKind == kind
}
RemoteTo("sql")
| project File, Function, Path
```

A function can take scalar parameters. The parameter name is available as a value inside the function body.

## search and union

```mustql
search "eval"
```

`search` looks through every table and adds a `_Table` column.

```mustql
union Calls, Sinks
Calls | union (Sinks | where Kind == "code")
```

`union` keeps every column from the input tables. A missing column on one side is empty, so a later `project` can name columns from either table.

## Operators

### where

```mustql
Calls | where Callee == "eval" and Language == "python"
Calls | where Callee has_any ("eval", "exec")
Calls | where strlen(Callee) > 3
```

Comparisons: `==`, `!=`, `<`, `>`, `<=`, `>=`

String tests: `has`, `contains`, `startswith`, `endswith`, `matches`, `has_any`

Membership: `in ("eval", "exec")`

Boolean: `and`, `or`, `not`

Arithmetic: `+`, `-`, `*`, `/`

### Functions

`tolower`, `toupper`, `strlen`, `strcat`, `substring`, `split`, `replace`, `trim`, `reverse`, `indexof`, `countof`, `iff`, `isempty`, `isnotempty`, `isnull`, `isnotnull`, `tostring`, `toint`, `todouble`, `coalesce`, `bin`, `abs`

### project, project-away, project-rename, extend

```mustql
Calls | project File, Line = StartLine, Callee
Calls | project-away Text
Calls | project-rename Line = StartLine
Calls | extend Short = split(Callee, ".", 0)
```

### join

```mustql
Flows
| join kind=inner (Sources | where Kind == "remote") on FunctionId
```

Kinds: `inner`, `leftouter`, `rightouter`, `fullouter`, `leftanti`, `rightanti`.

Multi-column joins: `on File, Function` or `on $left.File == $right.File and $left.Function == $right.Function`.

### summarize

```mustql
Calls
| summarize Count = count(), Names = make_set(Function) by Callee
| sort by Count desc
```

Aggregations: `count()`, `dcount(Column)`, `min`, `max`, `sum`, `avg`, `make_set`, `make_list`.

### graph

```mustql
Functions
| where Name == "search_deep"
| graph Caller to Callee depth 4
```

`graph` walks `CallEdges` from the current rows and returns `Start`, `End`, `Depth`, and `Path`. The default walk is `Caller` to `Callee` with depth 8.

### flow

```mustql
Sources
| where Kind == "remote"
| flow to (Sinks | where Kind == "sql")
```

```mustql
flow from Sources to Sinks
| where Sanitized == false
```

`flow` matches the current source rows to sink rows at query time. It follows assignments, including field and index writes, and one helper hop through `CallEdges`. The result columns match `Flows`.

### sort, top, take, count, distinct

```mustql
Calls | sort by File asc, StartLine desc
Calls | top 10 by StartLine desc
Calls | take 10
Calls | count
Calls | distinct Callee
```

`order by` and `limit` are accepted aliases.

## Literals

- Strings: `"eval"` or `'eval'`
- Numbers: `10`
- Booleans: `true`, `false`

## Query files

```bash
mustql query --file examples/queries/dangerous-calls.mql
```

Saved queries use the `.mql` suffix. Metadata comments at the top of a pack query are ignored by the language and read by `mustql scan`.
