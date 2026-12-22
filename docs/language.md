# MustQL language

A query starts with a table and then applies pipeline operators.

```mustql
Calls
| where Callee in ("eval", "exec")
| project File, Function, Callee, StartLine
| sort by File asc, StartLine asc
| take 20
```

Keywords are case-insensitive. Column names are case-sensitive and match the schema.

## Comments

```mustql
// this is a comment
Calls | take 5
```

## Operators

### where

Keep rows that match a condition.

```mustql
Calls | where Callee == "eval" and Language == "python"
```

Comparisons: `==`, `!=`, `<`, `>`, `<=`, `>=`

String tests: `has`, `contains`, `startswith`, `endswith`, `matches`

Membership: `in ("eval", "exec")`

Boolean: `and`, `or`, `not`

### project

Choose or rename columns.

```mustql
Calls | project File, Line = StartLine, Callee
```

### extend

Add a column and keep the rest.

```mustql
Calls | extend ShortCallee = Callee
```

### join

```mustql
Flows
| join kind=inner (Sources | where Kind == "remote") on FunctionId
```

Supported kinds: `inner`, `leftouter`. Default is `inner`.

You can also write `on $left.FunctionId == $right.FunctionId`.

### summarize

```mustql
Calls
| summarize Count = count() by Callee
| sort by Count desc
```

Aggregations: `count()`, `dcount(Column)`, `min(Column)`, `max(Column)`, `sum(Column)`, `avg(Column)`.

### sort

```mustql
Calls | sort by File asc, StartLine desc
```

`order by` is accepted as the same operator.

### take

```mustql
Calls | take 10
```

`limit` is accepted as the same operator.

### distinct

```mustql
Calls | distinct Callee
```

## Literals

- Strings: `"eval"` or `'eval'`
- Numbers: `10`
- Booleans: `true`, `false`

## Query files

Saved queries use the `.mql` suffix. Metadata comments at the top of a pack query are ignored by the language and read by `mustql scan`.
