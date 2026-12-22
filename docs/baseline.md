# Baselines and suppressions

A first scan of an existing repository can be noisy. MustQL can hide known findings and keep failing on new ones.

## Baseline

```bash
mustql extract .
mustql baseline write
mustql scan --baseline
```

`baseline write` stores the current findings in `.mustql/baseline.json`. `--baseline` hides findings whose rule, file, line, function, and path match that file.

## Suppressions

`.mustql/suppressions.json`:

```json
{
  "suppressions": [
    {
      "rule": "mustql/hardcoded-secret",
      "file": "app.py",
      "reason": "Sample key used in tests."
    }
  ]
}
```

A suppression can name `rule`, `file`, `function`, and `line`.

## Ignore comments

Put `mustql:ignore` on the finding line or the line above it:

```python
return eval(q)  # mustql:ignore
```

Add a rule id to ignore only that rule:

```python
return eval(q)  # mustql:ignore mustql/remote-to-eval
```
