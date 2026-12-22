# Review

`mustql review` summarizes what the engine already found. The core stays AI-free.

```bash
mustql extract path/to/repo
mustql review --path path/to/repo
```

Without `--ai`, `--prompt` is treated as a MustQL query. The engine runs that query and the pack, then prints the rows.

```bash
mustql review --path path/to/repo --prompt "Flows | where SinkCall == \"eval\""
```

## Optional AI

`--ai` lets a model draft a MustQL query and commentary from the schema and the current engine findings.

```bash
set MUSTQL_AI_KEY=...
mustql review --path path/to/repo --ai --prompt "Show remote input that reaches eval"
```

Environment:

- `MUSTQL_AI_KEY` or `OPENAI_API_KEY`
- `MUSTQL_AI_URL` optional chat-completions URL
- `MUSTQL_AI_MODEL` optional model name

The model can suggest a query. MustQL runs that query. Findings listed in the review are engine rows. Commentary is labeled separately and does not add findings.

If the key is missing, `--ai` exits with an error. Local review still works.
