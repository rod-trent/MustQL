# CI and GitHub code scanning

MustQL can run in GitHub Actions and upload SARIF to code scanning.

## Use the action

```yaml
name: MustQL
on:
  push:
  pull_request:
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - uses: rod-trent/MustQL@main
        with:
          path: .
          pack: security
          baseline: "true"
          diff: origin/main
```

The action extracts the repository, runs the pack, writes SARIF, and uploads it with `github/codeql-action/upload-sarif`.

Inputs:

- `path` repository path, default `.`
- `pack` pack name, default `security`. Use `local` for repo packs.
- `intel` set to `true` to include CVE matches
- `baseline` set to `true` to hide findings already in the baseline
- `diff` git ref used to keep findings in changed files only
- `sarif-file` output path, default `mustql.sarif`

SARIF results include `partialFingerprints.mustqlFindingV1` so GitHub code scanning can keep the same alert attached across runs. When a finding has a `Path` with two or more steps, SARIF also includes `codeFlows` for that path.

`mustql init` writes a starter workflow that installs MustQL from `git+https://github.com/rod-trent/MustQL.git@v0.11.1`, extracts the repository, and uploads SARIF. After the package is published to PyPI, that install line can switch to `python -m pip install mustql`.

A scan with findings still uploads SARIF. The action fails only when MustQL exits with an error.

## This repository

`.github/workflows/mustql.yml` runs the test suite and scans `examples/vulnerable`.
