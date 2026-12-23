# Release

MustQL 0.11.2 is published on PyPI. Version 0.12.0 uses the same path.

## Publish a release

1. Set the same version in `pyproject.toml` and `src/mustql/__init__.py`.
2. Push that commit to `main`.
3. Create a GitHub Release whose tag is `v` plus that version, for example `v0.12.0`.

Publishing the release runs `.github/workflows/publish.yml`. The workflow checks that the tag matches the package version, builds the sdist and wheel, and uploads them to PyPI with trusted publishing.

The trusted publisher is:

- PyPI project name: `mustql`
- Owner: `rod-trent`
- Repository: `MustQL`
- Workflow: `publish.yml`
- Environment: `pypi`

If the `pypi` environment requires a reviewer, approve the deployment on the Publish run.

## Confirm the upload

```bash
python -m pip install mustql
mustql --version
```

## Local check

```bash
python -m pip install build twine
python -m build
python -m twine check dist/*
```
