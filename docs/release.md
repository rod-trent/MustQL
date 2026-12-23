# Release

MustQL 0.11.1 is the first package release intended for PyPI. Tag `v0.11.0` stays on the earlier commit. Tag `v0.11.1` is created from the release commit on `main`.

## What this repository can publish

Publishing a GitHub Release for tag `v0.11.1` runs `.github/workflows/publish.yml`. That workflow checks that the tag matches the package version, builds the sdist and wheel, and uploads them to PyPI with trusted publishing.

The workflow needs a PyPI trusted publisher before the first upload:

- PyPI project name: `mustql`
- Owner: `rod-trent`
- Repository: `MustQL`
- Workflow: `publish.yml`
- Environment: `pypi`

Create the `pypi` environment in the GitHub repository, then create the GitHub Release from `main` with tag `v0.11.1`.

## After PyPI has the package

Confirm the upload:

```bash
python -m pip install mustql
mustql --version
```

Then switch the install docs and the `mustql init` workflow from the git tag to `python -m pip install mustql`.

## Local check

```bash
python -m pip install build twine
python -m build
python -m twine check dist/*
```
