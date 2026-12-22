"""Collect declared dependencies from common manifest files."""

from __future__ import annotations

import json
import os
import re
import tomllib
from pathlib import Path

from mustql.models import SKIP_DIRS

REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)\s*(?:\[.*?\])?\s*(?:==|===|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.+-]+)?"
)

MANIFEST_NAMES = {
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "Pipfile",
    "package.json",
    "package-lock.json",
}


def collect_dependencies(root: Path) -> list[dict]:
    root = root.resolve()
    search_root = root.parent if root.is_file() else root
    rows: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    for path in _manifest_files(search_root):
        rel = path.relative_to(search_root).as_posix()
        for item in _parse_manifest(path):
            key = (item["Ecosystem"], item["Name"].lower(), item["Version"], rel)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "File": rel,
                    "Ecosystem": item["Ecosystem"],
                    "Name": item["Name"],
                    "Version": item["Version"],
                    "Direct": item.get("Direct", True),
                }
            )
    return rows


def _manifest_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if filename in MANIFEST_NAMES:
                found.append(Path(dirpath) / filename)
    return found


def _parse_manifest(path: Path) -> list[dict]:
    name = path.name
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements(text, "PyPI")
    if name == "pyproject.toml":
        return _parse_pyproject(text)
    if name == "Pipfile":
        return _parse_pipfile(text)
    if name == "package.json":
        return _parse_package_json(text)
    if name == "package-lock.json":
        return _parse_package_lock(text)
    return []


def _clean_version(value: str | None) -> str:
    if not value:
        return ""
    text = str(value).strip().strip("\"'")
    if text in {"*", "latest"}:
        return ""
    return text.lstrip("^~>=<! ").split(",")[0].split(" ")[0].strip()


def _parse_requirements(text: str, ecosystem: str) -> list[dict]:
    rows = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line:
            continue
        match = REQ_LINE.match(line)
        if not match:
            continue
        rows.append(
            {
                "Ecosystem": ecosystem,
                "Name": match.group(1),
                "Version": _clean_version(match.group(2)),
                "Direct": True,
            }
        )
    return rows


def _parse_pyproject(text: str) -> list[dict]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    rows: list[dict] = []
    for item in data.get("project", {}).get("dependencies") or []:
        rows.extend(_parse_requirements(str(item), "PyPI"))
    poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    for name, version in poetry.items():
        if str(name).lower() == "python":
            continue
        if isinstance(version, dict):
            version = version.get("version") or ""
        rows.append(
            {
                "Ecosystem": "PyPI",
                "Name": str(name),
                "Version": _clean_version(str(version)),
                "Direct": True,
            }
        )
    return rows


def _parse_pipfile(text: str) -> list[dict]:
    rows = []
    in_packages = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_packages = line.lower() in {"[packages]", "[dev-packages]"}
            continue
        if in_packages and "=" in line:
            name, version = line.split("=", 1)
            rows.append(
                {
                    "Ecosystem": "PyPI",
                    "Name": name.strip().strip("\"'"),
                    "Version": _clean_version(version.strip().strip("\"'")),
                    "Direct": True,
                }
            )
    return rows


def _parse_package_json(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, version in (data.get(section) or {}).items():
            rows.append(
                {
                    "Ecosystem": "npm",
                    "Name": name,
                    "Version": _clean_version(str(version)),
                    "Direct": True,
                }
            )
    return rows


def _parse_package_lock(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = []
    packages = data.get("packages") or {}
    if packages:
        for path, meta in packages.items():
            if not path:
                continue
            name = meta.get("name") or path.split("node_modules/")[-1]
            version = meta.get("version") or ""
            if name and version:
                rows.append(
                    {
                        "Ecosystem": "npm",
                        "Name": name,
                        "Version": version,
                        "Direct": "node_modules/" not in path or path.count("node_modules/") == 1,
                    }
                )
        return rows
    for name, meta in (data.get("dependencies") or {}).items():
        version = meta.get("version") if isinstance(meta, dict) else str(meta)
        rows.append(
            {
                "Ecosystem": "npm",
                "Name": name,
                "Version": version or "",
                "Direct": True,
            }
        )
    return rows
