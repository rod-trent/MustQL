"""Load and run MustQL query packs."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from mustql.lang import run_query


@dataclass
class PackQuery:
    pack: str
    path: str
    id: str
    name: str
    severity: str
    description: str
    text: str


def _parse_metadata(text: str, fallback_id: str) -> dict[str, str]:
    meta = {
        "id": fallback_id,
        "name": fallback_id,
        "severity": "warning",
        "description": "",
    }
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("//"):
            if stripped:
                break
            continue
        body = stripped[2:].strip()
        if body.startswith("@") and " " in body:
            key, value = body[1:].split(" ", 1)
            meta[key.strip()] = value.strip()
    return meta


def repo_pack_dirs(root: Path | None) -> list[Path]:
    if root is None:
        return []
    found = []
    for candidate in (root / ".mustql" / "packs", root / "mustql-packs"):
        if candidate.is_dir():
            found.append(candidate)
    return found


def _load_dir(pack: str, folder: Path) -> list[PackQuery]:
    queries: list[PackQuery] = []
    for item in sorted(folder.iterdir(), key=lambda p: p.name):
        if item.is_dir():
            queries.extend(_load_dir(item.name, item))
            continue
        if not item.name.endswith(".mql"):
            continue
        text = item.read_text(encoding="utf-8")
        meta = _parse_metadata(text, item.name[:-4])
        queries.append(
            PackQuery(
                pack=pack,
                path=str(item),
                id=meta.get("id", item.name[:-4]),
                name=meta.get("name", item.name[:-4]),
                severity=meta.get("severity", "warning"),
                description=meta.get("description", ""),
                text=text,
            )
        )
    return queries


def load_pack(name: str = "security", root: Path | None = None) -> list[PackQuery]:
    if name == "local":
        queries: list[PackQuery] = []
        for folder in repo_pack_dirs(root):
            queries.extend(_load_dir("local", folder))
        if not queries:
            raise FileNotFoundError("No repo packs found in .mustql/packs or mustql-packs.")
        return queries
    if root is not None:
        for folder in repo_pack_dirs(root):
            candidate = folder / name
            if candidate.is_dir():
                return _load_dir(name, candidate)
            direct = folder / f"{name}.mql"
            if direct.exists():
                return _load_dir(name, folder)
    pack_root = resources.files("mustql").joinpath("packs").joinpath(name)
    if not pack_root.is_dir():
        raise FileNotFoundError(f"Unknown pack '{name}'.")
    queries = []
    for item in sorted(pack_root.iterdir(), key=lambda p: p.name):
        if not item.name.endswith(".mql"):
            continue
        text = item.read_text(encoding="utf-8")
        meta = _parse_metadata(text, item.name[:-4])
        queries.append(
            PackQuery(
                pack=name,
                path=item.name,
                id=meta.get("id", item.name[:-4]),
                name=meta.get("name", item.name[:-4]),
                severity=meta.get("severity", "warning"),
                description=meta.get("description", ""),
                text=text,
            )
        )
    return queries


def run_pack(name: str, tables: dict[str, list[dict]], root: Path | None = None) -> list[dict]:
    findings: list[dict] = []
    for query in load_pack(name, root=root):
        rows = run_query(query.text, tables)
        for row in rows:
            findings.append(
                {
                    "RuleId": query.id,
                    "RuleName": query.name,
                    "Severity": query.severity,
                    "Message": query.description or query.name,
                    "File": row.get("File", ""),
                    "Line": row.get("SinkLine") or row.get("StartLine") or row.get("Line") or "",
                    "Function": row.get("Function", ""),
                    "Path": row.get("Path", ""),
                    "Row": row,
                }
            )
    return findings


def available_packs(root: Path | None = None) -> list[str]:
    pack_root = resources.files("mustql").joinpath("packs")
    names = {item.name for item in pack_root.iterdir() if item.is_dir()}
    for folder in repo_pack_dirs(root):
        names.add("local")
        for item in folder.iterdir():
            if item.is_dir():
                names.add(item.name)
    return sorted(names)
