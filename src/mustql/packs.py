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


def load_pack(name: str = "security") -> list[PackQuery]:
    queries: list[PackQuery] = []
    pack_root = resources.files("mustql").joinpath("packs").joinpath(name)
    if not pack_root.is_dir():
        raise FileNotFoundError(f"Unknown pack '{name}'.")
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


def run_pack(name: str, tables: dict[str, list[dict]]) -> list[dict]:
    findings: list[dict] = []
    for query in load_pack(name):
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


def available_packs() -> list[str]:
    root = resources.files("mustql").joinpath("packs")
    return sorted(item.name for item in root.iterdir() if item.is_dir())
