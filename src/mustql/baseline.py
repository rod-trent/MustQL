"""Baselines, suppressions, and ignore comments for MustQL findings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def finding_key(finding: dict) -> str:
    return "|".join(
        [
            str(finding.get("RuleId") or ""),
            str(finding.get("File") or ""),
            str(finding.get("Line") or ""),
            str(finding.get("Function") or ""),
            str(finding.get("Path") or ""),
        ]
    )


def default_baseline_path(root: Path) -> Path:
    return root / ".mustql" / "baseline.json"


def default_suppressions_path(root: Path) -> Path:
    return root / ".mustql" / "suppressions.json"


def write_baseline(path: Path, findings: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "findings": [
            {
                "key": finding_key(item),
                "RuleId": item.get("RuleId") or "",
                "File": item.get("File") or "",
                "Line": item.get("Line") or "",
                "Function": item.get("Function") or "",
                "Path": item.get("Path") or "",
            }
            for item in findings
        ]
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def load_baseline(path: Path | None) -> set[str]:
    if path is None or not path.exists():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    keys = set()
    for item in data.get("findings") or []:
        keys.add(str(item.get("key") or finding_key(item)))
    return keys


def load_suppressions(path: Path | None) -> list[dict]:
    if path is None or not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return list(data.get("suppressions") or [])


def apply_filters(
    findings: list[dict],
    *,
    baseline: set[str] | None = None,
    suppressions: list[dict] | None = None,
    comments: list[dict] | None = None,
) -> list[dict]:
    kept = []
    baseline = baseline or set()
    suppressions = suppressions or []
    comments = comments or []
    for finding in findings:
        if finding_key(finding) in baseline:
            continue
        if _suppressed(finding, suppressions) or _ignored(finding, comments):
            continue
        kept.append(finding)
    return kept


def _suppressed(finding: dict, suppressions: list[dict]) -> bool:
    for item in suppressions:
        rule = str(item.get("rule") or item.get("RuleId") or "")
        file = str(item.get("file") or item.get("File") or "")
        function = str(item.get("function") or item.get("Function") or "")
        line = item.get("line") or item.get("Line")
        if rule and rule != finding.get("RuleId"):
            continue
        if file and file != finding.get("File"):
            continue
        if function and function != finding.get("Function"):
            continue
        if line not in (None, "") and str(line) != str(finding.get("Line") or ""):
            continue
        if rule or file or function or line not in (None, ""):
            return True
    return False


def _ignored(finding: dict, comments: list[dict]) -> bool:
    file = str(finding.get("File") or "")
    try:
        line = int(finding.get("Line") or 0)
    except (TypeError, ValueError):
        line = 0
    rule = str(finding.get("RuleId") or "")
    for comment in comments:
        if str(comment.get("File") or "") != file:
            continue
        text = str(comment.get("Text") or "")
        if "mustql:ignore" not in text:
            continue
        comment_line = int(comment.get("StartLine") or 0)
        if comment_line not in {line, line - 1}:
            continue
        after = text.split("mustql:ignore", 1)[1].strip()
        if not after or rule in after.split():
            return True
    return False


def resolve_root(db_meta: dict[str, Any], fallback: str | Path = ".") -> Path:
    root = Path(str(db_meta.get("root") or fallback)).resolve()
    return root if root.is_dir() else root.parent
