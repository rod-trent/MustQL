"""Render query results as table, JSON, CSV, or SARIF."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from typing import Any


def render(rows: list[dict], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(rows, indent=2, default=str)
    if fmt == "csv":
        return _csv(rows)
    if fmt == "table":
        return _table(rows)
    raise ValueError(f"Unknown format '{fmt}'.")


def _columns(rows: list[dict]) -> list[str]:
    cols: list[str] = []
    for row in rows:
        for key in row:
            if key not in cols:
                cols.append(key)
    return cols


def _table(rows: list[dict]) -> str:
    if not rows:
        return "(0 rows)"
    cols = _columns(rows)
    widths = {col: len(col) for col in cols}
    rendered = []
    for row in rows:
        item = {col: "" if row.get(col) is None else str(row.get(col)) for col in cols}
        rendered.append(item)
        for col in cols:
            widths[col] = max(widths[col], len(item[col]))
    header = "  ".join(col.ljust(widths[col]) for col in cols)
    rule = "  ".join("-" * widths[col] for col in cols)
    body = ["  ".join(item[col].ljust(widths[col]) for col in cols) for item in rendered]
    return "\n".join([header, rule, *body, f"({len(rows)} rows)"])


def _csv(rows: list[dict]) -> str:
    if not rows:
        return ""
    cols = _columns(rows)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({col: row.get(col, "") for col in cols})
    return buf.getvalue()


def to_sarif(findings: list[dict], tool_version: str) -> dict[str, Any]:
    rules = {}
    results = []
    for finding in findings:
        rule_id = str(finding.get("RuleId") or finding.get("id") or "mustql/finding")
        rules[rule_id] = {
            "id": rule_id,
            "name": finding.get("RuleName") or rule_id,
            "shortDescription": {"text": finding.get("Message") or rule_id},
            "properties": {
                "cwe": finding.get("Cwe") or "",
                "cve": finding.get("Cve") or "",
            },
        }
        line = int(finding.get("Line") or finding.get("SinkLine") or finding.get("StartLine") or 1)
        fingerprint = _fingerprint(finding, rule_id)
        result = {
            "ruleId": rule_id,
            "level": _sarif_level(finding.get("Severity")),
            "message": {"text": finding.get("Message") or rule_id},
            "partialFingerprints": {
                "mustqlFindingV1": fingerprint,
                "primaryLocationLineHash": hashlib.sha256(
                    f"{rule_id}|{finding.get('File') or ''}|{line}".encode("utf-8")
                ).hexdigest(),
            },
            "properties": {
                "cwe": finding.get("Cwe") or "",
                "cve": finding.get("Cve") or "",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.get("File") or ""},
                        "region": {
                            "startLine": line
                        },
                    }
                }
            ],
        }
        code_flow = _code_flow(finding, line)
        if code_flow:
            result["codeFlows"] = [code_flow]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MustQL",
                        "version": tool_version,
                        "informationUri": "https://github.com/rod-trent/MustQL",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _code_flow(finding: dict[str, Any], sink_line: int) -> dict[str, Any] | None:
    path = str(finding.get("Path") or "")
    steps = [part.strip() for part in path.split("->") if part.strip()]
    if len(steps) < 2:
        return None
    file_uri = str(finding.get("File") or "")
    start_line = int(finding.get("StartLine") or finding.get("Line") or sink_line or 1)
    locations = []
    for index, step in enumerate(steps):
        line = start_line if index == 0 else sink_line if index == len(steps) - 1 else start_line
        locations.append(
            {
                "location": {
                    "message": {"text": step},
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_uri},
                        "region": {"startLine": line},
                    },
                }
            }
        )
    return {"threadFlows": [{"locations": locations}]}


def _fingerprint(finding: dict[str, Any], rule_id: str) -> str:
    payload = "|".join(
        [
            rule_id,
            str(finding.get("File") or ""),
            str(finding.get("Function") or ""),
            str(finding.get("Path") or ""),
            str(finding.get("Message") or ""),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _sarif_level(severity: Any) -> str:
    value = str(severity or "warning").lower()
    if value in {"error", "warning", "note"}:
        return value
    if value in {"high", "critical"}:
        return "error"
    return "warning"
