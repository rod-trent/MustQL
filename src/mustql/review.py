"""Optional review layer. Findings always come from the engine."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib import error, request

from mustql.engine import query_db, scan_db
from mustql.lang import MustQLError
from mustql.schema import TABLES


def review_db(
    db_path: Path,
    *,
    pack: str = "security",
    prompt: str | None = None,
    use_ai: bool = False,
    intel: bool = False,
    offline: bool = False,
    intel_file: str | Path | None = None,
) -> dict[str, Any]:
    findings = scan_db(db_path, pack, intel=intel, offline=offline, intel_file=intel_file)
    query_rows: list[dict] = []
    query_text = ""
    commentary = ""
    source = "engine"
    if prompt and not use_ai:
        query_text = prompt
        query_rows = query_db(db_path, prompt)
        source = "query"
    elif use_ai:
        if not prompt:
            prompt = "Review the engine findings and name the highest-risk paths."
        plan = _ai_plan(prompt, findings)
        query_text = str(plan.get("query") or "")
        if query_text:
            try:
                query_rows = query_db(db_path, query_text)
            except MustQLError as exc:
                commentary = f"The suggested query did not run: {exc}"
                query_text = ""
        commentary = commentary or str(plan.get("notes") or "")
        source = "engine+ai"
    summary = _local_summary(findings, query_rows, query_text)
    return {
        "source": source,
        "ai": use_ai,
        "findings": findings,
        "query": query_text,
        "rows": query_rows,
        "summary": summary,
        "commentary": commentary,
    }


def render_review(result: dict[str, Any]) -> str:
    lines = [
        "MustQL review",
        f"Source: {result['source']}",
        f"Engine findings: {len(result['findings'])}",
        "",
        result["summary"],
    ]
    if result.get("query"):
        lines.extend(["", "Query:", result["query"], "", f"Rows: {len(result['rows'])}"])
        for row in result["rows"][:20]:
            lines.append(json.dumps(row, default=str))
    if result.get("commentary"):
        lines.extend(["", "Commentary:", result["commentary"]])
    if result["findings"]:
        lines.extend(["", "Findings:"])
        for item in result["findings"][:50]:
            lines.append(
                f"- {item.get('Severity')} {item.get('RuleId')} {item.get('File')}:{item.get('Line')} {item.get('Message')}"
            )
    lines.extend(
        [
            "",
            "Findings come from MustQL extraction, queries, and packs. Optional AI commentary does not add findings.",
        ]
    )
    return "\n".join(lines)


def _local_summary(findings: list[dict], rows: list[dict], query_text: str) -> str:
    if query_text:
        return f"The engine returned {len(rows)} row(s) for the review query and {len(findings)} pack finding(s)."
    if not findings:
        return "The engine found no pack findings in this database."
    by_rule: dict[str, int] = {}
    for item in findings:
        rule = str(item.get("RuleId") or "finding")
        by_rule[rule] = by_rule.get(rule, 0) + 1
    parts = [f"{rule} ({count})" for rule, count in sorted(by_rule.items())]
    return "Engine findings by rule: " + ", ".join(parts) + "."


def _ai_plan(prompt: str, findings: list[dict]) -> dict[str, Any]:
    key = os.environ.get("MUSTQL_AI_KEY") or os.environ.get("OPENAI_API_KEY")
    if not key:
        raise RuntimeError("AI review needs MUSTQL_AI_KEY or OPENAI_API_KEY.")
    url = os.environ.get("MUSTQL_AI_URL") or "https://api.openai.com/v1/chat/completions"
    model = os.environ.get("MUSTQL_AI_MODEL") or "gpt-4o-mini"
    schema = {name: columns for name, columns in TABLES.items()}
    payload = {
        "model": model,
        "temperature": 0,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You help review code with MustQL. Write one MustQL query that the engine can run. "
                    "Use only the given tables and columns. Do not invent findings. "
                    "Return JSON with keys query and notes."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "prompt": prompt,
                        "schema": schema,
                        "engine_findings": findings[:40],
                    }
                ),
            },
        ],
    }
    data = json.dumps(payload).encode("utf-8")
    req = request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with request.urlopen(req, timeout=40) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"AI review failed with HTTP {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise RuntimeError(f"AI review could not reach the model endpoint: {exc.reason}") from exc
    content = (
        ((body.get("choices") or [{}])[0].get("message") or {}).get("content") or "{}"
    )
    try:
        parsed = json.loads(content)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    return {"query": "", "notes": content}
