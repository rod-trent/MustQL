"""Render findings as review notes or a local HTML report."""

from __future__ import annotations

import html
from typing import Any


def render_notes(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "No findings."
    blocks = []
    for index, item in enumerate(findings, start=1):
        path = item.get("Path") or ""
        fix = item.get("Fix") or "Review the cited code and confirm the path before changing it."
        cwe = item.get("Cwe") or ""
        cwe_name = item.get("CweName") or ""
        cwe_text = f"{cwe} {cwe_name}".strip()
        lines = [
            f"{index}. [{item.get('Severity') or 'warning'}] {item.get('RuleName') or item.get('RuleId')}",
            f"   {item.get('File')}:{item.get('Line')}",
            f"   {item.get('Message') or ''}".rstrip(),
        ]
        if cwe_text:
            lines.append(f"   CWE: {cwe_text}")
        if path:
            lines.append(f"   Path: {path}")
        lines.append(f"   Fix: {fix}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def render_html(findings: list[dict[str, Any]], title: str = "MustQL findings") -> str:
    rows = []
    for item in findings:
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(item.get('Severity') or ''))}</td>"
            f"<td>{html.escape(str(item.get('RuleId') or ''))}</td>"
            f"<td>{html.escape(str(item.get('File') or ''))}:{html.escape(str(item.get('Line') or ''))}</td>"
            f"<td>{html.escape(str(item.get('Cwe') or ''))}</td>"
            f"<td>{html.escape(str(item.get('Message') or ''))}</td>"
            f"<td>{html.escape(str(item.get('Path') or ''))}</td>"
            f"<td>{html.escape(str(item.get('Fix') or ''))}</td>"
            "</tr>"
        )
    body = "\n".join(rows) or '<tr><td colspan="7">No findings.</td></tr>'
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <style>
    body {{ font-family: sans-serif; margin: 2rem; color: #1b1b1b; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border: 1px solid #ccc; padding: 0.4rem 0.6rem; text-align: left; vertical-align: top; }}
    th {{ background: #f4f4f4; }}
    .toolbar {{ margin-bottom: 1rem; }}
  </style>
</head>
<body>
  <h1>{html.escape(title)}</h1>
  <p class="toolbar">{len(findings)} finding(s). Filter by severity or rule in the page search.</p>
  <table>
    <thead>
      <tr><th>Severity</th><th>Rule</th><th>Location</th><th>CWE</th><th>Finding</th><th>Path</th><th>Fix</th></tr>
    </thead>
    <tbody>
      {body}
    </tbody>
  </table>
</body>
</html>
"""
