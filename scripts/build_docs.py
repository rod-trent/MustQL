#!/usr/bin/env python3
"""Build the static MustQL documentation site."""

from __future__ import annotations

import html
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
OUT = ROOT / "site"
STATIC = Path(__file__).resolve().parent / "docs_static"

NAV = [
    ("index.html", "Home"),
    ("getting-started.html", "Getting started"),
    ("language.html", "Language"),
    ("schema.html", "Schema"),
    ("cli.html", "CLI"),
    ("packs.html", "Packs"),
    ("siem.html", "SIEM integration"),
    ("intel.html", "Threat intelligence"),
    ("review.html", "Review"),
    ("baseline.html", "Baselines"),
    ("ci.html", "CI and code scanning"),
    ("architecture.html", "Architecture"),
    ("limits.html", "Limits"),
    ("release.html", "Release"),
]


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir()
    shutil.copytree(STATIC, OUT / "static")
    pages = {path.name: path for path in sorted(DOCS.glob("*.md"))}
    (OUT / "index.html").write_text(render_home(pages), encoding="utf-8")
    (OUT / "404.html").write_text(
        page("Page not found", "<h1>Page not found</h1><p><a href=\"/\">Back to the docs home</a>.</p>", "404.html"),
        encoding="utf-8",
    )
    for name, path in pages.items():
        if name == "index.md":
            continue
        body = render_markdown(path.read_text(encoding="utf-8"))
        (OUT / name.replace(".md", ".html")).write_text(page(title_of(path), body, name.replace(".md", ".html")), encoding="utf-8")


def render_home(pages: dict[str, Path]) -> str:
    links = []
    for href, label in NAV[1:]:
        source = href.replace(".html", ".md")
        if source in pages or href == "index.html":
            links.append(f'<li><a href="/{href}">{html.escape(label)}</a></li>')
    body = f"""
    <p class="eyebrow">Documentation</p>
    <h1>MustQL</h1>
    <p class="lede">Query code as data with a readable pipeline language. Extract a repository into language-agnostic tables, then hunt with queries that read top to bottom.</p>
    <pre><code>Flows
| where SourceKind == "remote"
| where SinkCall in ("eval", "exec", "Function")
| where Sanitized == false
| project File, Function, Source, SinkCall, Path</code></pre>
    <p>The engine runs locally. Findings can go to Splunk, Microsoft Sentinel, Elastic, QRadar, CrowdStrike Falcon Next-Gen SIEM, or any webhook or syslog collector.</p>
    <h2>Install</h2>
    <pre><code>git clone https://github.com/rod-trent/MustQL.git
cd MustQL
python -m pip install -e .</code></pre>
    <p>Until the package is on PyPI:</p>
    <pre><code>python -m pip install "git+https://github.com/rod-trent/MustQL.git@v0.11.1"</code></pre>
    <h2>Docs</h2>
    <ul class="doc-list">{''.join(links)}</ul>
    <p><a href="https://github.com/rod-trent/MustQL">Source on GitHub</a></p>
    """
    return page("MustQL documentation", body, "index.html")


def page(title: str, body: str, current: str) -> str:
    nav = []
    for href, label in NAV:
        active = ' aria-current="page"' if href == current else ""
        nav.append(f'<a href="/{href}"{active}>{html.escape(label)}</a>')
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} · MustQL</title>
  <link rel="stylesheet" href="/static/site.css">
  <link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
</head>
<body>
  <header class="top">
    <a class="brand" href="/">MustQL</a>
    <a href="https://github.com/rod-trent/MustQL">GitHub</a>
  </header>
  <div class="layout">
    <nav class="nav" aria-label="Documentation">{''.join(nav)}</nav>
    <main>{body}</main>
  </div>
</body>
</html>
"""


def title_of(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return path.stem


def render_markdown(text: str) -> str:
    lines = text.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            fence = [line]
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                fence.append(lines[i])
                i += 1
            code = "\n".join(fence[1:])
            out.append(f"<pre><code>{html.escape(code)}</code></pre>")
            i += 1
            continue
        if re.match(r"^\|.+\|$", line) and i + 1 < len(lines) and re.match(r"^\|?\s*:?-{3,}", lines[i + 1]):
            rows = [line]
            i += 1
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(lines[i])
                i += 1
            out.append(render_table(rows))
            continue
        heading = re.match(r"^(#{1,3})\s+(.*)$", line)
        if heading:
            level = len(heading.group(1))
            out.append(f"<h{level}>{inline(heading.group(2))}</h{level}>")
            i += 1
            continue
        if re.match(r"^[-*]\s+", line):
            items = []
            while i < len(lines) and re.match(r"^[-*]\s+", lines[i]):
                items.append(f"<li>{inline(re.sub(r'^[-*]\s+', '', lines[i]))}</li>")
                i += 1
            out.append("<ul>" + "".join(items) + "</ul>")
            continue
        if re.match(r"^\d+\.\s+", line):
            items = []
            while i < len(lines) and re.match(r"^\d+\.\s+", lines[i]):
                items.append(f"<li>{inline(re.sub(r'^\d+\.\s+', '', lines[i]))}</li>")
                i += 1
            out.append("<ol>" + "".join(items) + "</ol>")
            continue
        if not line.strip():
            i += 1
            continue
        para = [line]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith(("#", "```", "|", "-", "*")) and not re.match(r"^\d+\.\s+", lines[i]):
            para.append(lines[i])
            i += 1
        out.append(f"<p>{inline(' '.join(para))}</p>")
    return "\n".join(out)


def render_table(rows: list[str]) -> str:
    def cells(row: str) -> list[str]:
        return [cell.strip() for cell in row.strip().strip("|").split("|")]

    header = cells(rows[0])
    body = [cells(row) for row in rows[2:]]
    head = "".join(f"<th>{inline(cell)}</th>" for cell in header)
    rendered = []
    for row in body:
        rendered.append("<tr>" + "".join(f"<td>{inline(cell)}</td>" for cell in row) + "</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(rendered)}</tbody></table>"


def inline(text: str) -> str:
    parts: list[str] = []
    pattern = re.compile(r"`([^`]+)`|\[([^\]]+)\]\(([^)]+)\)|\*\*([^*]+)\*\*")
    pos = 0
    for match in pattern.finditer(text):
        parts.append(html.escape(text[pos:match.start()]))
        if match.group(1) is not None:
            parts.append(f"<code>{html.escape(match.group(1))}</code>")
        elif match.group(2) is not None:
            parts.append(f'<a href="{html.escape(rewrite_href(match.group(3)), quote=True)}">{inline(match.group(2))}</a>')
        else:
            parts.append(f"<strong>{html.escape(match.group(4))}</strong>")
        pos = match.end()
    parts.append(html.escape(text[pos:]))
    return "".join(parts)


def rewrite_href(href: str) -> str:
    if href.startswith(("http://", "https://", "#", "mailto:")):
        return href
    path, frag = href, ""
    if "#" in href:
        path, frag = href.split("#", 1)
        frag = "#" + frag
    if path.endswith(".md"):
        path = path[:-3] + ".html"
    if path.startswith("docs/"):
        path = path[5:]
    if path and not path.startswith("/"):
        path = "/" + path
    return path + frag


if __name__ == "__main__":
    main()
