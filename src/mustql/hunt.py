"""Turn a plain security request into a MustQL query."""

from __future__ import annotations

import re

TABLES = {
    "files",
    "functions",
    "classes",
    "parameters",
    "calls",
    "arguments",
    "calledges",
    "imports",
    "assignments",
    "returns",
    "literals",
    "comments",
    "sources",
    "sinks",
    "sanitizers",
    "flows",
    "dependencies",
    "threats",
    "accesses",
    "branches",
    "guards",
    "routes",
    "workflows",
    "docker",
    "shell",
    "iac",
}


def looks_like_query(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return False
    if "|" in stripped or stripped.lower().startswith(("let ", "fn ", "union ", "search ", "flow ")):
        return True
    first = re.split(r"\s+", stripped, maxsplit=1)[0].strip("();").lower()
    return first in TABLES


def hunt_query(text: str) -> str:
    request = " ".join(text.lower().split())
    if not request:
        raise ValueError("Provide a hunt request.")

    if _has(request, "unpinned", "latest tag", "action pin", "mutable tag"):
        return (
            'Workflows | where Uses != "" | where not (Uses contains "@") '
            'or Uses endswith "@main" or Uses endswith "@master" or Uses endswith "@latest" '
            "| project File, Job, Uses, StartLine"
        )
    if _has(request, "curl", "pipe to shell", "piped to a shell", "download and run"):
        return (
            'Shell | where Text contains "curl" and (Text contains "| bash" or Text contains "| sh") '
            "| project File, Command, Text, StartLine"
        )
    if _has(request, "privileged"):
        return (
            'Iac | where Value contains "privileged" | project File, Kind, Name, Value, StartLine'
        )
    if _has(request, "public", "0.0.0.0", "open cidr", "public-read", "exposed"):
        return (
            'Iac | where Value contains "public-read" or Value contains "0.0.0.0/0" '
            'or Value contains "publicly_accessible" or Value contains "0.0.0.0" '
            "| project File, Kind, Name, Value, StartLine"
        )
    if _has(request, "secret", "password", "api key", "token", "private key"):
        return (
            'Literals | where Kind == "string" | where Value matches '
            '"(?i)(api[_-]?key|secret|password|token|AKIA[0-9A-Z]{16}|BEGIN (RSA |OPENSSH )?PRIVATE KEY)" '
            "| project File, Function, Value, StartLine"
        )
    if _has(request, "cve", "vulnerab", "advisory", "dependency"):
        return "Threats | project ThreatId, Package, Version, Severity, Reachable, Summary"
    if _has(request, "sql"):
        return _flow_query("sql", request)
    if _has(request, "command", "shell injection", "os command", "rce"):
        return _flow_query("command", request)
    if _has(request, "xss", "html", "innerhtml"):
        return _flow_query("html", request)
    if _has(request, "ssrf"):
        return _flow_query("ssrf", request)
    if _has(request, "ssti", "template"):
        return _flow_query("ssti", request)
    if _has(request, "xxe", "xml"):
        return _flow_query("xxe", request)
    if _has(request, "path traversal", "file read", "directory traversal"):
        return _flow_query("path", request)
    if _has(request, "deserial"):
        return _flow_query("deserialize", request)
    if _has(request, "eval", "code injection", "exec"):
        return _flow_query("code", request)
    if _has(request, "auth", "guard", "unauthenticated", "missing auth"):
        return (
            "Routes | join kind=inner (Flows | where Sanitized == false) on FunctionId "
            "| join kind=leftanti (Guards) on FunctionId "
            "| project File, Function, Method, Path, SinkCall, StartLine"
        )
    if _has(request, "docker", "container", "root user"):
        return 'Docker | where Instruction == "USER" or Value contains "privileged" | project File, Stage, Instruction, Value, StartLine'
    if _has(request, "kubernetes", "k8s", "helm", "pod"):
        return 'Iac | where Kind in ("kubernetes", "helm") | project File, Kind, Name, Value, StartLine'
    return (
        'Flows | where Sanitized == false | project File, Function, Source, SinkCall, Path, StartLine'
    )


def _flow_query(kind: str, request: str) -> str:
    remote = ' | where SourceKind == "remote"' if _has(request, "remote", "request", "user input", "untrusted") else ""
    return (
        f'Flows | where SinkKind == "{kind}"{remote} | where Sanitized == false '
        "| project File, Function, Source, SinkCall, Path, StartLine"
    )


def _has(request: str, *needles: str) -> bool:
    return any(needle in request for needle in needles)
