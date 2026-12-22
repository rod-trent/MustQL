"""Normalize findings and export or send them to SIEMs."""

from __future__ import annotations

import json
import os
import socket
import ssl
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib import error, request

from mustql import __version__

FORMATS = ("json", "ndjson", "cef", "leef", "ocsf", "ecs", "syslog", "sarif", "hec")
DESTINATIONS = (
    "file",
    "webhook",
    "syslog",
    "splunk",
    "elastic",
    "sentinel",
    "qradar",
    "crowdstrike",
)

CROWDSTRIKE_INGEST_HOSTS = {
    "us-1": "ingest.us-1.crowdstrike.com",
    "us1": "ingest.us-1.crowdstrike.com",
    "us-2": "ingest.us-2.crowdstrike.com",
    "us2": "ingest.us-2.crowdstrike.com",
    "eu-1": "ingest.eu-1.crowdstrike.com",
    "eu1": "ingest.eu-1.crowdstrike.com",
    "us-gov-1": "ingest.laggar.gcw.crowdstrike.com",
    "usgov1": "ingest.laggar.gcw.crowdstrike.com",
}

SEVERITY_ID = {
    "note": 1,
    "low": 2,
    "warning": 3,
    "medium": 3,
    "error": 4,
    "high": 4,
    "critical": 5,
}
CEF_SEVERITY = {
    "note": 3,
    "low": 4,
    "warning": 5,
    "medium": 6,
    "error": 8,
    "high": 8,
    "critical": 10,
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_findings(
    findings: list[dict],
    *,
    repo: str = "",
    pack: str = "security",
    scan_id: str | None = None,
) -> list[dict]:
    scan_id = scan_id or str(uuid.uuid4())
    stamp = utc_now()
    events = []
    for finding in findings:
        severity = str(finding.get("Severity") or "warning").lower()
        events.append(
            {
                "time": stamp,
                "tool": "MustQL",
                "tool_version": __version__,
                "scan_id": scan_id,
                "repo": repo,
                "pack": pack,
                "rule_id": finding.get("RuleId") or "",
                "rule_name": finding.get("RuleName") or "",
                "severity": severity,
                "severity_id": SEVERITY_ID.get(severity, 3),
                "message": finding.get("Message") or "",
                "file": finding.get("File") or "",
                "line": finding.get("Line") or "",
                "function": finding.get("Function") or "",
                "path": finding.get("Path") or "",
                "cwe": finding.get("Cwe") or "",
                "cve": finding.get("Cve") or "",
                "RuleId": finding.get("RuleId") or "",
            }
        )
    return events


def render_events(events: list[dict], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(events, indent=2, default=str)
    if fmt == "ndjson":
        return "\n".join(json.dumps(event, default=str) for event in events)
    if fmt == "cef":
        return "\n".join(to_cef(event) for event in events)
    if fmt == "leef":
        return "\n".join(to_leef(event) for event in events)
    if fmt == "ocsf":
        return json.dumps([to_ocsf(event) for event in events], indent=2, default=str)
    if fmt == "ecs":
        return json.dumps([to_ecs(event) for event in events], indent=2, default=str)
    if fmt == "syslog":
        return "\n".join(to_syslog(event) for event in events)
    if fmt == "hec":
        return "\n".join(json.dumps(to_hec(event), default=str) for event in events)
    raise ValueError(f"Unknown SIEM format '{fmt}'.")


def to_cef(event: dict) -> str:
    severity = CEF_SEVERITY.get(event["severity"], 5)
    extension = {
        "rt": event["time"],
        "externalId": event["scan_id"],
        "filePath": event["file"],
        "fname": event["file"],
        "cs1": event["function"],
        "cs1Label": "Function",
        "cs2": event["path"],
        "cs2Label": "FlowPath",
        "cs3": event["repo"],
        "cs3Label": "Repository",
        "cs4": event.get("cwe") or "",
        "cs4Label": "CWE",
        "cs5": event.get("cve") or "",
        "cs5Label": "CVE",
        "cn1": event["line"],
        "cn1Label": "Line",
        "msg": event["message"],
        "cat": "code-scan",
    }
    return (
        "CEF:0|MustQL|MustQL|{version}|{rule}|{name}|{severity}|{ext}".format(
            version=_cef_escape(__version__, header=True),
            rule=_cef_escape(event["rule_id"], header=True),
            name=_cef_escape(event["rule_name"] or event["rule_id"], header=True),
            severity=severity,
            ext=_cef_extension(extension),
        )
    )


def to_leef(event: dict) -> str:
    severity = CEF_SEVERITY.get(event["severity"], 5)
    fields = {
        "devTime": event["time"],
        "sev": severity,
        "cat": "code-scan",
        "ruleId": event["rule_id"],
        "ruleName": event["rule_name"],
        "filePath": event["file"],
        "line": event["line"],
        "function": event["function"],
        "flowPath": event["path"],
        "repo": event["repo"],
        "msg": event["message"],
        "cwe": event.get("cwe") or "",
        "cve": event.get("cve") or "",
        "scanId": event["scan_id"],
    }
    payload = "^".join(f"{key}={_leef_escape(value)}" for key, value in fields.items())
    return (
        f"LEEF:2.0|MustQL|MustQL|{__version__}|{event['rule_id']}|^|{payload}"
    )


def to_ocsf(event: dict) -> dict[str, Any]:
    return {
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "severity_id": event["severity_id"],
        "severity": event["severity"],
        "time": event["time"],
        "message": event["message"],
        "metadata": {
            "version": "1.3.0",
            "product": {
                "name": "MustQL",
                "vendor_name": "MustQL",
                "version": __version__,
            },
            "uid": event["scan_id"],
        },
        "finding_info": {
            "uid": f"{event['scan_id']}:{event['rule_id']}:{event['file']}:{event['line']}",
            "title": event["rule_name"] or event["rule_id"],
            "desc": event["message"],
            "types": ["Static Code Analysis"],
        },
        "file": {"path": event["file"], "name": event["file"]},
        "resources": [{"name": event["repo"], "type": "repository"}],
        "unmapped": {
            "rule_id": event["rule_id"],
            "function": event["function"],
            "line": event["line"],
            "path": event["path"],
            "pack": event["pack"],
            "cwe": event.get("cwe") or "",
            "cve": event.get("cve") or "",
        },
        "vulnerabilities": [
            {
                "cve": {"uid": event.get("cve") or ""},
                "cwe": {"uid": event.get("cwe") or ""},
            }
        ]
        if event.get("cve") or event.get("cwe")
        else [],
    }


def to_ecs(event: dict) -> dict[str, Any]:
    return {
        "@timestamp": event["time"],
        "event": {
            "kind": "alert",
            "category": ["vulnerability"],
            "type": ["info"],
            "module": "mustql",
            "dataset": "mustql.finding",
            "id": event["scan_id"],
            "severity": event["severity_id"],
        },
        "rule": {
            "id": event["rule_id"],
            "name": event["rule_name"],
            "description": event["message"],
        },
        "file": {"path": event["file"]},
        "log": {"logger": "mustql"},
        "message": event["message"],
        "vulnerability": {
            "id": event.get("cve") or event["rule_id"],
            "severity": event["severity"],
            "description": event["message"],
            "classification": event.get("cwe") or "",
        },
        "observer": {"product": "MustQL", "vendor": "MustQL", "version": __version__},
        "mustql": {
            "repo": event["repo"],
            "pack": event["pack"],
            "function": event["function"],
            "line": event["line"],
            "path": event["path"],
        },
    }


def to_syslog(event: dict) -> str:
    priority = 131 if event["severity"] in {"error", "high", "critical"} else 133
    host = socket.gethostname() or "mustql"
    return f"<{priority}>1 {event['time']} {host} MustQL - - - {to_cef(event)}"


def to_hec(event: dict) -> dict[str, Any]:
    payload = {key: value for key, value in event.items() if key != "RuleId"}
    return {
        "time": _epoch_seconds(event.get("time")),
        "host": socket.gethostname() or "mustql",
        "source": "mustql",
        "sourcetype": "mustql:finding",
        "event": payload,
    }


def crowdstrike_hec_url(url: str | None = None) -> str:
    endpoint = (url or os.environ.get("MUSTQL_CROWDSTRIKE_HEC_URL") or "").strip()
    if not endpoint:
        url_key = os.environ.get("MUSTQL_CROWDSTRIKE_URL_KEY", "").strip()
        region = os.environ.get("MUSTQL_CROWDSTRIKE_REGION", "us-1").strip().lower()
        host = CROWDSTRIKE_INGEST_HOSTS.get(region)
        if url_key and host:
            endpoint = f"https://{url_key}.{host}/services/collector"
    if not endpoint:
        raise ValueError(
            "Set --url, MUSTQL_CROWDSTRIKE_HEC_URL, or MUSTQL_CROWDSTRIKE_URL_KEY."
        )
    endpoint = endpoint.rstrip("/")
    if endpoint.endswith("/services/collector/raw") or endpoint.endswith("/services/collector"):
        return endpoint
    if endpoint.endswith("/services/collector/event"):
        return endpoint[: -len("/event")]
    return f"{endpoint}/services/collector"


def send_events(
    events: list[dict],
    destination: str,
    *,
    fmt: str | None = None,
    output: str | None = None,
    url: str | None = None,
) -> dict[str, Any]:
    destination = destination.lower()
    if destination not in DESTINATIONS:
        raise ValueError(f"Unknown destination '{destination}'.")
    if destination == "file":
        if not output:
            raise ValueError("Sending to file requires --out.")
        chosen = fmt or "ndjson"
        PathWrite(output, render_events(events, chosen) + ("\n" if events else ""))
        return {"destination": "file", "path": output, "count": len(events), "format": chosen}
    if destination == "webhook":
        endpoint = url or os.environ.get("MUSTQL_WEBHOOK_URL")
        if not endpoint:
            raise ValueError("Set --url or MUSTQL_WEBHOOK_URL.")
        payload = render_events(events, fmt or "json").encode("utf-8")
        _http_post(endpoint, payload, {"Content-Type": "application/json"})
        return {"destination": "webhook", "url": endpoint, "count": len(events)}
    if destination in {"syslog", "qradar"}:
        host = os.environ.get("MUSTQL_SYSLOG_HOST", "127.0.0.1")
        port = int(os.environ.get("MUSTQL_SYSLOG_PORT", "514"))
        proto = os.environ.get("MUSTQL_SYSLOG_PROTO", "udp").lower()
        lines = [to_syslog(event) if destination == "syslog" else to_leef(event) for event in events]
        _syslog_send(lines, host, port, proto)
        return {"destination": destination, "host": host, "port": port, "count": len(events)}
    if destination == "splunk":
        endpoint = url or os.environ.get("MUSTQL_SPLUNK_HEC_URL")
        token = os.environ.get("MUSTQL_SPLUNK_HEC_TOKEN")
        if not endpoint or not token:
            raise ValueError("Set MUSTQL_SPLUNK_HEC_URL and MUSTQL_SPLUNK_HEC_TOKEN.")
        body = "\n".join(
            json.dumps({"event": event, "sourcetype": "mustql:finding", "source": "mustql"})
            for event in events
        ).encode("utf-8")
        _http_post(endpoint, body, {"Authorization": f"Splunk {token}", "Content-Type": "application/json"})
        return {"destination": "splunk", "url": endpoint, "count": len(events)}
    if destination == "elastic":
        endpoint = (url or os.environ.get("MUSTQL_ELASTIC_URL") or "").rstrip("/")
        index = os.environ.get("MUSTQL_ELASTIC_INDEX", "mustql-findings")
        api_key = os.environ.get("MUSTQL_ELASTIC_API_KEY")
        if not endpoint:
            raise ValueError("Set --url or MUSTQL_ELASTIC_URL.")
        lines = []
        for event in events:
            lines.append(json.dumps({"index": {"_index": index}}))
            lines.append(json.dumps(to_ecs(event)))
        headers = {"Content-Type": "application/x-ndjson"}
        if api_key:
            headers["Authorization"] = f"ApiKey {api_key}"
        _http_post(f"{endpoint}/_bulk", ("\n".join(lines) + "\n").encode("utf-8"), headers)
        return {"destination": "elastic", "url": endpoint, "index": index, "count": len(events)}
    if destination == "sentinel":
        dce = (url or os.environ.get("MUSTQL_SENTINEL_DCE") or "").rstrip("/")
        dcr = os.environ.get("MUSTQL_SENTINEL_DCR")
        stream = os.environ.get("MUSTQL_SENTINEL_STREAM", "Custom-MustQLFindings_CL")
        token = os.environ.get("MUSTQL_SENTINEL_TOKEN") or _azure_token()
        if not dce or not dcr or not token:
            raise ValueError(
                "Set MUSTQL_SENTINEL_DCE, MUSTQL_SENTINEL_DCR, and MUSTQL_SENTINEL_TOKEN "
                "or Azure client credentials."
            )
        endpoint = f"{dce}/dataCollectionRules/{dcr}/streams/{stream}?api-version=2023-01-01"
        payload = json.dumps(events, default=str).encode("utf-8")
        _http_post(
            endpoint,
            payload,
            {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        return {"destination": "sentinel", "stream": stream, "count": len(events)}
    if destination == "crowdstrike":
        endpoint = crowdstrike_hec_url(url)
        token = os.environ.get("MUSTQL_CROWDSTRIKE_HEC_TOKEN")
        if not token:
            raise ValueError("Set MUSTQL_CROWDSTRIKE_HEC_TOKEN.")
        body = render_events(events, "hec").encode("utf-8")
        _http_post(
            endpoint,
            body,
            {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )
        return {"destination": "crowdstrike", "url": endpoint, "count": len(events)}
    raise ValueError(f"Unknown destination '{destination}'.")


def PathWrite(path: str, text: str) -> None:
    from pathlib import Path

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def _epoch_seconds(stamp: Any) -> float:
    text = str(stamp or "")
    if not text:
        return datetime.now(timezone.utc).timestamp()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed.timestamp()
    except ValueError:
        return datetime.now(timezone.utc).timestamp()


def _cef_escape(value: Any, header: bool = False) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\\", "\\\\")
    if header:
        return text.replace("|", "\\|")
    return text.replace("=", "\\=").replace("\n", "\\n")


def _cef_extension(fields: dict[str, Any]) -> str:
    parts = []
    for key, value in fields.items():
        if value in (None, ""):
            continue
        parts.append(f"{key}={_cef_escape(value)}")
    return " ".join(parts)


def _leef_escape(value: Any) -> str:
    return "" if value is None else str(value).replace("^", "\\^")


def _http_post(url: str, body: bytes, headers: dict[str, str]) -> None:
    req = request.Request(url, data=body, headers=headers, method="POST")
    context = ssl.create_default_context()
    try:
        with request.urlopen(req, timeout=20, context=context) as resp:
            if resp.status >= 300:
                raise RuntimeError(f"SIEM endpoint returned HTTP {resp.status}.")
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"SIEM endpoint returned HTTP {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise RuntimeError(f"Could not reach SIEM endpoint: {exc.reason}") from exc


def _syslog_send(lines: list[str], host: str, port: int, proto: str) -> None:
    if proto == "tcp":
        with socket.create_connection((host, port), timeout=10) as sock:
            for line in lines:
                sock.sendall((line + "\n").encode("utf-8"))
        return
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for line in lines:
            sock.sendto(line.encode("utf-8"), (host, port))
    finally:
        sock.close()


def _azure_token() -> str:
    tenant = os.environ.get("MUSTQL_AZURE_TENANT_ID")
    client_id = os.environ.get("MUSTQL_AZURE_CLIENT_ID")
    client_secret = os.environ.get("MUSTQL_AZURE_CLIENT_SECRET")
    if not tenant or not client_id or not client_secret:
        return ""
    body = (
        f"grant_type=client_credentials&client_id={client_id}"
        f"&client_secret={client_secret}"
        "&scope=https%3A%2F%2Fmonitor.azure.com%2F.default"
    ).encode("utf-8")
    req = request.Request(
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with request.urlopen(req, timeout=20) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return str(payload.get("access_token") or "")
