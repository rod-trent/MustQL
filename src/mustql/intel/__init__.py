"""Threat intelligence and CVE matching for MustQL."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any
from urllib import error, parse, request

from mustql.resolve import import_names_for_package
from mustql.store import read_meta, replace_table, table_rows

OSV_QUERYBATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 100

RULE_CWES: dict[str, list[str]] = {
    "mustql/remote-to-eval": ["CWE-94", "CWE-95"],
    "mustql/dangerous-eval": ["CWE-95"],
    "mustql/remote-to-command": ["CWE-78"],
    "mustql/command-sinks": ["CWE-78"],
    "mustql/remote-to-sql": ["CWE-89"],
    "mustql/dangerous-deserialize": ["CWE-502"],
    "mustql/missing-authz": ["CWE-862"],
    "mustql/remote-to-path": ["CWE-22"],
    "mustql/remote-to-html": ["CWE-79"],
    "mustql/remote-to-ssrf": ["CWE-918"],
    "mustql/remote-to-ssti": ["CWE-1336"],
    "mustql/remote-to-xxe": ["CWE-611"],
    "mustql/remote-to-redirect": ["CWE-601"],
    "mustql/remote-to-html": ["CWE-79"],
    "mustql/hardcoded-secret": ["CWE-798"],
    "mustql/insecure-crypto": ["CWE-328"],
    "mustql/insecure-tls": ["CWE-295"],
    "mustql/unpinned-action": ["CWE-829"],
    "mustql/curl-pipe-shell": ["CWE-494"],
    "mustql/privileged-container": ["CWE-250"],
    "mustql/docker-root-user": ["CWE-250"],
    "mustql/public-exposure": ["CWE-284"],
    "mustql/django-mark-safe": ["CWE-79"],
    "mustql/flask-ssti": ["CWE-1336"],
    "mustql/express-send": ["CWE-79"],
    "mustql/spring-jdbc": ["CWE-89"],
    "mustql/aspnet-sql": ["CWE-89"],
    "mustql/rails-html-safe": ["CWE-79"],
    "mustql/laravel-raw-sql": ["CWE-89"],
    "mustql/k8s-privileged": ["CWE-250"],
    "mustql/cloud-public": ["CWE-284"],
    "mustql/ansible-shell": ["CWE-78"],
    "mustql/jwt-decode": ["CWE-347"],
    "mustql/unguarded-code-sink": ["CWE-306"],
}

RULE_FIXES: dict[str, str] = {
    "mustql/remote-to-eval": "Replace eval or exec with a parser or an allow-listed operation.",
    "mustql/dangerous-eval": "Remove eval or exec, or confine it to a constant expression.",
    "mustql/remote-to-command": "Pass command arguments as a list and avoid a shell.",
    "mustql/command-sinks": "Avoid shell execution, or allow-list the command and arguments.",
    "mustql/remote-to-sql": "Use bound parameters instead of string-built SQL.",
    "mustql/dangerous-deserialize": "Load data with a safe parser such as json or yaml.safe_load.",
    "mustql/missing-authz": "Add an authentication or permission guard before the sink.",
    "mustql/remote-to-path": "Resolve the path under a fixed root and reject parent segments.",
    "mustql/remote-to-html": "Escape or sanitize HTML before writing it to the response.",
    "mustql/remote-to-ssrf": "Allow-list outbound hosts and block link-local and metadata addresses.",
    "mustql/remote-to-ssti": "Render a fixed template and pass input as data.",
    "mustql/remote-to-xxe": "Disable external entities in the XML parser.",
    "mustql/remote-to-redirect": "Allow-list redirect targets.",
    "mustql/hardcoded-secret": "Move the secret to a vault or environment variable and rotate it.",
    "mustql/insecure-crypto": "Use a current password hash or AEAD cipher.",
    "mustql/insecure-tls": "Enable certificate verification.",
    "mustql/unpinned-action": "Pin the action to a commit SHA or an immutable version tag.",
    "mustql/curl-pipe-shell": "Download a pinned artifact and verify its checksum before running it.",
    "mustql/privileged-container": "Drop privileged mode and unnecessary capabilities.",
    "mustql/docker-root-user": "Create a non-root user and set USER to that account.",
    "mustql/public-exposure": "Restrict the ACL, CIDR, or published port to the required principals.",
    "mustql/django-mark-safe": "Escape the value, or mark safe only a constant string.",
    "mustql/flask-ssti": "Use render_template with a fixed template name.",
    "mustql/express-send": "Escape HTML before sending request data.",
    "mustql/spring-jdbc": "Use bound parameters in the JDBC query.",
    "mustql/aspnet-sql": "Use SqlParameter values instead of concatenated SQL.",
    "mustql/rails-html-safe": "Leave the value escaped unless it is a trusted constant.",
    "mustql/laravel-raw-sql": "Use query bindings instead of raw SQL.",
    "mustql/k8s-privileged": "Set privileged to false and disable hostNetwork unless it is required.",
    "mustql/cloud-public": "Limit the exposed range or public access setting.",
    "mustql/ansible-shell": "Prefer a module over shell, and quote or avoid untrusted input.",
    "mustql/jwt-decode": "Verify the signature, algorithm, issuer, and audience.",
    "mustql/unguarded-code-sink": "Add a guard, or stop passing untrusted input to the code sink.",
}


def cwes_for_rule(rule_id: str) -> list[str]:
    return list(RULE_CWES.get(rule_id, []))


def enrich_finding(finding: dict) -> dict:
    enriched = dict(finding)
    cwes = cwes_for_rule(str(finding.get("RuleId") or ""))
    if cwes and not enriched.get("Cwe"):
        enriched["Cwe"] = ",".join(cwes)
    else:
        enriched["Cwe"] = enriched.get("Cwe") or ""
    enriched["Cve"] = finding.get("Cve") or ""
    catalog = load_cwe_catalog()
    first_cwe = str(enriched["Cwe"]).split(",")[0]
    enriched["CweName"] = catalog.get(first_cwe, finding.get("CweName") or "")
    enriched["Fix"] = finding.get("Fix") or RULE_FIXES.get(str(finding.get("RuleId") or ""), "")
    return enriched


def load_cwe_catalog() -> dict[str, str]:
    raw = resources.files("mustql.intel").joinpath("cwe.json").read_text(encoding="utf-8")
    return json.loads(raw)


def load_local_intel(path: Path | None) -> dict[str, Any]:
    if path is None or not path.exists():
        return {"advisories": [], "packages": [], "indicators": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "advisories": list(data.get("advisories") or []),
        "packages": list(data.get("packages") or []),
        "indicators": list(data.get("indicators") or []),
    }


def default_intel_paths(root: Path) -> list[Path]:
    return [
        root / ".mustql" / "intel.json",
        root / "mustql-intel.json",
    ]


def resolve_intel_file(root: Path, intel_file: str | Path | None = None) -> Path | None:
    if intel_file:
        path = Path(intel_file)
        return path if path.exists() else path
    for candidate in default_intel_paths(root):
        if candidate.exists():
            return candidate
    return None


def cache_path_for(root: Path) -> Path:
    return root / ".mustql" / "intel-cache.json"


def load_cache(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"updated": "", "vulns": {}, "seen": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        "updated": data.get("updated") or "",
        "vulns": dict(data.get("vulns") or {}),
        "seen": list(data.get("seen") or []),
    }


def save_cache(path: Path, cache: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def query_osv(
    dependencies: list[dict],
    cache: dict[str, Any] | None = None,
    timeout: int = 20,
) -> list[dict]:
    cache = cache if cache is not None else {"vulns": {}}
    indexed = [dep for dep in dependencies if dep.get("Name")]
    if not indexed:
        return []
    matches: list[tuple[dict, str, str]] = []
    for start in range(0, len(indexed), BATCH_SIZE):
        chunk = indexed[start : start + BATCH_SIZE]
        queries = []
        for dep in chunk:
            query: dict[str, Any] = {
                "package": {"name": dep["Name"], "ecosystem": dep["Ecosystem"]},
            }
            if dep.get("Version"):
                query["version"] = dep["Version"]
            queries.append(query)
        body = _http_json("POST", OSV_QUERYBATCH, {"queries": queries}, timeout=timeout)
        results = body.get("results") or []
        pending = []
        for dep, result in zip(chunk, results):
            for vuln in result.get("vulns") or []:
                matches.append((dep, str(vuln.get("id") or ""), str(vuln.get("modified") or "")))
            token = result.get("next_page_token")
            if token:
                pending.append((dep, token))
        while pending:
            dep, token = pending.pop(0)
            query = {
                "package": {"name": dep["Name"], "ecosystem": dep["Ecosystem"]},
                "page_token": token,
            }
            if dep.get("Version"):
                query["version"] = dep["Version"]
            page = _http_json("POST", OSV_QUERYBATCH, {"queries": [query]}, timeout=timeout)
            result = (page.get("results") or [{}])[0]
            for vuln in result.get("vulns") or []:
                matches.append((dep, str(vuln.get("id") or ""), str(vuln.get("modified") or "")))
            if result.get("next_page_token"):
                pending.append((dep, result["next_page_token"]))
    threats = []
    hydrated: dict[str, dict] = dict(cache.get("vulns") or {})
    for dep, vuln_id, modified in matches:
        if not vuln_id:
            continue
        cached = hydrated.get(vuln_id)
        if not cached or (modified and cached.get("modified") != modified):
            try:
                cached = fetch_osv_vuln(vuln_id, timeout=timeout)
            except RuntimeError:
                cached = {"id": vuln_id, "modified": modified, "summary": vuln_id, "aliases": []}
            hydrated[vuln_id] = cached
        threats.append(_threat_from_osv(dep, cached))
    cache["vulns"] = hydrated
    return threats


def fetch_osv_vuln(vuln_id: str, timeout: int = 20) -> dict:
    url = OSV_VULN.format(id=parse.quote(vuln_id, safe=""))
    return _http_json("GET", url, None, timeout=timeout)


def match_local_intel(
    dependencies: list[dict],
    imports: list[dict],
    intel: dict[str, Any],
) -> list[dict]:
    threats = []
    dep_index = {(d["Ecosystem"].lower(), d["Name"].lower()): d for d in dependencies}
    for advisory in intel.get("advisories") or []:
        key = (
            str(advisory.get("ecosystem") or "").lower(),
            str(advisory.get("package") or "").lower(),
        )
        dep = dep_index.get(key)
        if not dep:
            continue
        versions = [str(v) for v in advisory.get("versions") or []]
        if versions and dep.get("Version") and dep["Version"] not in versions:
            continue
        threats.append(
            _threat(
                kind="cve",
                ident=_preferred_id(advisory),
                aliases=advisory.get("aliases") or [advisory.get("id")],
                severity=str(advisory.get("severity") or "high"),
                summary=str(advisory.get("summary") or advisory.get("id") or "Local advisory"),
                file=dep.get("File") or "",
                package=dep["Name"],
                version=dep.get("Version") or "",
                ecosystem=dep["Ecosystem"],
                source="local-intel",
                cwe=",".join(advisory.get("cwe") or []),
                published=str(advisory.get("published") or ""),
                modified=str(advisory.get("modified") or ""),
                apis=advisory.get("apis") or [],
            )
        )
    for package in intel.get("packages") or []:
        key = (
            str(package.get("ecosystem") or "").lower(),
            str(package.get("name") or "").lower(),
        )
        dep = dep_index.get(key)
        if not dep:
            continue
        threats.append(
            _threat(
                kind="malicious-package",
                ident=str(package.get("id") or f"intel/{dep['Name']}"),
                aliases=[],
                severity=str(package.get("severity") or "critical"),
                summary=str(package.get("reason") or "Package matched threat intelligence."),
                file=dep.get("File") or "",
                package=dep["Name"],
                version=dep.get("Version") or "",
                ecosystem=dep["Ecosystem"],
                source="local-intel",
                cwe="",
                published=str(package.get("published") or ""),
                modified=str(package.get("modified") or ""),
            )
        )
    import_names = set()
    import_files: dict[str, str] = {}
    for row in imports:
        for value in (row.get("Module"), row.get("Name")):
            if not value:
                continue
            text = str(value)
            import_names.add(text.split(".")[0].lower())
            import_names.add(text.lower())
            import_files.setdefault(text.split(".")[0].lower(), str(row.get("File") or ""))
            import_files.setdefault(text.lower(), str(row.get("File") or ""))
    for indicator in intel.get("indicators") or []:
        value = str(indicator.get("value") or "").lower()
        if indicator.get("kind") == "import" and value in import_names:
            threats.append(
                _threat(
                    kind="indicator",
                    ident=str(indicator.get("id") or f"intel/{value}"),
                    aliases=[],
                    severity=str(indicator.get("severity") or "high"),
                    summary=str(indicator.get("summary") or f"Import matched indicator {value}."),
                    file=import_files.get(value, ""),
                    package=value,
                    version="",
                    ecosystem="",
                    source="local-intel",
                    cwe="",
                    published=str(indicator.get("published") or ""),
                    modified=str(indicator.get("modified") or ""),
                )
            )
    return threats


def threats_to_findings(threats: list[dict]) -> list[dict]:
    findings = []
    catalog = load_cwe_catalog()
    for threat in threats:
        cwe = threat.get("Cwe") or ""
        cwe_name = catalog.get(cwe.split(",")[0], "") if cwe else ""
        message = threat.get("Summary") or threat.get("ThreatId")
        if threat.get("Package"):
            message = f"{message} [{threat.get('Package')} {threat.get('Version')}]".strip()
        if threat.get("Reachable") in {True, "true", "True", 1}:
            message = f"{message} Reachable: {threat.get('Evidence') or 'yes'}."
        else:
            message = f"{message} Reachable: no matching import or call."
        if threat.get("ApiReachable") in {True, "true", "True", 1}:
            message = f"{message} API reachable: {threat.get('ApiEvidence') or 'yes'}."
        elif threat.get("ApiEvidence") == "" and apis_for_threat(threat):
            message = f"{message} API reachable: no matching vulnerable API call."
        findings.append(
            {
                "RuleId": threat.get("ThreatId") or "mustql/threat",
                "RuleName": threat.get("ThreatId") or "Threat intelligence match",
                "Severity": _severity_label(threat.get("Severity")),
                "Message": message,
                "File": threat.get("File") or "",
                "Line": "",
                "Function": "",
                "Path": threat.get("Aliases") or "",
                "Cwe": cwe,
                "Cve": _first_cve(threat),
                "CweName": cwe_name,
            }
        )
    return findings


def update_intel(
    db_path: Path,
    *,
    offline: bool = False,
    intel_file: str | Path | None = None,
) -> dict[str, Any]:
    meta = read_meta(db_path)
    root = Path(str(meta.get("root") or db_path.parent.parent))
    dependencies = table_rows(db_path, "Dependencies")
    imports = table_rows(db_path, "Imports")
    cache_file = cache_path_for(root)
    cache = load_cache(cache_file)
    previous_seen = set(cache.get("seen") or [])
    local_path = resolve_intel_file(root, intel_file)
    local = load_local_intel(local_path)
    threats: list[dict] = []
    source = "offline"
    if not offline:
        threats.extend(query_osv(dependencies, cache=cache))
        source = "osv"
        save_cache(
            cache_file,
            {
                "updated": _utc_now(),
                "vulns": cache.get("vulns") or {},
                "seen": sorted(
                    {
                        *(cache.get("seen") or []),
                        *[threat["ThreatId"] for threat in threats],
                    }
                ),
            },
        )
    elif cache.get("vulns"):
        # Rebuild OSV matches from cached records by package name when possible.
        threats.extend(_threats_from_cached_vulns(dependencies, cache))
        source = "cache"
    threats.extend(match_local_intel(dependencies, imports, local))
    threats = _dedupe_threats(threats)
    first_seen = _utc_now()
    previous_ids = {row.get("ThreatId") for row in table_rows(db_path, "Threats")}
    rows = []
    new_ids = []
    for threat in threats:
        ident = threat["ThreatId"]
        if ident not in previous_seen and ident not in previous_ids:
            new_ids.append(ident)
        threat["FirstSeen"] = first_seen if ident in new_ids or not previous_seen else (
            cache.get("updated") or first_seen
        )
        rows.append(threat)
    mark_reachability(db_path, rows)
    replace_table(db_path, "Threats", rows)
    return {
        "database": str(db_path),
        "source": source,
        "offline": offline,
        "intel_file": str(local_path) if local_path else "",
        "dependencies": len(dependencies),
        "threats": len(rows),
        "new": sorted(set(new_ids)),
        "cache": str(cache_file),
    }


def persist_threats(db_path: Path, threats: list[dict]) -> None:
    mark_reachability(db_path, threats)
    replace_table(db_path, "Threats", threats)


def mark_reachability(db_path: Path, threats: list[dict]) -> None:
    imports = table_rows(db_path, "Imports")
    calls = table_rows(db_path, "Calls")
    for threat in threats:
        package = str(threat.get("Package") or "")
        names = import_names_for_package(package) if package else set()
        evidence: list[str] = []
        for row in imports:
            tokens = _import_tokens(row)
            if names & tokens:
                label = row.get("Alias") or row.get("Name") or row.get("Module") or package
                evidence.append(f"import {label} in {row.get('File')}")
        for row in calls:
            callee = str(row.get("ResolvedCallee") or row.get("Callee") or "")
            head = callee.split(".")[0].lower()
            lowered = callee.lower()
            if head in names or any(lowered == name or lowered.startswith(name + ".") for name in names):
                evidence.append(
                    f"call {row.get('Callee')} in {row.get('File')}:{row.get('StartLine')}"
                )
        unique = []
        seen = set()
        for item in evidence:
            if item in seen:
                continue
            seen.add(item)
            unique.append(item)
        threat["Reachable"] = bool(unique)
        threat["Evidence"] = "; ".join(unique[:5])
        apis = [str(item) for item in (threat.get("_apis") or apis_for_threat(threat))]
        api_hits = []
        for row in calls:
            callee = str(row.get("ResolvedCallee") or row.get("Callee") or "")
            short = callee.split(".")[-1]
            for api in apis:
                api_short = api.split(".")[-1]
                if callee == api or callee.endswith("." + api) or short == api_short:
                    api_hits.append(
                        f"api {row.get('Callee')} in {row.get('File')}:{row.get('StartLine')}"
                    )
        api_unique = []
        api_seen = set()
        for item in api_hits:
            if item in api_seen:
                continue
            api_seen.add(item)
            api_unique.append(item)
        threat["ApiReachable"] = bool(api_unique) if apis else False
        threat["ApiEvidence"] = "; ".join(api_unique[:5])


def _import_tokens(row: dict) -> set[str]:
    tokens: set[str] = set()
    for value in (row.get("Module"), row.get("Name"), row.get("Alias")):
        if not value:
            continue
        text = str(value).lower().strip("'\"")
        tokens.add(text)
        tokens.add(text.split(".")[0])
        tokens.add(text.split("/")[0])
        tokens.add(text.split(".")[-1])
    return {item for item in tokens if item}


def _threats_from_cached_vulns(dependencies: list[dict], cache: dict[str, Any]) -> list[dict]:
    threats = []
    vulns = cache.get("vulns") or {}
    for dep in dependencies:
        name = str(dep.get("Name") or "").lower()
        ecosystem = str(dep.get("Ecosystem") or "").lower()
        version = str(dep.get("Version") or "")
        for vuln in vulns.values():
            if _vuln_affects(vuln, name, ecosystem, version):
                threats.append(_threat_from_osv(dep, vuln))
    return threats


def _vuln_affects(vuln: dict, name: str, ecosystem: str, version: str) -> bool:
    for affected in vuln.get("affected") or []:
        package = affected.get("package") or {}
        if str(package.get("name") or "").lower() != name:
            continue
        if str(package.get("ecosystem") or "").lower() != ecosystem:
            continue
        versions = [str(item) for item in affected.get("versions") or []]
        if versions:
            return not version or version in versions
        return True
    return False


def _dedupe_threats(threats: list[dict]) -> list[dict]:
    seen: set[tuple[str, str, str]] = set()
    unique = []
    for threat in threats:
        key = (
            str(threat.get("ThreatId") or ""),
            str(threat.get("Package") or "").lower(),
            str(threat.get("Version") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(threat)
    return unique


def _threat_from_osv(dep: dict, vuln: dict) -> dict:
    aliases = list(vuln.get("aliases") or [])
    ident = _preferred_id({"id": vuln.get("id"), "aliases": aliases})
    severity = _osv_severity(vuln)
    cwes = []
    database_specific = vuln.get("database_specific") or {}
    for item in database_specific.get("cwe_ids") or []:
        cwes.append(str(item))
    return _threat(
        kind="cve",
        ident=ident,
        aliases=aliases or [vuln.get("id")],
        severity=severity,
        summary=str(vuln.get("summary") or vuln.get("id") or "OSV advisory"),
        file=dep.get("File") or "",
        package=dep["Name"],
        version=dep.get("Version") or "",
        ecosystem=dep["Ecosystem"],
        source="osv",
        cwe=",".join(cwes),
        published=str(vuln.get("published") or ""),
        modified=str(vuln.get("modified") or ""),
        apis=_osv_apis(vuln),
    )


def _osv_severity(vuln: dict) -> str:
    database_specific = vuln.get("database_specific") or {}
    labeled = str(database_specific.get("severity") or "").lower()
    if labeled in {"critical", "high", "medium", "moderate", "low"}:
        return "medium" if labeled == "moderate" else labeled
    for item in vuln.get("severity") or []:
        score = str(item.get("score") or "")
        if score:
            return _cvss_to_severity(score)
    return "high"


def _threat(**kwargs: Any) -> dict:
    aliases = kwargs.get("aliases") or []
    return {
        "Kind": kwargs["kind"],
        "ThreatId": kwargs["ident"],
        "Aliases": ",".join(str(a) for a in aliases if a),
        "Severity": kwargs["severity"],
        "Summary": kwargs["summary"],
        "File": kwargs["file"],
        "Package": kwargs["package"],
        "Version": kwargs["version"],
        "Ecosystem": kwargs["ecosystem"],
        "Source": kwargs["source"],
        "Cwe": kwargs["cwe"],
        "Published": kwargs.get("published") or "",
        "Modified": kwargs.get("modified") or "",
        "FirstSeen": kwargs.get("first_seen") or "",
        "Reachable": kwargs.get("reachable") or False,
        "Evidence": kwargs.get("evidence") or "",
        "ApiReachable": kwargs.get("api_reachable") or False,
        "ApiEvidence": kwargs.get("api_evidence") or "",
        "_apis": list(kwargs.get("apis") or []),
    }


def load_api_catalog() -> dict[str, list[str]]:
    raw = resources.files("mustql.intel").joinpath("apis.json").read_text(encoding="utf-8")
    data = json.loads(raw)
    return {str(key): [str(item) for item in value] for key, value in data.items()}


def apis_for_threat(threat: dict) -> list[str]:
    catalog = load_api_catalog()
    ids = [str(threat.get("ThreatId") or "")]
    ids.extend(str(item) for item in str(threat.get("Aliases") or "").split(",") if item)
    found: list[str] = []
    for ident in ids:
        for api in catalog.get(ident, []):
            if api not in found:
                found.append(api)
    return found


def _osv_apis(vuln: dict) -> list[str]:
    found: list[str] = []
    for affected in vuln.get("affected") or []:
        specific = affected.get("ecosystem_specific") or {}
        for key in ("imports", "functions", "apis"):
            for item in specific.get(key) or []:
                text = str(item.get("name") if isinstance(item, dict) else item)
                if text and text not in found:
                    found.append(text)
    database_specific = vuln.get("database_specific") or {}
    for item in database_specific.get("apis") or []:
        text = str(item)
        if text and text not in found:
            found.append(text)
    return found


def _preferred_id(advisory: dict) -> str:
    aliases = [str(advisory.get("id") or "")] + [str(a) for a in advisory.get("aliases") or []]
    for item in aliases:
        if item.startswith("CVE-"):
            return item
    return str(advisory.get("id") or "UNKNOWN")


def _first_cve(threat: dict) -> str:
    for item in [threat.get("ThreatId"), *(str(threat.get("Aliases") or "").split(","))]:
        if item and str(item).startswith("CVE-"):
            return str(item)
    return ""


def _cvss_to_severity(score: str) -> str:
    numbers = [float(part) for part in score.replace("/", " ").split() if _is_float(part)]
    value = numbers[-1] if numbers else 0.0
    if value >= 9:
        return "critical"
    if value >= 7:
        return "high"
    if value >= 4:
        return "medium"
    return "low"


def _is_float(value: str) -> bool:
    try:
        float(value)
        return True
    except ValueError:
        return False


def _severity_label(value: Any) -> str:
    text = str(value or "warning").lower()
    if text in {"critical", "high", "error"}:
        return "error"
    if text in {"medium", "warning"}:
        return "warning"
    return "note"


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _http_json(method: str, url: str, payload: dict | None, timeout: int) -> dict:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = request.Request(url, data=data, headers=headers, method=method)
    try:
        with request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"OSV returned HTTP {exc.code}: {detail}") from exc
    except error.URLError as exc:
        raise RuntimeError(f"Could not reach OSV: {exc.reason}") from exc
