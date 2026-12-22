"""Program-wide source-to-sink flow emission."""

from __future__ import annotations

from typing import Any

from mustql.match import mentions
from mustql.models import classify_source


def emit_resolved_local_flows(result: Any) -> None:
    """Emit intra-function flows for sinks that appear after name resolution."""
    functions = {row["Id"]: row for row in result.tables["Functions"]}
    sources_by_fn = _group(result.tables["Sources"], "FunctionId")
    assigns_by_fn = _group(result.tables["Assignments"], "FunctionId")
    existing_lines = {
        (row["File"], row["Function"], row["SinkLine"]) for row in result.tables["Flows"]
    }
    for sink in result.tables["Sinks"]:
        function_id = sink.get("FunctionId") or 0
        key = (sink["File"], sink["Function"], sink["StartLine"])
        if key in existing_lines:
            continue
        tainted = _tainted_names(function_id, sources_by_fn, assigns_by_fn, set())
        text = str(sink.get("Text") or "")
        hit = next((name for name in tainted if mentions(name, text)), None)
        if not hit:
            continue
        source = next(iter(sources_by_fn.get(function_id, [])), None)
        meta = {
            "Kind": source["Kind"] if source else "remote",
            "Name": source["Name"] if source else hit,
            "StartLine": source["StartLine"] if source else sink["StartLine"],
        }
        path = f"{meta['Name']} -> {hit} -> {sink['Callee']}"
        function = functions.get(function_id) or {}
        result.add(
            "Flows",
            {
                "FileId": sink["FileId"],
                "File": sink["File"],
                "Language": sink["Language"],
                "FunctionId": function_id,
                "Function": sink["Function"] or function.get("Name") or "",
                "SourceKind": meta["Kind"],
                "Source": meta["Name"],
                "SinkKind": sink.get("Kind") or "",
                "SinkCall": str(sink.get("Callee") or "").split(".")[-1],
                "Sanitized": False,
                "StartLine": meta["StartLine"],
                "SinkLine": sink["StartLine"],
                "Path": path,
            },
        )
        existing_lines.add(key)


def emit_program_flows(result: Any) -> None:
    functions = {row["Id"]: row for row in result.tables["Functions"]}
    params_by_fn = _group(result.tables["Parameters"], "FunctionId")
    sinks_by_fn = _group(result.tables["Sinks"], "FunctionId")
    sources_by_fn = _group(result.tables["Sources"], "FunctionId")
    assigns_by_fn = _group(result.tables["Assignments"], "FunctionId")
    returns_by_fn = _group(result.tables["Returns"], "FunctionId")
    calls_by_fn = _group(result.tables["Calls"], "FunctionId")
    args_by_call = _group(result.tables["Arguments"], "CallId")
    edges = result.tables["CallEdges"]

    returning_source: dict[int, dict] = {}
    returning_param: dict[int, list[dict]] = {}
    param_sinks: dict[int, list[tuple[dict, dict]]] = {}

    for function_id, function in functions.items():
        tainted = _tainted_names(function_id, sources_by_fn, assigns_by_fn, set())
        for ret in returns_by_fn.get(function_id, []):
            value = str(ret.get("Value") or "")
            source_kind = classify_source(value)
            if source_kind or any(mentions(name, value) for name in tainted):
                source = next(iter(sources_by_fn.get(function_id, [])), None)
                returning_source[function_id] = {
                    "Kind": source["Kind"] if source else (source_kind or "remote"),
                    "Name": source["Name"] if source else function["Name"],
                    "StartLine": ret["StartLine"],
                }
            for param in params_by_fn.get(function_id, []):
                if param["Name"] and mentions(param["Name"], value):
                    returning_param.setdefault(function_id, []).append(param)
        for sink in sinks_by_fn.get(function_id, []):
            text = str(sink.get("Text") or "")
            for param in params_by_fn.get(function_id, []):
                if param["Name"] and mentions(param["Name"], text):
                    param_sinks.setdefault(function_id, []).append((param, sink))

    extra_taint: dict[int, set[str]] = {fid: set() for fid in functions}
    extra_meta: dict[int, dict[str, dict]] = {fid: {} for fid in functions}
    existing = {
        (row["File"], row["Function"], row["SinkCall"], row["Path"])
        for row in result.tables["Flows"]
    }

    changed = True
    hops = 0
    while changed and hops < 12:
        changed = False
        hops += 1
        for edge in edges:
            caller_id = edge.get("CallerId") or 0
            callee_id = edge.get("CalleeId") or 0
            if not caller_id or not callee_id:
                continue
            call = _matching_call(calls_by_fn.get(caller_id, []), edge)
            if call is None:
                continue
            tainted = _tainted_names(
                caller_id, sources_by_fn, assigns_by_fn, extra_taint.get(caller_id, set())
            )
            call_args = args_by_call.get(call.get("Id") or 0, [])
            passed_indexes = _tainted_indexes(call_args, tainted)
            passed = [
                name
                for name in tainted
                if name and any(mentions(name, str(arg.get("Value") or "")) for arg in call_args)
            ]

            if callee_id in returning_source:
                assigned = _assigned_from_call(assigns_by_fn.get(caller_id, []), call)
                if assigned and assigned not in extra_taint[caller_id]:
                    extra_taint[caller_id].add(assigned)
                    extra_meta[caller_id][assigned] = returning_source[callee_id]
                    changed = True
                if assigned:
                    for sink in sinks_by_fn.get(caller_id, []):
                        if mentions(assigned, str(sink.get("Text") or "")):
                            meta = returning_source[callee_id]
                            path = f"{meta['Name']} -> {edge['Callee']}() -> {assigned} -> {sink['Callee']}"
                            if _add_flow(result, existing, call, sink, meta, path):
                                changed = True

            if not passed:
                continue
            source_meta = _source_meta(
                caller_id, passed, sources_by_fn, assigns_by_fn, extra_meta.get(caller_id, {})
            )
            if source_meta is None:
                continue
            for param, sink in param_sinks.get(callee_id, []):
                if param.get("Index") not in passed_indexes:
                    continue
                path = (
                    f"{source_meta['Name']} -> {edge['Callee']}({param['Name']}) -> {sink['Callee']}"
                )
                if _add_flow(result, existing, call, sink, source_meta, path):
                    changed = True
            for param in returning_param.get(callee_id, []):
                if param.get("Index") not in passed_indexes:
                    continue
                assigned = _assigned_from_call(assigns_by_fn.get(caller_id, []), call)
                if assigned and assigned not in extra_taint[caller_id]:
                    extra_taint[caller_id].add(assigned)
                    extra_meta[caller_id][assigned] = source_meta
                    changed = True
                if assigned:
                    for sink in sinks_by_fn.get(caller_id, []):
                        if mentions(assigned, str(sink.get("Text") or "")):
                            path = (
                                f"{source_meta['Name']} -> {edge['Callee']}({param['Name']}) "
                                f"-> {assigned} -> {sink['Callee']}"
                            )
                            if _add_flow(result, existing, call, sink, source_meta, path):
                                changed = True
            # Multi-hop: tainted arg into a helper that itself calls a sink wrapper.
            for inner in edges:
                if inner.get("CallerId") != callee_id:
                    continue
                inner_id = inner.get("CalleeId") or 0
                if inner_id not in param_sinks:
                    continue
                inner_call = _matching_call(calls_by_fn.get(callee_id, []), inner)
                if inner_call is None:
                    continue
                callee_params = {p["Name"] for p in params_by_fn.get(callee_id, [])}
                inner_indexes = _tainted_indexes(
                    args_by_call.get(inner_call.get("Id") or 0, []), callee_params
                )
                if not inner_indexes:
                    continue
                for param, sink in param_sinks[inner_id]:
                    if param.get("Index") not in inner_indexes:
                        continue
                    path = (
                        f"{source_meta['Name']} -> {edge['Callee']} -> "
                        f"{inner['Callee']}({param['Name']}) -> {sink['Callee']}"
                    )
                    if _add_flow(result, existing, call, sink, source_meta, path):
                        changed = True


def _group(rows: list[dict], key: str) -> dict[int, list[dict]]:
    grouped: dict[int, list[dict]] = {}
    for row in rows:
        grouped.setdefault(row.get(key) or 0, []).append(row)
    return grouped


def _tainted_names(
    function_id: int,
    sources_by_fn: dict[int, list[dict]],
    assigns_by_fn: dict[int, list[dict]],
    extra: set[str],
) -> set[str]:
    names = set(extra)
    for source in sources_by_fn.get(function_id, []):
        names.add(str(source.get("Name") or ""))
    changed = True
    while changed:
        changed = False
        for assign in assigns_by_fn.get(function_id, []):
            target = str(assign.get("Target") or "")
            value = str(assign.get("Value") or "")
            if target and (classify_source(value) or any(mentions(name, value) or name == value for name in names)):
                if target not in names:
                    names.add(target)
                    changed = True
            root = target.split(".")[0].split("[")[0] if target else ""
            if root and root in names and target not in names:
                names.add(target)
                changed = True
    return names


def _tainted_indexes(args: list[dict], names: set[str]) -> set[int]:
    found: set[int] = set()
    for arg in args:
        if any(mentions(name, str(arg.get("Value") or "")) for name in names):
            found.add(int(arg.get("Index") or 0))
    return found


def _matching_call(calls: list[dict], edge: dict) -> dict | None:
    for call in calls:
        if call.get("Callee") == edge.get("Callee") and call.get("StartLine") == edge.get("StartLine"):
            return call
    return None


def _assigned_from_call(assigns: list[dict], call: dict) -> str:
    text = str(call.get("Text") or "")
    callee = str(call.get("Callee") or "")
    for assign in assigns:
        value = str(assign.get("Value") or "")
        if text and text in value or (callee and callee in value):
            return str(assign.get("Target") or "")
    return ""


def _source_meta(
    function_id: int,
    names: list[str],
    sources_by_fn: dict[int, list[dict]],
    assigns_by_fn: dict[int, list[dict]],
    extra_meta: dict[str, dict],
) -> dict | None:
    for name in names:
        if name in extra_meta:
            return extra_meta[name]
    for source in sources_by_fn.get(function_id, []):
        if source.get("Name") in names or any(name in str(source.get("Text") or "") for name in names):
            return {"Kind": source["Kind"], "Name": source["Name"], "StartLine": source["StartLine"]}
    for assign in assigns_by_fn.get(function_id, []):
        if assign.get("Target") in names:
            kind = classify_source(str(assign.get("Value") or "")) or "remote"
            return {"Kind": kind, "Name": assign["Target"], "StartLine": assign["StartLine"]}
    if names:
        return {"Kind": "remote", "Name": names[0], "StartLine": ""}
    return None


def _add_flow(
    result: Any,
    existing: set[tuple],
    call: dict,
    sink: dict,
    source: dict,
    path: str,
) -> bool:
    key = (call["File"], call["Function"], str(sink.get("Callee") or "").split(".")[-1], path)
    if key in existing:
        return False
    existing.add(key)
    result.add(
        "Flows",
        {
            "FileId": call["FileId"],
            "File": call["File"],
            "Language": call["Language"],
            "FunctionId": call["FunctionId"],
            "Function": call["Function"],
            "SourceKind": source.get("Kind") or "remote",
            "Source": source.get("Name") or "",
            "SinkKind": sink.get("Kind") or "",
            "SinkCall": str(sink.get("Callee") or "").split(".")[-1],
            "Sanitized": False,
            "StartLine": source.get("StartLine") or call.get("StartLine") or "",
            "SinkLine": sink.get("StartLine") or "",
            "Path": path,
        },
    )
    return True
