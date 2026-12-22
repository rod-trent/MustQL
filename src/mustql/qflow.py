"""Query-time source-to-sink flow matching."""

from __future__ import annotations

from mustql.match import mentions
from mustql.models import classify_source, is_sanitizer


def query_flows(
    source_rows: list[dict],
    sink_rows: list[dict],
    tables: dict[str, list[dict]],
) -> list[dict]:
    assigns_by_fn = _group(tables.get("Assignments") or [], "FunctionId")
    sanitizers_by_fn = _group(tables.get("Sanitizers") or [], "FunctionId")
    calls_by_fn = _group(tables.get("Calls") or [], "FunctionId")
    args_by_call = _group(tables.get("Arguments") or [], "CallId")
    params_by_fn = _group(tables.get("Parameters") or [], "FunctionId")
    sinks_by_fn = _group(sink_rows, "FunctionId")
    edges = tables.get("CallEdges") or []
    out: list[dict] = []
    seen: set[tuple] = set()

    for source in source_rows:
        source_name = _source_name(source)
        if not source_name:
            continue
        function_id = source.get("FunctionId") or 0
        tainted = _propagate(function_id, {source_name}, assigns_by_fn)
        sanitized_names = _sanitized_names(function_id, tainted, sanitizers_by_fn, calls_by_fn)
        for sink in sinks_by_fn.get(function_id, []):
            if not _sink_after_source(source, sink):
                continue
            hit = _hit_name(tainted, sink)
            if not hit:
                continue
            _emit(
                out,
                seen,
                source,
                sink,
                f"{source_name} -> {hit} -> {sink.get('Callee') or ''}",
                hit in sanitized_names or _as_bool(sink.get("Sanitized")),
            )
        for edge in edges:
            if (edge.get("CallerId") or 0) != function_id:
                continue
            callee_id = edge.get("CalleeId") or 0
            if not callee_id:
                continue
            call = _matching_call(calls_by_fn.get(function_id, []), edge)
            if call is None:
                continue
            passed = [
                name
                for name in tainted
                if any(mentions(name, str(arg.get("Value") or "")) for arg in args_by_call.get(call.get("Id") or 0, []))
            ]
            if not passed:
                continue
            callee_taint = _propagate(
                callee_id,
                {param["Name"] for param in params_by_fn.get(callee_id, []) if param.get("Name")},
                assigns_by_fn,
            )
            for sink in sinks_by_fn.get(callee_id, []):
                hit = _hit_name(callee_taint, sink)
                if not hit:
                    continue
                _emit(
                    out,
                    seen,
                    source,
                    sink,
                    f"{source_name} -> {edge.get('Callee')}({hit}) -> {sink.get('Callee') or ''}",
                    False,
                    function=source.get("Function") or "",
                    file=source.get("File") or sink.get("File") or "",
                )
    return out


def _source_name(row: dict) -> str:
    for key in ("Name", "Source", "Callee", "Path", "Value"):
        value = str(row.get(key) or "").strip()
        if value:
            return value
    return ""


def _propagate(function_id: int, names: set[str], assigns_by_fn: dict[int, list[dict]]) -> set[str]:
    tainted = {name for name in names if name}
    changed = True
    while changed:
        changed = False
        for assign in assigns_by_fn.get(function_id, []):
            target = str(assign.get("Target") or "")
            value = str(assign.get("Value") or "")
            if not target:
                continue
            if classify_source(value) or any(mentions(name, value) or name == value for name in tainted):
                if target not in tainted:
                    tainted.add(target)
                    changed = True
            root = target.split(".")[0].split("[")[0]
            if root in tainted and target not in tainted:
                tainted.add(target)
                changed = True
    return tainted


def _sanitized_names(
    function_id: int,
    tainted: set[str],
    sanitizers_by_fn: dict[int, list[dict]],
    calls_by_fn: dict[int, list[dict]],
) -> set[str]:
    found: set[str] = set()
    for sanitizer in sanitizers_by_fn.get(function_id, []):
        text = str(sanitizer.get("Text") or sanitizer.get("Name") or "")
        for name in tainted:
            if mentions(name, text):
                found.add(name)
    for call in calls_by_fn.get(function_id, []):
        callee = str(call.get("ResolvedCallee") or call.get("Callee") or "")
        if not is_sanitizer(callee):
            continue
        text = str(call.get("Text") or "")
        for name in tainted:
            if mentions(name, text):
                found.add(name)
    return found


def _hit_name(tainted: set[str], sink: dict) -> str:
    text = str(sink.get("Text") or sink.get("Callee") or "")
    for name in tainted:
        if mentions(name, text):
            return name
    return ""


def _sink_after_source(source: dict, sink: dict) -> bool:
    source_line = source.get("StartLine") or source.get("Line") or 0
    sink_line = sink.get("StartLine") or sink.get("SinkLine") or 0
    try:
        return int(sink_line) >= int(source_line)
    except (TypeError, ValueError):
        return True


def _matching_call(calls: list[dict], edge: dict) -> dict | None:
    for call in calls:
        if call.get("Callee") == edge.get("Callee") and call.get("StartLine") == edge.get("StartLine"):
            return call
    return None


def _emit(
    out: list[dict],
    seen: set[tuple],
    source: dict,
    sink: dict,
    path: str,
    sanitized: bool,
    function: str | None = None,
    file: str | None = None,
) -> None:
    row = {
        "File": file or sink.get("File") or source.get("File") or "",
        "Function": function or sink.get("Function") or source.get("Function") or "",
        "FunctionId": source.get("FunctionId") or sink.get("FunctionId") or 0,
        "Language": sink.get("Language") or source.get("Language") or "",
        "SourceKind": source.get("Kind") or source.get("SourceKind") or "remote",
        "Source": _source_name(source),
        "SinkKind": sink.get("Kind") or sink.get("SinkKind") or "",
        "SinkCall": str(sink.get("Callee") or sink.get("SinkCall") or "").split(".")[-1],
        "Sanitized": sanitized,
        "StartLine": source.get("StartLine") or source.get("Line") or "",
        "SinkLine": sink.get("StartLine") or sink.get("SinkLine") or "",
        "Path": path,
    }
    key = (row["File"], row["Function"], row["SinkCall"], row["Path"], row["SinkLine"])
    if key in seen:
        return
    seen.add(key)
    out.append(row)


def _group(rows: list[dict], key: str) -> dict[int, list[dict]]:
    grouped: dict[int, list[dict]] = {}
    for row in rows:
        grouped.setdefault(row.get(key) or 0, []).append(row)
    return grouped


def _as_bool(value: object) -> bool:
    return value in {True, "true", "True", 1, "1"}
