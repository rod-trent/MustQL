"""Resolve import aliases onto call names."""

from __future__ import annotations

from typing import Any

from mustql.models import classify_sink, classify_source, is_sanitizer

PACKAGE_IMPORTS = {
    "pyyaml": ["yaml"],
    "pillow": ["pil"],
    "beautifulsoup4": ["bs4"],
    "opencv-python": ["cv2"],
    "python-dateutil": ["dateutil"],
    "scikit-learn": ["sklearn"],
}


def import_names_for_package(package: str) -> set[str]:
    name = package.lower().replace("_", "-")
    aliases = {package.lower(), name, name.replace("-", "_")}
    aliases.update(PACKAGE_IMPORTS.get(name, []))
    return aliases


def resolve_names(result: Any) -> None:
    aliases_by_file: dict[str, dict[str, str]] = {}
    for row in result.tables["Imports"]:
        file = row["File"]
        aliases_by_file.setdefault(file, {})
        target = row.get("Module") or row.get("Name") or ""
        if row.get("Name") and row.get("Module") and row["Name"] != row["Module"]:
            target = f"{row['Module']}.{row['Name']}" if row["Module"] else row["Name"]
        if row.get("Alias"):
            aliases_by_file[file][row["Alias"]] = target or row["Alias"]
        if row.get("Name"):
            aliases_by_file[file].setdefault(row["Name"], target or row["Name"])
        if row.get("Module"):
            short = str(row["Module"]).split(".")[-1].split("/")[-1]
            aliases_by_file[file].setdefault(short, row["Module"])

    existing_sinks = {
        (row["File"], row["StartLine"], row["Callee"]) for row in result.tables["Sinks"]
    }
    existing_sources = {
        (row["File"], row["StartLine"], row["Name"]) for row in result.tables["Sources"]
    }
    for call in result.tables["Calls"]:
        resolved = resolve_callee(call.get("Callee") or "", aliases_by_file.get(call["File"], {}))
        call["ResolvedCallee"] = resolved
        sink_kind = classify_sink(resolved, call.get("Language")) or classify_sink(
            call.get("Callee") or "", call.get("Language")
        )
        if sink_kind and (call["File"], call["StartLine"], call["Callee"]) not in existing_sinks:
            result.add(
                "Sinks",
                {
                    "FileId": call["FileId"],
                    "File": call["File"],
                    "Language": call["Language"],
                    "FunctionId": call["FunctionId"],
                    "Function": call["Function"],
                    "Kind": sink_kind,
                    "Callee": resolved,
                    "StartLine": call["StartLine"],
                    "Text": call["Text"],
                },
            )
            existing_sinks.add((call["File"], call["StartLine"], call["Callee"]))
        source_kind = classify_source(resolved) or classify_source(call.get("Callee") or "")
        if source_kind and (call["File"], call["StartLine"], call["Callee"]) not in existing_sources:
            result.add(
                "Sources",
                {
                    "FileId": call["FileId"],
                    "File": call["File"],
                    "Language": call["Language"],
                    "FunctionId": call["FunctionId"],
                    "Function": call["Function"],
                    "Kind": source_kind,
                    "Name": resolved,
                    "StartLine": call["StartLine"],
                    "Text": call["Text"],
                },
            )
            existing_sources.add((call["File"], call["StartLine"], call["Callee"]))
        if is_sanitizer(resolved) or is_sanitizer(call.get("Callee") or ""):
            continue


def resolve_callee(callee: str, aliases: dict[str, str]) -> str:
    if not callee:
        return callee
    head, *rest = callee.split(".")
    if head in aliases:
        resolved_head = aliases[head]
        return ".".join([resolved_head, *rest]) if rest else resolved_head
    return callee
