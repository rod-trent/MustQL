"""Extract Kubernetes, Helm, CloudFormation, Bicep, and Ansible facts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml


PLATFORM_SUFFIXES = {".yml", ".yaml", ".json", ".bicep"}


def platform_language(path: Path, source: bytes | None = None) -> str | None:
    name = path.name
    suffix = path.suffix.lower()
    parts = [part.lower() for part in path.parts]
    if suffix == ".bicep":
        return "bicep"
    if name == "Chart.yaml" or name == "Chart.yml":
        return "helm"
    if "templates" in parts and suffix in {".yml", ".yaml"} and _has_chart(path):
        return "helm"
    if name in {"values.yaml", "values.yml"} and _has_chart(path):
        return "helm"
    text = source.decode("utf-8", errors="replace") if source is not None else ""
    if suffix in {".yml", ".yaml", ".json"} and text:
        if _looks_like_cloudformation(text):
            return "cloudformation"
        if _looks_like_kubernetes(text):
            return "kubernetes"
        if _looks_like_ansible(path, text):
            return "ansible"
    if suffix in {".yml", ".yaml"} and any(part in {"playbooks", "roles", "ansible"} for part in parts):
        return "ansible"
    return None


def extract_platform(result: Any, path: Path, root: Path, file_id: int, language: str, source: bytes) -> None:
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    text = source.decode("utf-8", errors="replace")
    if language == "bicep":
        _extract_bicep(result, file_id, rel, text)
        return
    documents = _load_documents(text, path.suffix.lower())
    if not documents:
        _extract_lines(result, file_id, rel, language, text)
        return
    for document in documents:
        _walk(result, file_id, rel, language, document, "", text)


def _extract_bicep(result: Any, file_id: int, rel: str, text: str) -> None:
    for index, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        name = line.split()[0]
        if line.startswith("resource ") or line.startswith("module "):
            parts = line.split()
            name = parts[1] if len(parts) > 1 else name
        _add(result, file_id, rel, "bicep", name, line, index)


def _extract_lines(result: Any, file_id: int, rel: str, language: str, text: str) -> None:
    for index, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        name = line.split(":", 1)[0].strip() if ":" in line else line.split()[0]
        _add(result, file_id, rel, language, name, line, index)


def _walk(result: Any, file_id: int, rel: str, language: str, value: Any, prefix: str, text: str) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            line = _line_for(text, str(key))
            if isinstance(child, (dict, list)):
                _add(result, file_id, rel, language, name, str(key), line)
                _walk(result, file_id, rel, language, child, name, text)
            else:
                _add(result, file_id, rel, language, name, f"{key}={child}", line)
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            name = f"{prefix}[{index}]"
            if isinstance(child, (dict, list)):
                _walk(result, file_id, rel, language, child, name, text)
            else:
                _add(result, file_id, rel, language, name, str(child), _line_for(text, str(child)))


def _line_for(text: str, needle: str) -> int:
    if not needle:
        return 1
    for index, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return index
    return 1


def _add(result: Any, file_id: int, rel: str, kind: str, name: str, value: str, line: int) -> None:
    result.add(
        "Iac",
        {
            "FileId": file_id,
            "File": rel,
            "Kind": kind,
            "Name": name,
            "Value": value,
            "StartLine": line,
        },
    )


def _load_documents(text: str, suffix: str) -> list[Any]:
    try:
        if suffix == ".json":
            data = json.loads(text)
            return [data]
        return [item for item in yaml.safe_load_all(text) if item is not None]
    except (json.JSONDecodeError, yaml.YAMLError):
        return []


def _looks_like_cloudformation(text: str) -> bool:
    return "AWSTemplateFormatVersion" in text or "AWS::" in text


def _looks_like_kubernetes(text: str) -> bool:
    return "apiVersion:" in text and "kind:" in text and "AWSTemplateFormatVersion" not in text


def _looks_like_ansible(path: Path, text: str) -> bool:
    if "hosts:" in text and ("tasks:" in text or "roles:" in text):
        return True
    return path.name in {"site.yml", "site.yaml", "playbook.yml", "playbook.yaml"}


def _has_chart(path: Path) -> bool:
    for parent in [path.parent, *path.parents]:
        if (parent / "Chart.yaml").exists() or (parent / "Chart.yml").exists():
            return True
        if parent == parent.parent:
            break
    return False
