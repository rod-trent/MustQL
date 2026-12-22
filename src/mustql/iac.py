"""Extract GitHub Actions, Docker, shell, and Terraform facts."""

from __future__ import annotations

from pathlib import Path
from typing import Any


WORKFLOW_SUFFIXES = {".yml", ".yaml"}
SHELL_SUFFIXES = {".sh", ".bash"}
TERRAFORM_SUFFIXES = {".tf"}


def config_language(path: Path) -> str | None:
    name = path.name
    suffix = path.suffix.lower()
    parts = {part.lower() for part in path.parts}
    if name == "Dockerfile" or name.startswith("Dockerfile.") or suffix == ".dockerfile":
        return "docker"
    if suffix in SHELL_SUFFIXES:
        return "shell"
    if suffix in TERRAFORM_SUFFIXES:
        return "terraform"
    if suffix in WORKFLOW_SUFFIXES and ".github" in parts and "workflows" in parts:
        return "workflow"
    return None


def extract_config(result: Any, path: Path, root: Path, file_id: int, language: str, source: bytes) -> None:
    rel = path.resolve().relative_to(root.resolve()).as_posix()
    text = source.decode("utf-8", errors="replace")
    if language == "workflow":
        _extract_workflow(result, file_id, rel, text)
    elif language == "docker":
        _extract_docker(result, file_id, rel, text)
    elif language == "shell":
        _extract_shell(result, file_id, rel, text)
    elif language == "terraform":
        _extract_terraform(result, file_id, rel, text)


def _extract_workflow(result: Any, file_id: int, rel: str, text: str) -> None:
    job = ""
    step = ""
    pending_run = False
    run_lines: list[str] = []
    run_line = 0
    for index, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].rstrip()
        stripped = line.strip()
        if pending_run:
            if raw.startswith(" ") or raw.startswith("\t") or not stripped:
                run_lines.append(stripped)
                continue
            _add_workflow(result, file_id, rel, job, step, "", "\n".join(run_lines), run_line)
            pending_run = False
            run_lines = []
        if stripped.endswith(":") and not stripped.startswith("-") and line[:1] not in {" ", "\t"}:
            continue
        if stripped.endswith(":") and stripped[:-1] not in {"jobs", "steps", "on", "permissions", "env", "with"}:
            if line.startswith("  ") and not line.startswith("    "):
                job = stripped[:-1]
        if stripped.startswith("- "):
            step = stripped[2:].strip()
        if "uses:" in stripped:
            uses = stripped.split("uses:", 1)[1].strip().strip("\"'")
            _add_workflow(result, file_id, rel, job, step, uses, "", index)
        if stripped.startswith("run:") or stripped.startswith("- run:"):
            value = stripped.split("run:", 1)[1].strip()
            if value in {"|", ">"}:
                pending_run = True
                run_line = index
                run_lines = []
            else:
                _add_workflow(result, file_id, rel, job, step, "", value.strip("\"'"), index)
    if pending_run:
        _add_workflow(result, file_id, rel, job, step, "", "\n".join(run_lines), run_line)


def _add_workflow(
    result: Any,
    file_id: int,
    rel: str,
    job: str,
    step: str,
    uses: str,
    run: str,
    line: int,
) -> None:
    result.add(
        "Workflows",
        {
            "FileId": file_id,
            "File": rel,
            "Job": job,
            "Step": step,
            "Uses": uses,
            "Run": run,
            "StartLine": line,
        },
    )


def _extract_docker(result: Any, file_id: int, rel: str, text: str) -> None:
    for index, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        instruction = parts[0].upper()
        value = parts[1] if len(parts) > 1 else ""
        result.add(
            "Docker",
            {
                "FileId": file_id,
                "File": rel,
                "Instruction": instruction,
                "Value": value,
                "StartLine": index,
            },
        )


def _extract_shell(result: Any, file_id: int, rel: str, text: str) -> None:
    for index, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        command = line.split()[0]
        result.add(
            "Shell",
            {
                "FileId": file_id,
                "File": rel,
                "Command": command,
                "Text": line,
                "StartLine": index,
            },
        )


def _extract_terraform(result: Any, file_id: int, rel: str, text: str) -> None:
    for index, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        result.add(
            "Iac",
            {
                "FileId": file_id,
                "File": rel,
                "Kind": "terraform",
                "Name": line.split("=")[0].strip() if "=" in line else line.split()[0],
                "Value": line,
                "StartLine": index,
            },
        )
