"""Extract GitHub Actions, Docker, shell, and Terraform facts."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml


WORKFLOW_SUFFIXES = {".yml", ".yaml"}
SHELL_SUFFIXES = {".sh", ".bash"}
TERRAFORM_SUFFIXES = {".tf"}
EXPR_RE = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
SHELL_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
SHELL_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
TF_INTERP_RE = re.compile(r"\$\{([^}]+)\}")
TF_REF_RE = re.compile(
    r"\b(?:var|local)\.[A-Za-z_][A-Za-z0-9_]*\b|\bmodule\.[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*\b"
)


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


def resolve_iac(result: Any) -> None:
    """Interpolate Terraform values after every file, including cache hits, is loaded."""
    rows = result.tables.get("Iac") or []
    if not rows:
        return
    by_dir: dict[str, list[dict]] = {}
    for row in rows:
        by_dir.setdefault(_parent_dir(row.get("File") or ""), []).append(row)

    module_inputs: dict[str, dict[str, str]] = {}
    for directory, dir_rows in by_dir.items():
        for row in dir_rows:
            name = str(row.get("Name") or "")
            if not name.startswith("module.") or name.count(".") != 1:
                continue
            module_name = name.split(".", 1)[1]
            source = ""
            inputs: dict[str, str] = {}
            prefix = f"module.{module_name}."
            for item in dir_rows:
                item_name = str(item.get("Name") or "")
                if item_name == f"{prefix}source":
                    source = _unquote(str(item.get("Value") or ""))
                elif item_name.startswith(prefix):
                    inputs[item_name[len(prefix) :]] = str(item.get("Value") or "")
            target = _resolve_module_dir(directory, source)
            if target:
                module_inputs.setdefault(target, {}).update(inputs)

    for directory, dir_rows in by_dir.items():
        values = _terraform_scope(dir_rows)
        values.update({f"var.{key}": value for key, value in module_inputs.get(directory, {}).items()})
        for row in dir_rows:
            row["Value"] = _interpolate_terraform(str(row.get("Value") or ""), values)


def _extract_workflow(result: Any, file_id: int, rel: str, text: str) -> None:
    try:
        root = yaml.compose(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError:
        _extract_workflow_lines(result, file_id, rel, text)
        return
    if root is None:
        return
    mapping = _yaml_mapping(root)
    jobs = mapping.get("jobs")
    if jobs is None or not isinstance(jobs, yaml.MappingNode):
        _extract_workflow_lines(result, file_id, rel, text)
        return
    for job_key, job_node in jobs.value:
        job = _yaml_scalar(job_key)
        job_map = _yaml_mapping(job_node)
        job_uses = _yaml_scalar(job_map.get("uses"))
        if job_uses:
            _add_workflow(
                result,
                file_id,
                rel,
                job,
                job,
                _record_workflow_value(job_uses),
                "",
                _yaml_line(job_map.get("uses") or job_node),
            )
        steps = job_map.get("steps")
        if not isinstance(steps, yaml.SequenceNode):
            continue
        for step_node in steps.value:
            step_map = _yaml_mapping(step_node)
            uses = _yaml_scalar(step_map.get("uses"))
            run = _yaml_scalar(step_map.get("run"))
            step = _yaml_scalar(step_map.get("name")) or uses or (run.splitlines()[0] if run else "")
            if not uses and not run:
                continue
            line_node = step_map.get("uses") or step_map.get("run") or step_node
            _add_workflow(
                result,
                file_id,
                rel,
                job,
                step,
                _record_workflow_value(uses),
                _record_workflow_value(run),
                _yaml_line(line_node),
            )


def _extract_workflow_lines(result: Any, file_id: int, rel: str, text: str) -> None:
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
    stage = ""
    stage_index = 0
    for start, instruction, value in _docker_instructions(text):
        if instruction == "FROM":
            stage_index += 1
            stage = _docker_stage_name(value) or str(stage_index)
        result.add(
            "Docker",
            {
                "FileId": file_id,
                "File": rel,
                "Stage": stage,
                "Instruction": instruction,
                "Value": value,
                "StartLine": start,
            },
        )


def _docker_instructions(text: str) -> list[tuple[int, str, str]]:
    rows: list[tuple[int, str, str]] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        raw = lines[index]
        start = index + 1
        stripped = raw.strip()
        index += 1
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        instruction = parts[0].upper()
        value = parts[1] if len(parts) > 1 else ""
        if value.endswith("\\"):
            chunks = [value[:-1].rstrip()]
            while index < len(lines):
                nxt = lines[index]
                index += 1
                piece = nxt.split("#", 1)[0].rstrip()
                continued = piece.endswith("\\")
                chunks.append(piece[:-1].rstrip() if continued else piece.strip())
                if not continued:
                    break
            value = " ".join(chunk for chunk in chunks if chunk)
        rows.append((start, instruction, value))
    return rows


def _docker_stage_name(value: str) -> str:
    match = re.search(r"\s+[Aa][Ss]\s+(\S+)\s*$", value)
    return match.group(1) if match else ""


def _extract_shell(result: Any, file_id: int, rel: str, text: str) -> None:
    assignments: dict[str, str] = {}
    for start, command_text in _shell_commands(text):
        expanded = _expand_shell(command_text, assignments)
        assignment = SHELL_ASSIGN_RE.match(expanded)
        if assignment and " " not in assignment.group(1):
            assignments[assignment.group(1)] = _unquote(assignment.group(2).strip())
            command = assignment.group(1)
            recorded = expanded
        else:
            recorded = expanded if expanded != command_text else command_text
            if expanded != command_text:
                recorded = f"{command_text} => {expanded}"
            command = _shell_command_name(expanded)
        result.add(
            "Shell",
            {
                "FileId": file_id,
                "File": rel,
                "Command": command,
                "Text": recorded,
                "StartLine": start,
            },
        )


def _shell_commands(text: str) -> list[tuple[int, str]]:
    rows: list[tuple[int, str]] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        raw = lines[index]
        start = index + 1
        index += 1
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            continue
        while stripped.endswith("\\") and index < len(lines):
            nxt = lines[index].split("#", 1)[0].strip()
            index += 1
            stripped = stripped[:-1].rstrip() + " " + nxt
        rows.append((start, stripped.strip()))
    return rows


def _expand_shell(text: str, assignments: dict[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        return assignments.get(name, match.group(0))

    return SHELL_VAR_RE.sub(replace, text)


def _shell_command_name(text: str) -> str:
    parts = text.split()
    while parts and SHELL_ASSIGN_RE.match(parts[0]):
        parts = parts[1:]
    if parts and parts[0] in {"sudo", "command", "builtin", "time"}:
        parts = parts[1:]
    return parts[0] if parts else text.split()[0]


def _extract_terraform(result: Any, file_id: int, rel: str, text: str) -> None:
    parser = _HclParser(text)
    try:
        blocks = parser.parse()
    except ValueError:
        _extract_terraform_lines(result, file_id, rel, text)
        return
    if not blocks:
        _extract_terraform_lines(result, file_id, rel, text)
        return
    for block in blocks:
        _emit_terraform_block(result, file_id, rel, block, "")


def _emit_terraform_block(result: Any, file_id: int, rel: str, block: dict, prefix: str) -> None:
    kind = block["kind"]
    labels = block["labels"]
    address = ".".join([kind, *labels]) if labels else kind
    if prefix:
        address = f"{prefix}.{address}"
    result.add(
        "Iac",
        {
            "FileId": file_id,
            "File": rel,
            "Kind": "terraform",
            "Name": address,
            "Value": block["header"],
            "StartLine": block["line"],
        },
    )
    for attr in block["attrs"]:
        result.add(
            "Iac",
            {
                "FileId": file_id,
                "File": rel,
                "Kind": "terraform",
                "Name": f"{address}.{attr['name']}",
                "Value": attr["value"],
                "StartLine": attr["line"],
            },
        )
    for child in block["blocks"]:
        _emit_terraform_block(result, file_id, rel, child, address)


def _extract_terraform_lines(result: Any, file_id: int, rel: str, text: str) -> None:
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


class _HclParser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.i = 0
        self.n = len(text)

    def parse(self) -> list[dict]:
        blocks: list[dict] = []
        while True:
            self._skip()
            if self.i >= self.n:
                return blocks
            blocks.append(self._block())

    def _block(self) -> dict:
        line = self._line()
        kind = self._ident()
        labels: list[str] = []
        while True:
            self._skip()
            if self._peek() == "{":
                break
            if self._peek() in {'"', "'"}:
                labels.append(self._string())
                continue
            if self._peek().isalpha() or self._peek() == "_":
                labels.append(self._ident())
                continue
            raise ValueError("invalid block header")
        header = " ".join([kind, *[f'"{label}"' for label in labels]]).strip()
        self._expect("{")
        attrs, children = self._body()
        return {"kind": kind, "labels": labels, "header": header, "line": line, "attrs": attrs, "blocks": children}

    def _body(self) -> tuple[list[dict], list[dict]]:
        attrs: list[dict] = []
        blocks: list[dict] = []
        while True:
            self._skip()
            if self.i >= self.n:
                raise ValueError("unclosed block")
            if self._peek() == "}":
                self.i += 1
                return attrs, blocks
            if self._looking_at_block():
                blocks.append(self._block())
                continue
            attrs.append(self._attr())

    def _attr(self) -> dict:
        line = self._line()
        name = self._ident()
        self._skip()
        self._expect("=")
        self._skip()
        value = self._value()
        return {"name": name, "value": value, "line": line}

    def _looking_at_block(self) -> bool:
        start = self.i
        try:
            if not (self._peek().isalpha() or self._peek() == "_"):
                return False
            self._ident()
            while True:
                self._skip()
                if self._peek() == "{":
                    return True
                if self._peek() == "=":
                    return False
                if self._peek() in {'"', "'"}:
                    self._string()
                    continue
                if self._peek().isalpha() or self._peek() == "_":
                    self._ident()
                    continue
                return False
        finally:
            self.i = start

    def _value(self) -> str:
        start = self.i
        self._skip_value()
        return self.text[start:self.i].strip()

    def _skip_value(self) -> None:
        self._skip()
        if self.i >= self.n:
            return
        char = self._peek()
        if char in {'"', "'"}:
            self._string()
            return
        if char == "{":
            self._skip_balanced("{", "}")
            return
        if char == "[":
            self._skip_balanced("[", "]")
            return
        if char == "(":
            self._skip_balanced("(", ")")
            return
        while self.i < self.n and self._peek() not in {"\n", "#", "}"}:
            if self._peek() in {'"', "'"}:
                self._string()
                continue
            self.i += 1

    def _skip_balanced(self, opener: str, closer: str) -> None:
        depth = 0
        while self.i < self.n:
            char = self._peek()
            if char in {'"', "'"}:
                self._string()
                continue
            if char == opener:
                depth += 1
            elif char == closer:
                depth -= 1
                self.i += 1
                if depth == 0:
                    return
                continue
            self.i += 1
        raise ValueError("unclosed value")

    def _string(self) -> str:
        quote = self._peek()
        self.i += 1
        chars: list[str] = []
        while self.i < self.n:
            char = self.text[self.i]
            self.i += 1
            if char == "\\" and self.i < self.n:
                chars.append(self.text[self.i])
                self.i += 1
                continue
            if char == quote:
                return "".join(chars)
            chars.append(char)
        raise ValueError("unclosed string")

    def _ident(self) -> str:
        self._skip()
        start = self.i
        if self.i >= self.n or not (self.text[self.i].isalpha() or self.text[self.i] == "_"):
            raise ValueError("expected identifier")
        self.i += 1
        while self.i < self.n and (self.text[self.i].isalnum() or self.text[self.i] in {"_", "-"}):
            self.i += 1
        return self.text[start:self.i]

    def _skip(self) -> None:
        while self.i < self.n:
            char = self.text[self.i]
            if char in " \t\r\n":
                self.i += 1
                continue
            if char == "#":
                self._skip_line()
                continue
            if char == "/" and self.i + 1 < self.n and self.text[self.i + 1] == "/":
                self._skip_line()
                continue
            if char == "/" and self.i + 1 < self.n and self.text[self.i + 1] == "*":
                self.i += 2
                end = self.text.find("*/", self.i)
                self.i = self.n if end < 0 else end + 2
                continue
            return

    def _skip_line(self) -> None:
        end = self.text.find("\n", self.i)
        self.i = self.n if end < 0 else end + 1

    def _peek(self) -> str:
        return self.text[self.i] if self.i < self.n else ""

    def _expect(self, char: str) -> None:
        self._skip()
        if self._peek() != char:
            raise ValueError(f"expected {char}")
        self.i += 1

    def _line(self) -> int:
        return self.text.count("\n", 0, self.i) + 1


def _terraform_scope(rows: list[dict]) -> dict[str, str]:
    values: dict[str, str] = {}
    for row in rows:
        name = str(row.get("Name") or "")
        value = str(row.get("Value") or "")
        if name.startswith("variable.") and name.endswith(".default"):
            values[f"var.{name.split('.')[1]}"] = value
        elif name.startswith("locals."):
            values[f"local.{name.split('.', 1)[1]}"] = value
        elif name.startswith("module.") and name.count(".") >= 2:
            values[name] = value
    return values


def _interpolate_terraform(value: str, scope: dict[str, str]) -> str:
    resolved = value
    for _ in range(4):
        updated = TF_INTERP_RE.sub(lambda match: _lookup_tf(match.group(1).strip(), scope, match.group(0)), resolved)
        updated = TF_REF_RE.sub(lambda match: _lookup_tf(match.group(0), scope, match.group(0)), updated)
        if updated == resolved:
            break
        resolved = updated
    return resolved


def _lookup_tf(expr: str, scope: dict[str, str], fallback: str) -> str:
    if expr in scope:
        return _unquote(scope[expr])
    return fallback


def _record_workflow_value(value: str) -> str:
    if not value:
        return ""
    expressions = [item.strip() for item in EXPR_RE.findall(value) if item.strip()]
    if not expressions:
        return value
    return value + "\n" + "\n".join(f"expr:{item}" for item in expressions)


def _yaml_mapping(node: Any) -> dict[str, Any]:
    if not isinstance(node, yaml.MappingNode):
        return {}
    mapping: dict[str, Any] = {}
    for key, value in node.value:
        mapping[_yaml_scalar(key)] = value
    return mapping


def _yaml_scalar(node: Any) -> str:
    if node is None:
        return ""
    if isinstance(node, yaml.ScalarNode):
        return str(node.value)
    return ""


def _yaml_line(node: Any) -> int:
    mark = getattr(node, "start_mark", None)
    if mark is None:
        return 1
    return int(mark.line) + 1


def _parent_dir(path: str) -> str:
    if "/" not in path:
        return ""
    return path.rsplit("/", 1)[0]


def _resolve_module_dir(directory: str, source: str) -> str:
    if not source or source.startswith(("git::", "github.com/", "registry.terraform.io")):
        return ""
    if "://" in source:
        return ""
    base = Path(directory) / source if directory else Path(source)
    parts: list[str] = []
    for part in base.as_posix().split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    return "/".join(parts)


def _unquote(value: str) -> str:
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
        return text[1:-1]
    return text
