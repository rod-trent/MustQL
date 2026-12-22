"""Parse source files into language-agnostic MustQL tables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from tree_sitter import Language, Node, Parser
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript

from mustql.deps import collect_dependencies
from mustql.models import (
    LANGUAGE_BY_SUFFIX,
    SKIP_DIRS,
    classify_sink,
    classify_source,
    is_sanitizer,
)
from mustql.schema import TABLES

PY_LANGUAGE = Language(tree_sitter_python.language())
JS_LANGUAGE = Language(tree_sitter_javascript.language())
TS_LANGUAGE = Language(tree_sitter_typescript.language_typescript())
TSX_LANGUAGE = Language(tree_sitter_typescript.language_tsx())

PARSERS = {
    "python": Parser(PY_LANGUAGE),
    "javascript": Parser(JS_LANGUAGE),
    "typescript": Parser(TS_LANGUAGE),
    "tsx": Parser(TSX_LANGUAGE),
}

FUNCTION_TYPES = {
    "python": {"function_definition"},
    "javascript": {
        "function_declaration",
        "function",
        "method_definition",
        "arrow_function",
        "generator_function_declaration",
    },
    "typescript": {
        "function_declaration",
        "function",
        "method_definition",
        "arrow_function",
        "generator_function_declaration",
    },
    "tsx": {
        "function_declaration",
        "function",
        "method_definition",
        "arrow_function",
        "generator_function_declaration",
    },
}

CALL_TYPES = {
    "python": {"call"},
    "javascript": {"call_expression"},
    "typescript": {"call_expression"},
    "tsx": {"call_expression"},
}

ASSIGN_TYPES = {
    "python": {"assignment", "augmented_assignment"},
    "javascript": {"assignment_expression", "variable_declarator"},
    "typescript": {"assignment_expression", "variable_declarator"},
    "tsx": {"assignment_expression", "variable_declarator"},
}


def _parser_key(language: str, suffix: str) -> str:
    if language == "typescript" and suffix == ".tsx":
        return "tsx"
    return language


def _text(node: Node | None, source: bytes) -> str:
    if node is None:
        return ""
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _line(node: Node) -> int:
    return node.start_point.row + 1


def _end_line(node: Node) -> int:
    return node.end_point.row + 1


def _child_field(node: Node, name: str) -> Node | None:
    return node.child_by_field_name(name)


@dataclass
class ExtractResult:
    tables: dict[str, list[dict]] = field(
        default_factory=lambda: {name: [] for name in TABLES}
    )
    files_seen: int = 0
    files_extracted: int = 0
    errors: list[str] = field(default_factory=list)

    def add(self, table: str, row: dict) -> None:
        row = dict(row)
        row["Id"] = len(self.tables[table]) + 1
        self.tables[table].append(row)


class Extractor:
    def __init__(self) -> None:
        self.result = ExtractResult()
        self._next_file_id = 1

    def extract_path(self, root: Path) -> ExtractResult:
        root = root.resolve()
        if root.is_file():
            self._extract_file(root, root.parent)
            self._collect_dependencies(root)
            return self.result
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for filename in filenames:
                path = Path(dirpath) / filename
                self.result.files_seen += 1
                self._extract_file(path, root)
        self._collect_dependencies(root)
        return self.result

    def _collect_dependencies(self, root: Path) -> None:
        for row in collect_dependencies(root):
            self.result.add("Dependencies", row)

    def _extract_file(self, path: Path, root: Path) -> None:
        language = LANGUAGE_BY_SUFFIX.get(path.suffix.lower())
        if not language:
            return
        try:
            source = path.read_bytes()
        except OSError as exc:
            self.result.errors.append(f"{path}: {exc}")
            return
        rel = path.resolve().relative_to(root.resolve()).as_posix()
        file_id = self._next_file_id
        self._next_file_id += 1
        text = source.decode("utf-8", errors="replace")
        self.result.add(
            "Files",
            {
                "Path": rel,
                "Language": language,
                "Lines": text.count("\n") + (0 if text.endswith("\n") or not text else 1),
                "Bytes": len(source),
            },
        )
        parser_key = _parser_key(language, path.suffix.lower())
        tree = PARSERS[parser_key].parse(source)
        walker = FileWalker(
            result=self.result,
            source=source,
            file_id=file_id,
            file=rel,
            language=language,
            parser_key=parser_key,
        )
        walker.walk(tree.root_node, function_id=0, function_name="")
        walker.emit_flows()
        self.result.files_extracted += 1


@dataclass
class Taint:
    source_kind: str
    source: str
    start_line: int
    sanitized: bool
    path: list[str]


class FileWalker:
    def __init__(
        self,
        result: ExtractResult,
        source: bytes,
        file_id: int,
        file: str,
        language: str,
        parser_key: str,
    ) -> None:
        self.result = result
        self.source = source
        self.file_id = file_id
        self.file = file
        self.language = language
        self.parser_key = parser_key
        self.function_ids: dict[tuple[int, str], int] = {}
        self.function_nodes: dict[int, Node] = {}
        self.taint_by_function: dict[int, dict[str, Taint]] = {}

    def walk(self, node: Node, function_id: int, function_name: str) -> None:
        if node.type in FUNCTION_TYPES[self.parser_key]:
            function_id, function_name = self._record_function(node)
        if node.type in CALL_TYPES[self.parser_key]:
            self._record_call(node, function_id, function_name)
        if node.type in ASSIGN_TYPES[self.parser_key]:
            self._record_assignment(node, function_id, function_name)
        if node.type in {"import_statement", "import_from_statement"}:
            self._record_python_import(node)
        if node.type == "import_statement" and self.language != "python":
            self._record_js_import(node)
        if node.type == "call_expression" and self.language != "python":
            self._record_require(node)
        for child in node.children:
            self.walk(child, function_id, function_name)

    def _record_function(self, node: Node) -> tuple[int, str]:
        name_node = _child_field(node, "name")
        name = _text(name_node, self.source) or "<anonymous>"
        params_node = _child_field(node, "parameters")
        params = _text(params_node, self.source)
        param_count = 0
        if params_node is not None:
            param_count = sum(
                1
                for child in params_node.children
                if child.type
                in {
                    "identifier",
                    "typed_parameter",
                    "default_parameter",
                    "typed_default_parameter",
                    "list_splat_pattern",
                    "dictionary_splat_pattern",
                    "required_parameter",
                    "optional_parameter",
                    "rest_pattern",
                }
            )
        row = {
            "FileId": self.file_id,
            "File": self.file,
            "Language": self.language,
            "Name": name,
            "StartLine": _line(node),
            "EndLine": _end_line(node),
            "ParameterCount": param_count,
            "Parameters": params,
        }
        self.result.add("Functions", row)
        function_id = self.result.tables["Functions"][-1]["Id"]
        self.function_nodes[function_id] = node
        self.taint_by_function[function_id] = {}
        return function_id, name

    def _callee_name(self, node: Node) -> str:
        if self.language == "python":
            return _text(_child_field(node, "function"), self.source)
        return _text(_child_field(node, "function"), self.source)

    def _args(self, node: Node) -> list[Node]:
        args = _child_field(node, "arguments")
        if args is None:
            return []
        return [child for child in args.children if child.type not in {",", "(", ")"}]

    def _record_call(self, node: Node, function_id: int, function_name: str) -> None:
        callee = self._callee_name(node)
        args = self._args(node)
        self.result.add(
            "Calls",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "FunctionId": function_id,
                "Function": function_name,
                "Callee": callee,
                "ArgCount": len(args),
                "StartLine": _line(node),
                "EndLine": _end_line(node),
                "Text": _text(node, self.source),
            },
        )
        source_kind = classify_source(callee)
        if source_kind:
            self.result.add(
                "Sources",
                {
                    "FileId": self.file_id,
                    "File": self.file,
                    "Language": self.language,
                    "FunctionId": function_id,
                    "Function": function_name,
                    "Kind": source_kind,
                    "Name": callee,
                    "StartLine": _line(node),
                    "Text": _text(node, self.source),
                },
            )
        sink_kind = classify_sink(callee, self.language)
        if sink_kind:
            self.result.add(
                "Sinks",
                {
                    "FileId": self.file_id,
                    "File": self.file,
                    "Language": self.language,
                    "FunctionId": function_id,
                    "Function": function_name,
                    "Kind": sink_kind,
                    "Callee": callee,
                    "StartLine": _line(node),
                    "Text": _text(node, self.source),
                },
            )
        if is_sanitizer(callee):
            self.result.add(
                "Sanitizers",
                {
                    "FileId": self.file_id,
                    "File": self.file,
                    "Language": self.language,
                    "FunctionId": function_id,
                    "Function": function_name,
                    "Name": callee,
                    "StartLine": _line(node),
                    "Text": _text(node, self.source),
                },
            )

    def _assignment_parts(self, node: Node) -> tuple[str, Node | None]:
        if node.type == "assignment":
            return _text(_child_field(node, "left"), self.source), _child_field(node, "right")
        if node.type == "augmented_assignment":
            return _text(_child_field(node, "left"), self.source), _child_field(node, "right")
        if node.type == "variable_declarator":
            return _text(_child_field(node, "name"), self.source), _child_field(node, "value")
        if node.type == "assignment_expression":
            return _text(_child_field(node, "left"), self.source), _child_field(node, "right")
        return "", None

    def _record_assignment(self, node: Node, function_id: int, function_name: str) -> None:
        target, value_node = self._assignment_parts(node)
        if not target:
            return
        value = _text(value_node, self.source)
        self.result.add(
            "Assignments",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "FunctionId": function_id,
                "Function": function_name,
                "Target": target,
                "Value": value,
                "StartLine": _line(node),
            },
        )
        source_kind = classify_source(value) or classify_source(target)
        if source_kind and classify_source(target):
            self.result.add(
                "Sources",
                {
                    "FileId": self.file_id,
                    "File": self.file,
                    "Language": self.language,
                    "FunctionId": function_id,
                    "Function": function_name,
                    "Kind": source_kind,
                    "Name": target,
                    "StartLine": _line(node),
                    "Text": _text(node, self.source),
                },
            )

    def _record_python_import(self, node: Node) -> None:
        if self.language != "python":
            return
        text = _text(node, self.source)
        if node.type == "import_statement":
            for child in node.children:
                if child.type == "dotted_name":
                    name = _text(child, self.source)
                    self.result.add(
                        "Imports",
                        {
                            "FileId": self.file_id,
                            "File": self.file,
                            "Language": self.language,
                            "Module": name,
                            "Name": name.split(".")[-1],
                            "Alias": "",
                            "StartLine": _line(node),
                        },
                    )
                elif child.type == "aliased_import":
                    name = _text(_child_field(child, "name"), self.source)
                    alias = _text(_child_field(child, "alias"), self.source)
                    self.result.add(
                        "Imports",
                        {
                            "FileId": self.file_id,
                            "File": self.file,
                            "Language": self.language,
                            "Module": name,
                            "Name": name.split(".")[-1],
                            "Alias": alias,
                            "StartLine": _line(node),
                        },
                    )
        elif node.type == "import_from_statement":
            module = _text(_child_field(node, "module_name"), self.source)
            for child in node.children:
                if child.type == "dotted_name" and _text(child, self.source) != module:
                    name = _text(child, self.source)
                    self.result.add(
                        "Imports",
                        {
                            "FileId": self.file_id,
                            "File": self.file,
                            "Language": self.language,
                            "Module": module,
                            "Name": name,
                            "Alias": "",
                            "StartLine": _line(node),
                        },
                    )
                elif child.type == "aliased_import":
                    name = _text(_child_field(child, "name"), self.source)
                    alias = _text(_child_field(child, "alias"), self.source)
                    self.result.add(
                        "Imports",
                        {
                            "FileId": self.file_id,
                            "File": self.file,
                            "Language": self.language,
                            "Module": module,
                            "Name": name,
                            "Alias": alias,
                            "StartLine": _line(node),
                        },
                    )
            if "import *" in text:
                self.result.add(
                    "Imports",
                    {
                        "FileId": self.file_id,
                        "File": self.file,
                        "Language": self.language,
                        "Module": module,
                        "Name": "*",
                        "Alias": "",
                        "StartLine": _line(node),
                    },
                )

    def _record_js_import(self, node: Node) -> None:
        module = ""
        source_node = _child_field(node, "source")
        if source_node is not None:
            module = _text(source_node, self.source).strip("'\"")
        names: list[str] = []
        for child in node.children:
            if child.type == "import_clause":
                names.append(_text(child, self.source))
        self.result.add(
            "Imports",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "Module": module,
                "Name": ", ".join(names) if names else module,
                "Alias": "",
                "StartLine": _line(node),
            },
        )

    def _record_require(self, node: Node) -> None:
        callee = self._callee_name(node)
        if callee != "require":
            return
        args = self._args(node)
        module = _text(args[0], self.source).strip("'\"") if args else ""
        self.result.add(
            "Imports",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "Module": module,
                "Name": module,
                "Alias": "",
                "StartLine": _line(node),
            },
        )

    def emit_flows(self) -> None:
        for function_id, node in self.function_nodes.items():
            function_name = next(
                row["Name"]
                for row in self.result.tables["Functions"]
                if row["Id"] == function_id
            )
            taint: dict[str, Taint] = {}
            self._analyze_node(node, function_id, function_name, taint)

    def _analyze_node(
        self,
        node: Node,
        function_id: int,
        function_name: str,
        taint: dict[str, Taint],
    ) -> None:
        # Stay inside this function. Nested functions are analyzed separately.
        if (
            node.type in FUNCTION_TYPES[self.parser_key]
            and node is not self.function_nodes[function_id]
        ):
            return

        if node.type in ASSIGN_TYPES[self.parser_key]:
            target, value_node = self._assignment_parts(node)
            if target and value_node is not None:
                found = self._taint_of(value_node, taint)
                if found:
                    taint[target] = Taint(
                        source_kind=found.source_kind,
                        source=found.source,
                        start_line=found.start_line,
                        sanitized=found.sanitized,
                        path=found.path + [target],
                    )
                elif target in taint and not found:
                    # Overwritten with a clean value.
                    taint.pop(target, None)

        if node.type in CALL_TYPES[self.parser_key]:
            callee = self._callee_name(node)
            sink_kind = classify_sink(callee, self.language)
            if sink_kind:
                for arg in self._args(node):
                    found = self._taint_of(arg, taint)
                    if found:
                        path = " -> ".join(found.path + [callee])
                        self.result.add(
                            "Flows",
                            {
                                "FileId": self.file_id,
                                "File": self.file,
                                "Language": self.language,
                                "FunctionId": function_id,
                                "Function": function_name,
                                "SourceKind": found.source_kind,
                                "Source": found.source,
                                "SinkKind": sink_kind,
                                "SinkCall": callee.split(".")[-1],
                                "Sanitized": found.sanitized,
                                "StartLine": found.start_line,
                                "SinkLine": _line(node),
                                "Path": path,
                            },
                        )
                        break

        for child in node.children:
            self._analyze_node(child, function_id, function_name, taint)

    def _taint_of(self, node: Node, taint: dict[str, Taint]) -> Taint | None:
        text = _text(node, self.source)
        source_kind = classify_source(text)
        if source_kind:
            return Taint(
                source_kind=source_kind,
                source=text,
                start_line=_line(node),
                sanitized=False,
                path=[text],
            )
        if node.type in CALL_TYPES[self.parser_key]:
            callee = self._callee_name(node)
            source_kind = classify_source(callee)
            if source_kind:
                return Taint(
                    source_kind=source_kind,
                    source=callee,
                    start_line=_line(node),
                    sanitized=False,
                    path=[_text(node, self.source)],
                )
            if is_sanitizer(callee):
                for arg in self._args(node):
                    found = self._taint_of(arg, taint)
                    if found:
                        return Taint(
                            source_kind=found.source_kind,
                            source=found.source,
                            start_line=found.start_line,
                            sanitized=True,
                            path=found.path + [callee],
                        )
            for arg in self._args(node):
                found = self._taint_of(arg, taint)
                if found:
                    return found
        if node.type == "identifier" and text in taint:
            return taint[text]
        if node.type in {"attribute", "member_expression", "subscript", "subscript_expression"}:
            source_kind = classify_source(text)
            if source_kind:
                return Taint(
                    source_kind=source_kind,
                    source=text,
                    start_line=_line(node),
                    sanitized=False,
                    path=[text],
                )
            root = text.split(".")[0].split("[")[0]
            if root in taint:
                current = taint[root]
                return Taint(
                    source_kind=current.source_kind,
                    source=current.source,
                    start_line=current.start_line,
                    sanitized=current.sanitized,
                    path=current.path + [text],
                )
        for child in node.children:
            found = self._taint_of(child, taint)
            if found:
                return found
        return None


def extract(path: str | Path) -> ExtractResult:
    return Extractor().extract_path(Path(path))
