"""Parse source files into language-agnostic MustQL tables."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from tree_sitter import Language, Node, Parser
import tree_sitter_c
import tree_sitter_c_sharp
import tree_sitter_cpp
import tree_sitter_go
import tree_sitter_java
import tree_sitter_javascript
import tree_sitter_kotlin
import tree_sitter_php
import tree_sitter_python
import tree_sitter_ruby
import tree_sitter_rust
import tree_sitter_swift
import tree_sitter_typescript

from mustql.deps import collect_dependencies
from mustql.iac import config_language, extract_config
from mustql.platform import extract_platform, platform_language
from mustql.match import mentions
from mustql.models import (
    LANGUAGE_BY_SUFFIX,
    SKIP_DIRS,
    classify_sink,
    classify_source,
    is_guard,
    is_sanitizer,
    load_repo_models,
    reset_models,
)
from mustql.schema import TABLES

PY_LANGUAGE = Language(tree_sitter_python.language())
JS_LANGUAGE = Language(tree_sitter_javascript.language())
TS_LANGUAGE = Language(tree_sitter_typescript.language_typescript())
TSX_LANGUAGE = Language(tree_sitter_typescript.language_tsx())
GO_LANGUAGE = Language(tree_sitter_go.language())
JAVA_LANGUAGE = Language(tree_sitter_java.language())
CSHARP_LANGUAGE = Language(tree_sitter_c_sharp.language())
RUBY_LANGUAGE = Language(tree_sitter_ruby.language())
PHP_LANGUAGE = Language(tree_sitter_php.language_php())
C_LANGUAGE = Language(tree_sitter_c.language())
CPP_LANGUAGE = Language(tree_sitter_cpp.language())
RUST_LANGUAGE = Language(tree_sitter_rust.language())
KOTLIN_LANGUAGE = Language(tree_sitter_kotlin.language())
SWIFT_LANGUAGE = Language(tree_sitter_swift.language())

PARSERS = {
    "python": Parser(PY_LANGUAGE),
    "javascript": Parser(JS_LANGUAGE),
    "typescript": Parser(TS_LANGUAGE),
    "tsx": Parser(TSX_LANGUAGE),
    "go": Parser(GO_LANGUAGE),
    "java": Parser(JAVA_LANGUAGE),
    "csharp": Parser(CSHARP_LANGUAGE),
    "ruby": Parser(RUBY_LANGUAGE),
    "php": Parser(PHP_LANGUAGE),
    "c": Parser(C_LANGUAGE),
    "cpp": Parser(CPP_LANGUAGE),
    "rust": Parser(RUST_LANGUAGE),
    "kotlin": Parser(KOTLIN_LANGUAGE),
    "swift": Parser(SWIFT_LANGUAGE),
}

CACHE_TABLES = [
    name
    for name in TABLES
    if name not in {"CallEdges", "Dependencies", "Threats"}
]
CACHE_VERSION = 13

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
    "go": {"function_declaration", "method_declaration"},
    "java": {"method_declaration", "constructor_declaration"},
    "csharp": {"method_declaration", "constructor_declaration", "local_function_statement"},
    "ruby": {"method", "singleton_method"},
    "php": {"function_definition", "method_declaration"},
    "c": {"function_definition"},
    "cpp": {"function_definition"},
    "rust": {"function_item"},
    "kotlin": {"function_declaration"},
    "swift": {"function_declaration"},
}

CALL_TYPES = {
    "python": {"call"},
    "javascript": {"call_expression"},
    "typescript": {"call_expression"},
    "tsx": {"call_expression"},
    "go": {"call_expression"},
    "java": {"method_invocation"},
    "csharp": {"invocation_expression"},
    "ruby": {"call"},
    "php": {"function_call_expression", "member_call_expression", "scoped_call_expression"},
    "c": {"call_expression"},
    "cpp": {"call_expression"},
    "rust": {"call_expression"},
    "kotlin": {"call_expression"},
    "swift": {"call_expression"},
}

ASSIGN_TYPES = {
    "python": {"assignment", "augmented_assignment"},
    "javascript": {"assignment_expression", "variable_declarator"},
    "typescript": {"assignment_expression", "variable_declarator"},
    "tsx": {"assignment_expression", "variable_declarator"},
    "go": {"short_var_declaration", "assignment_statement"},
    "java": {"assignment_expression", "variable_declarator"},
    "csharp": {"assignment_expression", "variable_declarator", "local_declaration_statement"},
    "ruby": {"assignment"},
    "php": {"assignment_expression"},
    "c": {"init_declarator", "assignment_expression"},
    "cpp": {"init_declarator", "assignment_expression"},
    "rust": {"let_declaration", "assignment_expression"},
    "kotlin": {"property_declaration", "assignment"},
    "swift": {"property_declaration", "assignment"},
}

CLASS_TYPES = {
    "python": {"class_definition"},
    "javascript": {"class_declaration"},
    "typescript": {"class_declaration"},
    "tsx": {"class_declaration"},
    "go": {"type_declaration"},
    "java": {"class_declaration", "interface_declaration", "enum_declaration"},
    "csharp": {"class_declaration", "interface_declaration", "struct_declaration"},
    "ruby": {"class", "module"},
    "php": {"class_declaration", "interface_declaration"},
    "c": {"struct_specifier"},
    "cpp": {"class_specifier", "struct_specifier"},
    "rust": {"struct_item", "enum_item", "trait_item"},
    "kotlin": {"class_declaration", "object_declaration"},
    "swift": {"class_declaration", "protocol_declaration"},
}

LITERAL_TYPES = {
    "python": {"string", "integer", "float"},
    "javascript": {"string", "template_string", "number"},
    "typescript": {"string", "template_string", "number"},
    "tsx": {"string", "template_string", "number"},
    "go": {"interpreted_string_literal", "raw_string_literal", "int_literal", "float_literal"},
    "java": {"string_literal", "decimal_integer_literal", "decimal_floating_point_literal"},
    "csharp": {"string_literal", "integer_literal", "real_literal"},
    "ruby": {"string", "integer", "float"},
    "php": {"string", "encapsed_string", "integer", "float"},
    "c": {"string_literal", "number_literal"},
    "cpp": {"string_literal", "number_literal"},
    "rust": {"string_literal", "integer_literal", "float_literal"},
    "kotlin": {"string_literal", "integer_literal", "real_literal"},
    "swift": {"line_string_literal", "integer_literal", "real_literal"},
}

ACCESS_TYPES = {
    "attribute",
    "member_expression",
    "member_access_expression",
    "subscript",
    "subscript_expression",
    "element_access_expression",
    "field_expression",
    "selector_expression",
    "index_expression",
    "field_access",
    "array_access",
    "element_reference",
}

BRANCH_TYPES = {
    "if_expression",
    "if_statement",
    "elif_clause",
    "else_clause",
    "if",
    "unless",
    "switch_statement",
    "switch_expression",
    "expression_switch_statement",
    "type_switch_statement",
    "case",
    "when",
    "try_statement",
    "try",
    "catch_clause",
    "rescue",
    "for_statement",
    "for",
    "while_statement",
    "while",
    "do_statement",
}

BRANCH_KIND = {
    "if_expression": "if",
    "if_statement": "if",
    "elif_clause": "elif",
    "else_clause": "else",
    "if": "if",
    "unless": "unless",
    "switch_statement": "switch",
    "switch_expression": "switch",
    "expression_switch_statement": "switch",
    "type_switch_statement": "switch",
    "case": "case",
    "when": "case",
    "try_statement": "try",
    "try": "try",
    "catch_clause": "catch",
    "rescue": "catch",
    "for_statement": "for",
    "for": "for",
    "while_statement": "while",
    "while": "while",
    "do_statement": "while",
}

COMMENT_TYPES = {
    "python": {"comment"},
    "rust": {"line_comment", "block_comment"},
    "kotlin": {"line_comment", "block_comment"},
    "swift": {"comment"},
    "javascript": {"comment"},
    "typescript": {"comment"},
    "tsx": {"comment"},
    "go": {"comment"},
    "java": {"line_comment", "block_comment"},
    "csharp": {"comment"},
    "ruby": {"comment"},
    "php": {"comment"},
    "c": {"comment"},
    "cpp": {"comment"},
}

RETURN_TYPES = {
    "python": {"return_statement"},
    "rust": {"return_expression"},
    "kotlin": {"return_expression"},
    "swift": {"control_transfer_statement"},
    "javascript": {"return_statement"},
    "typescript": {"return_statement"},
    "tsx": {"return_statement"},
    "go": {"return_statement"},
    "java": {"return_statement"},
    "csharp": {"return_statement"},
    "ruby": {"return"},
    "php": {"return_statement"},
    "c": {"return_statement"},
    "cpp": {"return_statement"},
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
    cache_hits: int = 0
    errors: list[str] = field(default_factory=list)

    def add(self, table: str, row: dict) -> None:
        row = dict(row)
        row["Id"] = len(self.tables[table]) + 1
        self.tables[table].append(row)


class Extractor:
    def __init__(self) -> None:
        self.result = ExtractResult()
        self._next_file_id = 1
        self.cache_path: Path | None = None
        self.full = False
        self.cache_hits = 0
        self._cache: dict[str, dict] = {}

    def extract_path(self, root: Path, cache_path: Path | None = None, full: bool = False) -> ExtractResult:
        root = root.resolve()
        self.cache_path = cache_path
        self.full = full
        self._cache = {} if full else _load_extract_cache(cache_path)
        load_repo_models(root if root.is_dir() else root.parent)
        try:
            return self._extract_loaded(root)
        finally:
            reset_models()

    def _extract_loaded(self, root: Path) -> ExtractResult:
        if root.is_file():
            self._extract_file(root, root.parent)
            self._collect_dependencies(root)
            if self.cache_path is not None:
                _write_extract_cache(self.cache_path, self.result)
            self._finish()
            return self.result
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for filename in filenames:
                path = Path(dirpath) / filename
                self.result.files_seen += 1
                self._extract_file(path, root)
        self._collect_dependencies(root)
        if self.cache_path is not None:
            _write_extract_cache(self.cache_path, self.result)
        self._finish()
        return self.result

    def _collect_dependencies(self, root: Path) -> None:
        for row in collect_dependencies(root):
            self.result.add("Dependencies", row)

    def _finish(self) -> None:
        from mustql.flow import emit_program_flows
        from mustql.resolve import resolve_names

        from mustql.flow import emit_resolved_local_flows

        from mustql.iac import resolve_iac
        from mustql.resolve import resolve_dynamic_calls

        resolve_iac(self.result)
        resolve_names(self.result)
        resolve_dynamic_calls(self.result)
        resolve_names(self.result)
        _emit_call_edges(self.result)
        emit_resolved_local_flows(self.result)
        _emit_cross_function_flows(self.result)
        emit_program_flows(self.result)

    def _extract_file(self, path: Path, root: Path) -> None:
        try:
            source = path.read_bytes()
        except OSError as exc:
            self.result.errors.append(f"{path}: {exc}")
            return
        language = (
            LANGUAGE_BY_SUFFIX.get(path.suffix.lower())
            or config_language(path)
            or platform_language(path, source)
        )
        if not language:
            return
        rel = path.resolve().relative_to(root.resolve()).as_posix()
        digest = hashlib.sha256(source).hexdigest()
        cached = None if self.full else (self._cache.get("files") or {}).get(rel)
        if cached and cached.get("hash") == digest:
            self._load_cached_file(cached)
            self.result.cache_hits += 1
            self.result.files_extracted += 1
            return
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
                "Hash": digest,
            },
        )
        if language in {"workflow", "docker", "shell", "terraform"}:
            extract_config(self.result, path, root, file_id, language, source)
            self.result.files_extracted += 1
            return
        if language in {"kubernetes", "helm", "cloudformation", "bicep", "ansible"}:
            extract_platform(self.result, path, root, file_id, language, source)
            self.result.files_extracted += 1
            return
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

    def _load_cached_file(self, cached: dict) -> None:
        tables = cached.get("tables") or {}
        file_id = self._next_file_id
        self._next_file_id += 1
        function_ids: dict[int, int] = {}
        call_ids: dict[int, int] = {}
        for row in tables.get("Files") or []:
            item = dict(row)
            item["Id"] = file_id
            self.result.tables["Files"].append(item)
        for row in tables.get("Functions") or []:
            item = dict(row)
            old_id = int(item.get("Id") or 0)
            item["FileId"] = file_id
            self.result.add("Functions", item)
            function_ids[old_id] = self.result.tables["Functions"][-1]["Id"]
        for row in tables.get("Calls") or []:
            item = dict(row)
            old_id = int(item.get("Id") or 0)
            item["FileId"] = file_id
            item["FunctionId"] = function_ids.get(int(item.get("FunctionId") or 0), 0)
            self.result.add("Calls", item)
            call_ids[old_id] = self.result.tables["Calls"][-1]["Id"]
        for table in CACHE_TABLES:
            if table in {"Files", "Functions", "Calls"}:
                continue
            for row in tables.get(table) or []:
                item = dict(row)
                if "FileId" in item:
                    item["FileId"] = file_id
                if "FunctionId" in item:
                    item["FunctionId"] = function_ids.get(int(item.get("FunctionId") or 0), 0)
                if "CallId" in item:
                    item["CallId"] = call_ids.get(int(item.get("CallId") or 0), 0)
                self.result.add(table, item)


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
            self._record_function_routes(node, function_id, function_name)
        if node.type in CLASS_TYPES[self.parser_key]:
            self._record_class(node)
        if node.type in CALL_TYPES[self.parser_key]:
            self._record_call(node, function_id, function_name)
        if node.type in ASSIGN_TYPES[self.parser_key]:
            self._record_assignment(node, function_id, function_name)
        if node.type in ACCESS_TYPES:
            self._record_access(node, function_id, function_name)
        if node.type in BRANCH_TYPES:
            self._record_branch(node, function_id, function_name)
        if node.type == "decorator":
            text = _text(node, self.source).lstrip("@")
            if is_guard(text):
                self._record_guard_text(text, node, function_id, function_name, "auth")
            if function_id:
                self._record_route_text(text, node, function_id, function_name)
        if node.type in {"annotation", "marker_annotation"} and function_id:
            self._record_route_text(_text(node, self.source).lstrip("@"), node, function_id, function_name)
        if node.type in LITERAL_TYPES[self.parser_key]:
            self._record_literal(node, function_id, function_name)
        if node.type in COMMENT_TYPES[self.parser_key]:
            self._record_comment(node)
        if node.type in RETURN_TYPES[self.parser_key]:
            self._record_return(node, function_id, function_name)
        if node.type in {
            "identifier",
            "variable_name",
            "subscript",
            "subscript_expression",
            "member_access_expression",
            "member_expression",
            "attribute",
            "element_access_expression",
        }:
            self._record_source_expr(node, function_id, function_name)
        if node.type in {
            "require_expression",
            "require_once_expression",
            "include_expression",
            "include_once_expression",
        }:
            self._record_php_include(node)
        if node.type in {"import_statement", "import_from_statement"}:
            self._record_python_import(node)
        if node.type == "import_statement" and self.language not in {"python", "go", "java"}:
            self._record_js_import(node)
        if node.type in {"import_declaration", "using_directive", "namespace_use_declaration", "preproc_include"} and self.language in {
            "go",
            "java",
            "csharp",
            "php",
            "c",
            "cpp",
            "swift",
        }:
            self._record_mod_import(node)
        if node.type in {"use_declaration", "import_header"} or (
            self.language == "kotlin" and node.type == "import"
        ):
            self._record_mod_import(node)
        if node.type in {"call_expression", "call"} and self.language not in {"python", "go"}:
            self._record_require(node)
        for child in node.children:
            self.walk(child, function_id, function_name)

    def _record_function(self, node: Node) -> tuple[int, str]:
        name_node = _child_field(node, "name")
        name = _text(name_node, self.source) or _nested_name(node, self.source) or "<anonymous>"
        params_node = _child_field(node, "parameters") or _nested_params(node)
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
                    "parameter_declaration",
                    "formal_parameter",
                    "parameter",
                    "simple_parameter",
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
        self._record_parameters(node, function_id, name)
        if params_node is None:
            self._record_direct_parameters(node, function_id, name)
        return function_id, name

    def _record_class(self, node: Node) -> None:
        name = _text(_child_field(node, "name"), self.source) or _nested_name(node, self.source) or "<anonymous>"
        self.result.add(
            "Classes",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "Name": name,
                "StartLine": _line(node),
                "EndLine": _end_line(node),
            },
        )

    def _record_parameters(self, node: Node, function_id: int, function_name: str) -> None:
        params_node = _child_field(node, "parameters") or _nested_params(node)
        if params_node is None:
            return
        index = 0
        for child in params_node.children:
            name = ""
            if child.type in {"identifier", "variable_name", "required_parameter", "optional_parameter"}:
                name = _text(_child_field(child, "pattern") or _child_field(child, "name") or child, self.source)
                if child.type in {"identifier", "variable_name"}:
                    name = _text(child, self.source)
            elif child.type in {
                "parameter_declaration",
                "formal_parameter",
                "typed_parameter",
                "default_parameter",
                "parameter",
                "simple_parameter",
            }:
                name = _text(_child_field(child, "name"), self.source)
                if not name:
                    name = _last_identifier(child, self.source)
            if not name or name in {"(", ")", ","}:
                continue
            self.result.add(
                "Parameters",
                {
                    "FileId": self.file_id,
                    "File": self.file,
                    "Language": self.language,
                    "FunctionId": function_id,
                    "Function": function_name,
                    "Name": name.split(":")[0].strip(),
                    "Index": index,
                    "StartLine": _line(child),
                },
            )
            index += 1

    def _record_direct_parameters(self, node: Node, function_id: int, function_name: str) -> None:
        index = 0
        for child in node.children:
            if child.type != "parameter":
                continue
            name = _text(_child_field(child, "name"), self.source) or _last_identifier(child, self.source)
            if not name:
                continue
            self.result.add(
                "Parameters",
                {
                    "FileId": self.file_id,
                    "File": self.file,
                    "Language": self.language,
                    "FunctionId": function_id,
                    "Function": function_name,
                    "Name": name.split(":")[0].strip(),
                    "Index": index,
                    "StartLine": _line(child),
                },
            )
            index += 1

    def _record_function_routes(self, node: Node, function_id: int, function_name: str) -> None:
        parent = node.parent
        if parent is None:
            return
        for child in parent.children:
            if child.start_byte >= node.start_byte:
                break
            if child.type in {"decorator", "annotation", "marker_annotation"}:
                self._record_route_text(_text(child, self.source).lstrip("@"), child, function_id, function_name)

    def _record_route_call(self, node: Node, callee: str, function_id: int, function_name: str) -> None:
        parent = node.parent
        while parent is not None:
            if parent.type == "decorator":
                return
            parent = parent.parent
        short = callee.split(".")[-1].lower()
        if short not in {"get", "post", "put", "delete", "patch", "route", "use"}:
            return
        args = self._args(node)
        if not args:
            return
        path = _text(args[0], self.source).strip("'\"")
        if not path.startswith("/"):
            return
        method = "GET" if short in {"get", "route", "use"} else short.upper()
        handler = function_name
        handler_id = function_id
        if not handler and len(args) > 1:
            handler = _text(args[1], self.source).split("(")[0].strip()
        self._add_route(method, path, node, handler_id, handler)

    def _record_route_text(
        self,
        text: str,
        node: Node,
        function_id: int,
        function_name: str,
    ) -> None:
        lowered = text.lower()
        if not any(token in lowered for token in ("route", "mapping", "get(", "post(", "put(", "delete(", "patch(")):
            return
        method = "GET"
        for candidate in ("POST", "PUT", "DELETE", "PATCH", "GET"):
            if candidate.lower() in lowered:
                method = candidate
                break
        path = ""
        if "(" in text and ")" in text:
            inner = text.split("(", 1)[1].rsplit(")", 1)[0]
            path = inner.split(",")[0].strip().strip("'\"")
        if path.startswith("/") or "route" in lowered or "mapping" in lowered:
            self._add_route(method, path or "/", node, function_id, function_name)

    def _add_route(
        self,
        method: str,
        path: str,
        node: Node,
        function_id: int,
        function_name: str,
    ) -> None:
        self.result.add(
            "Routes",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "FunctionId": function_id,
                "Function": function_name,
                "Method": method,
                "Path": path,
                "StartLine": _line(node),
            },
        )

    def _record_literal(self, node: Node, function_id: int, function_name: str) -> None:
        text = _text(node, self.source)
        kind = "string" if any(token in node.type for token in ("string", "template")) else "number"
        self.result.add(
            "Literals",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "FunctionId": function_id,
                "Function": function_name,
                "Kind": kind,
                "Value": text,
                "StartLine": _line(node),
            },
        )

    def _record_comment(self, node: Node) -> None:
        self.result.add(
            "Comments",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "Text": _text(node, self.source),
                "StartLine": _line(node),
            },
        )

    def _record_source_expr(self, node: Node, function_id: int, function_name: str) -> None:
        text = _text(node, self.source)
        if not text or len(text) > 80:
            return
        kind = classify_source(text)
        if not kind:
            return
        key = (self.file, _line(node), text)
        existing = getattr(self, "_source_keys", None)
        if existing is None:
            self._source_keys = set()
            existing = self._source_keys
        if key in existing:
            return
        existing.add(key)
        self.result.add(
            "Sources",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "FunctionId": function_id,
                "Function": function_name,
                "Kind": kind,
                "Name": text,
                "StartLine": _line(node),
                "Text": text,
            },
        )

    def _record_php_include(self, node: Node) -> None:
        text = _text(node, self.source)
        module = text.split("(", 1)[-1].strip(" ;)'\"")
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

    def _record_return(self, node: Node, function_id: int, function_name: str) -> None:
        value = _text(node, self.source)
        self.result.add(
            "Returns",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "FunctionId": function_id,
                "Function": function_name,
                "Value": value,
                "StartLine": _line(node),
            },
        )

    def _record_mod_import(self, node: Node) -> None:
        text = _text(node, self.source)
        module = text.replace("import", "", 1).replace(";", "").strip().strip('"')
        self.result.add(
            "Imports",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "Module": module,
                "Name": module.split(".")[-1].split("/")[-1],
                "Alias": "",
                "StartLine": _line(node),
            },
        )

    def _callee_name(self, node: Node) -> str:
        if self.language in {"java", "csharp"}:
            name = _text(_child_field(node, "name") or _child_field(node, "function"), self.source)
            obj = _child_field(node, "object") or _child_field(node, "expression")
            if obj is not None and name:
                return f"{_text(obj, self.source)}.{name.split('.')[-1]}"
            return name
        if self.language in {"kotlin", "swift"}:
            for child in node.children:
                if child.type in {"value_arguments", "call_suffix", "(", ")"}:
                    continue
                text = _text(child, self.source)
                if text:
                    return text
            return _text(node, self.source).split("(", 1)[0]
        if self.language == "ruby":
            method = _child_field(node, "method") or _child_field(node, "name")
            receiver = _child_field(node, "receiver")
            name = _text(method, self.source)
            if not name:
                idents = [child for child in node.children if child.type in {"identifier", "constant"}]
                name = _text(idents[-1], self.source) if idents else _text(node, self.source)
            if receiver is not None:
                return f"{_text(receiver, self.source)}.{name}"
            return name
        function = _child_field(node, "function") or _child_field(node, "name")
        return _text(function, self.source)

    def _args(self, node: Node) -> list[Node]:
        args = _child_field(node, "arguments")
        if args is None:
            for child in node.children:
                if child.type in {"arguments", "value_arguments"}:
                    args = child
                    break
                if child.type == "call_suffix":
                    for nested in child.children:
                        if nested.type == "value_arguments":
                            args = nested
                            break
        if args is None:
            return []
        skip = {",", "(", ")", "argument"}
        items = []
        for child in args.children:
            if child.type in {",", "(", ")"}:
                continue
            if child.type == "argument" and child.children:
                items.append(child.children[-1] if child.children[-1].type != "," else child)
            else:
                items.append(child)
        return items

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
                "ResolvedCallee": callee,
                "ArgCount": len(args),
                "StartLine": _line(node),
                "EndLine": _end_line(node),
                "Text": _text(node, self.source),
            },
        )
        call_id = self.result.tables["Calls"][-1]["Id"]
        for index, arg in enumerate(args):
            self.result.add(
                "Arguments",
                {
                    "FileId": self.file_id,
                    "File": self.file,
                    "Language": self.language,
                    "FunctionId": function_id,
                    "Function": function_name,
                    "CallId": call_id,
                    "Callee": callee,
                    "Index": index,
                    "Value": _text(arg, self.source),
                    "StartLine": _line(arg),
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
        if is_guard(callee):
            self._record_guard_text(callee, node, function_id, function_name, "auth")
        self._record_route_call(node, callee, function_id, function_name)

    def _assignment_parts(self, node: Node) -> tuple[str, Node | None]:
        if node.type == "assignment":
            return _text(_child_field(node, "left"), self.source), _child_field(node, "right")
        if node.type == "augmented_assignment":
            return _text(_child_field(node, "left"), self.source), _child_field(node, "right")
        if node.type == "variable_declarator":
            return _text(_child_field(node, "name"), self.source), _child_field(node, "value")
        if node.type == "assignment_expression":
            return _text(_child_field(node, "left"), self.source), _child_field(node, "right")
        if node.type in {"short_var_declaration", "assignment_statement"}:
            return _text(_child_field(node, "left"), self.source), _child_field(node, "right")
        if node.type == "init_declarator":
            target = _text(_child_field(node, "declarator"), self.source)
            value = _child_field(node, "value")
            return target.replace("*", "").strip(), value
        if node.type == "let_declaration":
            target = _text(_child_field(node, "pattern") or _child_field(node, "name"), self.source)
            if not target:
                target = _last_identifier(node, self.source)
            return target, _child_field(node, "value")
        if node.type == "property_declaration":
            target = ""
            value = None
            seen_eq = False
            for child in node.children:
                if child.type == "=":
                    seen_eq = True
                    continue
                if not seen_eq and child.type in {
                    "identifier",
                    "simple_identifier",
                    "variable_declaration",
                    "pattern",
                }:
                    target = _text(child, self.source).replace("val", "").replace("var", "").replace("let", "").strip()
                    if child.type in {"variable_declaration", "pattern"}:
                        target = _last_identifier(child, self.source) or target
                elif seen_eq:
                    value = child
            return target, value
        if node.type == "local_declaration_statement":
            text = _text(node, self.source)
            if "=" in text:
                left, right = text.split("=", 1)
                target = left.strip().split()[-1]
                return target, node
            return "", None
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
        if _is_access_path(target):
            self._add_access("write", target, node, function_id, function_name)
        sink_kind = classify_sink(target, self.language) or classify_sink(target.split(".")[-1], self.language)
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
                    "Callee": target,
                    "StartLine": _line(node),
                    "Text": _text(node, self.source),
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

    def _record_access(self, node: Node, function_id: int, function_name: str) -> None:
        text = _text(node, self.source).strip()
        if not _is_access_path(text):
            return
        kind = "write" if _is_write_access(node, self.parser_key) else "read"
        if kind == "write":
            return
        self._add_access(kind, text, node, function_id, function_name)

    def _add_access(
        self,
        kind: str,
        path: str,
        node: Node,
        function_id: int,
        function_name: str,
    ) -> None:
        obj, name = _access_parts(path)
        self.result.add(
            "Accesses",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "FunctionId": function_id,
                "Function": function_name,
                "Kind": kind,
                "Object": obj,
                "Name": name,
                "Path": path,
                "StartLine": _line(node),
            },
        )

    def _record_branch(self, node: Node, function_id: int, function_name: str) -> None:
        condition_node = (
            _child_field(node, "condition")
            or _child_field(node, "value")
            or _child_field(node, "predicate")
        )
        condition = _text(condition_node, self.source) if condition_node is not None else ""
        kind = BRANCH_KIND.get(node.type, node.type)
        self.result.add(
            "Branches",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "FunctionId": function_id,
                "Function": function_name,
                "Kind": kind,
                "Condition": condition,
                "StartLine": _line(node),
                "EndLine": _end_line(node),
            },
        )
        if condition and is_guard(condition):
            self._record_guard_text(condition, node, function_id, function_name, "check")

    def _record_guard_text(
        self,
        name: str,
        node: Node,
        function_id: int,
        function_name: str,
        kind: str,
    ) -> None:
        self.result.add(
            "Guards",
            {
                "FileId": self.file_id,
                "File": self.file,
                "Language": self.language,
                "FunctionId": function_id,
                "Function": function_name,
                "Kind": kind,
                "Name": name.split("(")[0].strip(),
                "Condition": _text(node, self.source),
                "StartLine": _line(node),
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
        if callee not in {"require", "require_relative"}:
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
                sink_kind = classify_sink(target, self.language) or classify_sink(
                    target.split(".")[-1], self.language
                )
                if sink_kind and found:
                    path = " -> ".join(found.path + [target])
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
                            "SinkCall": target.split(".")[-1],
                            "Sanitized": found.sanitized,
                            "StartLine": found.start_line,
                            "SinkLine": _line(node),
                            "Path": path,
                        },
                    )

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
        found = _lookup_taint(text, taint)
        if found and node.type in ACCESS_TYPES | {"identifier"}:
            return Taint(
                source_kind=found.source_kind,
                source=found.source,
                start_line=found.start_line,
                sanitized=found.sanitized,
                path=found.path + ([text] if text not in found.path else []),
            )
        if node.type in ACCESS_TYPES:
            source_kind = classify_source(text)
            if source_kind:
                return Taint(
                    source_kind=source_kind,
                    source=text,
                    start_line=_line(node),
                    sanitized=False,
                    path=[text],
                )
        for child in node.children:
            found = self._taint_of(child, taint)
            if found:
                return found
        return None


def _emit_call_edges(result: ExtractResult) -> None:
    functions_by_name: dict[str, list[dict]] = {}
    for function in result.tables["Functions"]:
        functions_by_name.setdefault(function["Name"], []).append(function)
    imports_by_file: dict[str, list[dict]] = {}
    for row in result.tables["Imports"]:
        imports_by_file.setdefault(row["File"], []).append(row)
    for call in result.tables["Calls"]:
        target, match = _resolve_call_target(call, functions_by_name, imports_by_file)
        result.add(
            "CallEdges",
            {
                "File": call["File"],
                "Language": call["Language"],
                "CallerId": call["FunctionId"],
                "Caller": call["Function"],
                "Callee": call["Callee"],
                "CalleeId": target["Id"] if target else 0,
                "CalleeFile": target["File"] if target else "",
                "Match": match,
                "StartLine": call["StartLine"],
            },
        )


def _resolve_call_target(
    call: dict,
    functions_by_name: dict[str, list[dict]],
    imports_by_file: dict[str, list[dict]],
) -> tuple[dict | None, str]:
    resolved = str(call.get("ResolvedCallee") or call.get("Callee") or "")
    short = resolved.split(".")[-1]
    candidates = list(functions_by_name.get(short) or [])
    if not candidates:
        return None, ""
    same_lang = [item for item in candidates if item.get("Language") == call.get("Language")]
    pool = same_lang or candidates
    hints = _module_hints(call, resolved, imports_by_file.get(call["File"], []))
    imported = [item for item in pool if _file_matches_hints(item["File"], hints)]
    if imported:
        return imported[0], "import"
    same_file = [item for item in pool if item["File"] == call["File"]]
    if same_file:
        return same_file[0], "same-file"
    receiver = resolved.split(".")[0] if "." in resolved else ""
    if receiver in {"self", "this", "cls"}:
        same_file = [item for item in pool if item["File"] == call["File"]]
        if same_file:
            return same_file[0], "same-file"
    return pool[0], "name"


def _module_hints(call: dict, resolved: str, imports: list[dict]) -> set[str]:
    hints: set[str] = set()
    if "." in resolved:
        hints.add(resolved.split(".")[0].lower())
        hints.add(resolved.rsplit(".", 1)[0].lower())
    callee = str(call.get("Callee") or "")
    short = callee.split(".")[-1]
    for row in imports:
        names = {
            str(row.get("Alias") or "").lower(),
            str(row.get("Name") or "").lower(),
            str(row.get("Module") or "").split(".")[-1].split("/")[-1].lower(),
        }
        if short.lower() in names or callee.split(".")[0].lower() in names:
            module = str(row.get("Module") or row.get("Name") or "")
            if module:
                hints.add(module.lower())
                hints.add(module.split(".")[-1].split("/")[-1].lower())
    return {item for item in hints if item}


def _file_matches_hints(path: str, hints: set[str]) -> bool:
    lowered = path.lower().replace("\\", "/")
    stem = Path(lowered).stem
    parts = set(Path(lowered).with_suffix("").parts)
    for hint in hints:
        token = hint.replace(".", "/").strip("/")
        if not token:
            continue
        if stem == token or token in parts or lowered.endswith(token + Path(lowered).suffix):
            return True
        if token.replace("/", ".") in lowered.replace("/", "."):
            return True
    return False


def _emit_cross_function_flows(result: ExtractResult) -> None:
    params_by_fn: dict[int, list[dict]] = {}
    for param in result.tables["Parameters"]:
        params_by_fn.setdefault(param["FunctionId"], []).append(param)
    sinks_by_fn: dict[int, list[dict]] = {}
    for sink in result.tables["Sinks"]:
        sinks_by_fn.setdefault(sink["FunctionId"], []).append(sink)
    functions = {row["Id"]: row for row in result.tables["Functions"]}
    sources_by_fn: dict[int, list[dict]] = {}
    for source in result.tables["Sources"]:
        sources_by_fn.setdefault(source["FunctionId"], []).append(source)
    assigns_by_fn: dict[int, list[dict]] = {}
    for assign in result.tables["Assignments"]:
        assigns_by_fn.setdefault(assign["FunctionId"], []).append(assign)

    wrappers: dict[int, list[tuple[dict, dict]]] = {}
    for function_id, sinks in sinks_by_fn.items():
        for sink in sinks:
            for param in params_by_fn.get(function_id, []):
                if param["Name"] and mentions(param["Name"], str(sink.get("Text") or "")):
                    wrappers.setdefault(function_id, []).append((param, sink))

    existing = {
        (row["File"], row["Function"], row["SinkCall"], row["Path"])
        for row in result.tables["Flows"]
    }
    for edge in result.tables["CallEdges"]:
        callee_id = edge.get("CalleeId") or 0
        if not callee_id or callee_id not in wrappers:
            continue
        caller_id = edge.get("CallerId") or 0
        tainted_names = _tainted_names(caller_id, sources_by_fn, assigns_by_fn)
        call = next(
            (
                row
                for row in result.tables["Calls"]
                if row["FunctionId"] == caller_id
                and row["Callee"] == edge["Callee"]
                and row["StartLine"] == edge["StartLine"]
            ),
            None,
        )
        if call is None:
            continue
        passed_indexes = _tainted_arg_indexes(result, call, tainted_names)
        if not passed_indexes:
            continue
        call_text = str(call.get("Text") or "")
        source = next(
            (
                item
                for item in sources_by_fn.get(caller_id, [])
                if item["Name"] in tainted_names or item["Name"] in call_text
            ),
            None,
        )
        if source is None:
            assigned = next(
                (
                    item
                    for item in assigns_by_fn.get(caller_id, [])
                    if item["Target"] in tainted_names and classify_source(str(item.get("Value") or ""))
                ),
                None,
            )
            if assigned is None:
                continue
            source_kind = classify_source(str(assigned.get("Value") or "")) or "remote"
            source_name = assigned["Target"]
            start_line = assigned["StartLine"]
        else:
            source_kind = source["Kind"]
            source_name = source["Name"]
            start_line = source["StartLine"]
        caller = functions.get(caller_id) or {}
        for param, sink in wrappers[callee_id]:
            if param.get("Index") not in passed_indexes:
                continue
            path = f"{source_name} -> {edge['Callee']}({param['Name']}) -> {sink['Callee']}"
            key = (call["File"], call["Function"], sink["Callee"].split(".")[-1], path)
            if key in existing:
                continue
            existing.add(key)
            result.add(
                "Flows",
                {
                    "FileId": call["FileId"],
                    "File": call["File"],
                    "Language": call["Language"],
                    "FunctionId": caller_id,
                    "Function": call["Function"] or caller.get("Name") or "",
                    "SourceKind": source_kind,
                    "Source": source_name,
                    "SinkKind": sink["Kind"],
                    "SinkCall": str(sink["Callee"]).split(".")[-1],
                    "Sanitized": False,
                    "StartLine": start_line,
                    "SinkLine": sink["StartLine"],
                    "Path": path,
                },
            )


def _tainted_arg_indexes(result: ExtractResult, call: dict, names: set[str]) -> set[int]:
    args = [row for row in result.tables["Arguments"] if row.get("CallId") == call.get("Id")]
    if args:
        return {
            int(row.get("Index") or 0)
            for row in args
            if any(mentions(name, str(row.get("Value") or "")) for name in names)
        }
    text = str(call.get("Text") or "")
    if any(mentions(name, text) for name in names):
        return {0}
    return set()


def _tainted_names(
    function_id: int,
    sources_by_fn: dict[int, list[dict]],
    assigns_by_fn: dict[int, list[dict]],
) -> set[str]:
    names: set[str] = set()
    for source in sources_by_fn.get(function_id, []):
        names.add(str(source.get("Name") or ""))
    changed = True
    while changed:
        changed = False
        for assign in assigns_by_fn.get(function_id, []):
            target = str(assign.get("Target") or "")
            value = str(assign.get("Value") or "")
            if not target:
                continue
            if classify_source(value) or any(mentions(name, value) or name == value for name in names):
                if target not in names:
                    names.add(target)
                    changed = True
            root = target.split(".")[0].split("[")[0]
            if root in names and target not in names:
                names.add(target)
                changed = True
    return names


def _nested_name(node: Node, source: bytes) -> str:
    declarator = _child_field(node, "declarator")
    if declarator is not None:
        ident = _child_field(declarator, "declarator") or declarator
        text = _text(ident, source)
        return text.split("(")[0].replace("*", "").strip()
    for child in node.children:
        if child.type in {"identifier", "name", "constant"}:
            return _text(child, source)
    return ""


def _nested_params(node: Node) -> Node | None:
    for field in ("parameters", "parameter_list", "function_value_parameters"):
        params = _child_field(node, field)
        if params is not None:
            return params
    declarator = _child_field(node, "declarator")
    if declarator is not None:
        for field in ("parameters", "parameter_list"):
            params = _child_field(declarator, field)
            if params is not None:
                return params
    for child in node.children:
        if child.type in {"parameter_list", "formal_parameters", "method_parameters", "function_value_parameters", "parameters"}:
            return child
        nested = _nested_params(child) if child.type in {"function_declarator", "pointer_declarator"} else None
        if nested is not None:
            return nested
    return None


def _last_identifier(node: Node, source: bytes) -> str:
    found = ""
    if node.type in {"identifier", "variable_name", "name"}:
        found = _text(node, source)
    for child in node.children:
        nested = _last_identifier(child, source)
        if nested:
            found = nested
    return found


def _is_access_path(text: str) -> bool:
    return bool(text) and ("." in text or "[" in text or "->" in text)


def _access_parts(path: str) -> tuple[str, str]:
    text = path.strip()
    if "[" in text:
        obj, rest = text.split("[", 1)
        return obj.strip(), rest.rstrip("]").strip().strip("'\"")
    if "->" in text:
        obj, name = text.rsplit("->", 1)
        return obj.strip(), name.strip()
    if "." in text:
        obj, name = text.rsplit(".", 1)
        return obj.strip(), name.strip()
    return text, text


def _is_write_access(node: Node, parser_key: str) -> bool:
    parent = node.parent
    if parent is None or parent.type not in ASSIGN_TYPES[parser_key]:
        return False
    left = (
        _child_field(parent, "left")
        or _child_field(parent, "name")
        or _child_field(parent, "declarator")
    )
    return left is not None and left.start_byte == node.start_byte and left.end_byte == node.end_byte


def _lookup_taint(text: str, taint: dict[str, Taint]) -> Taint | None:
    if not text:
        return None
    if text in taint:
        return taint[text]
    for key, current in taint.items():
        if not key:
            continue
        if text.startswith(key + ".") or text.startswith(key + "[") or text.startswith(key + "->"):
            return current
    root = text.split(".")[0].split("[")[0].split("->")[0]
    if root and root in taint:
        return taint[root]
    return None


def extract(path: str | Path, cache_path: Path | None = None, full: bool = False) -> ExtractResult:
    return Extractor().extract_path(Path(path), cache_path=cache_path, full=full)


def _load_extract_cache(cache_path: Path | None) -> dict:
    if cache_path is None or not cache_path.exists():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if data.get("version") != CACHE_VERSION:
        return {}
    return data


def _write_extract_cache(cache_path: Path, result: ExtractResult) -> None:
    files: dict[str, dict] = {}
    for row in result.tables["Files"]:
        files[row["Path"]] = {"hash": row.get("Hash") or "", "tables": {name: [] for name in CACHE_TABLES}}
        files[row["Path"]]["tables"]["Files"].append(dict(row))
    for table in CACHE_TABLES:
        if table == "Files":
            continue
        for row in result.tables[table]:
            path = row.get("File")
            if path in files:
                files[path]["tables"][table].append(dict(row))
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps({"version": CACHE_VERSION, "files": files}), encoding="utf-8")
