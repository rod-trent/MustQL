"""Lexer, parser, and evaluator for the MustQL pipeline language."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any

from mustql.qflow import query_flows
from mustql.schema import TABLES as SCHEMA_TABLES


class MustQLError(Exception):
    """Raised when a MustQL query cannot be parsed or evaluated."""


KEYWORDS = {
    "where",
    "project",
    "project-away",
    "project-rename",
    "extend",
    "join",
    "summarize",
    "sort",
    "order",
    "by",
    "take",
    "limit",
    "top",
    "distinct",
    "union",
    "search",
    "count",
    "let",
    "and",
    "or",
    "not",
    "in",
    "has",
    "contains",
    "startswith",
    "endswith",
    "matches",
    "has_any",
    "asc",
    "desc",
    "kind",
    "true",
    "false",
    "on",
    "dcount",
    "min",
    "max",
    "sum",
    "avg",
    "make_set",
    "make_list",
    "graph",
    "flow",
    "from",
    "to",
    "depth",
    "fn",
}


@dataclass
class Token:
    kind: str
    value: str
    pos: int


class Lexer:
    def __init__(self, text: str) -> None:
        self.text = text
        self.i = 0

    def tokenize(self) -> list[Token]:
        tokens: list[Token] = []
        while self.i < len(self.text):
            ch = self.text[self.i]
            if ch.isspace():
                self.i += 1
                continue
            if ch == "/" and self._peek() == "/":
                while self.i < len(self.text) and self.text[self.i] != "\n":
                    self.i += 1
                continue
            if ch in "|(),;{}":
                tokens.append(Token(ch, ch, self.i))
                self.i += 1
                continue
            if ch in "+-*/":
                tokens.append(Token("OP", ch, self.i))
                self.i += 1
                continue
            if ch in "=!<>":
                start = self.i
                nxt = self._peek()
                if ch == "=" and nxt == "=":
                    tokens.append(Token("OP", "==", start))
                    self.i += 2
                    continue
                if ch == "!" and nxt == "=":
                    tokens.append(Token("OP", "!=", start))
                    self.i += 2
                    continue
                if ch in "<>" and nxt == "=":
                    tokens.append(Token("OP", ch + "=", start))
                    self.i += 2
                    continue
                if ch in "<>":
                    tokens.append(Token("OP", ch, start))
                    self.i += 1
                    continue
                if ch == "=":
                    tokens.append(Token("OP", "=", start))
                    self.i += 1
                    continue
                raise MustQLError(f"Unexpected character '{ch}' at position {start}.")
            if ch in "\"'":
                tokens.append(self._string())
                continue
            if ch.isdigit():
                tokens.append(self._number())
                continue
            if ch.isalpha() or ch == "_" or ch == "$":
                tokens.append(self._ident())
                continue
            raise MustQLError(f"Unexpected character '{ch}' at position {self.i}.")
        tokens.append(Token("EOF", "", self.i))
        return tokens

    def _peek(self) -> str:
        return self.text[self.i + 1] if self.i + 1 < len(self.text) else ""

    def _string(self) -> Token:
        quote = self.text[self.i]
        start = self.i
        self.i += 1
        chars: list[str] = []
        while self.i < len(self.text):
            ch = self.text[self.i]
            if ch == "\\" and self.i + 1 < len(self.text):
                chars.append(self.text[self.i + 1])
                self.i += 2
                continue
            if ch == quote:
                self.i += 1
                return Token("STRING", "".join(chars), start)
            chars.append(ch)
            self.i += 1
        raise MustQLError(f"Unterminated string at position {start}.")

    def _number(self) -> Token:
        start = self.i
        while self.i < len(self.text) and (self.text[self.i].isdigit() or self.text[self.i] == "."):
            self.i += 1
        return Token("NUMBER", self.text[start : self.i], start)

    def _ident(self) -> Token:
        start = self.i
        while self.i < len(self.text) and (
            self.text[self.i].isalnum() or self.text[self.i] in "._$-"
        ):
            self.i += 1
        return Token("IDENT", self.text[start : self.i], start)


@dataclass
class Query:
    table: str
    operators: list[Any]
    source: Any = None


@dataclass
class Script:
    lets: list[tuple[str, Query]] = field(default_factory=list)
    functions: list[tuple[str, list[str], Query]] = field(default_factory=list)
    query: Query | None = None


class Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.i = 0

    def parse_script(self) -> Script:
        lets: list[tuple[str, Query]] = []
        functions: list[tuple[str, list[str], Query]] = []
        while self._check_keyword("let") or self._check_keyword("fn"):
            if self._check_keyword("let"):
                self._advance()
                name = self._expect_ident("a let name")
                self._expect_op("=")
                lets.append((name, self._query()))
            else:
                functions.append(self._function())
            if self._check(";"):
                self._advance()
        query = self._query()
        self._expect("EOF", "end of query")
        return Script(lets=lets, functions=functions, query=query)

    def _function(self) -> tuple[str, list[str], Query]:
        self._expect_keyword("fn")
        name = self._expect_ident("a function name")
        self._expect("(", "'(' after function name")
        params: list[str] = []
        if not self._check(")"):
            params.append(self._expect_ident("a function parameter"))
            while self._check(","):
                self._advance()
                params.append(self._expect_ident("a function parameter"))
        self._expect(")", "')' after function parameters")
        if self._check("OP") and self._current().value == "=":
            self._advance()
            return name, params, self._query()
        self._expect("{", "'{' after function signature")
        query = self._query()
        self._expect("}", "'}' after function body")
        return name, params, query

    def parse(self) -> Query:
        script = self.parse_script()
        if script.query is None:
            raise MustQLError("Query is empty.")
        return script.query

    def _query(self) -> Query:
        source = self._source()
        operators = []
        while self._check("|"):
            self._advance()
            operators.append(self._operator())
        table = source[1] if source[0] == "table" else source[0]
        return Query(table=table, operators=operators, source=source)

    def _source(self) -> Any:
        if self._check_keyword("union"):
            self._advance()
            return ("union", self._union_inputs())
        if self._check_keyword("search"):
            self._advance()
            return ("search", self._primary())
        if self._check_keyword("flow"):
            self._advance()
            self._expect_keyword("from")
            left = self._flow_input()
            self._expect_keyword("to")
            right = self._flow_input()
            return ("flow", left, right)
        table = self._expect_ident("a table or function name")
        if self._check("("):
            self._advance()
            args = self._call_args()
            self._expect(")", "')' after function call")
            return ("call", table, args)
        return ("table", table)

    def _call_args(self) -> list[Any]:
        if self._check(")"):
            return []
        args = [self._primary()]
        while self._check(","):
            self._advance()
            args.append(self._primary())
        return args

    def _union_inputs(self) -> list[Any]:
        items = [self._union_input()]
        while self._check(","):
            self._advance()
            items.append(self._union_input())
        return items

    def _union_input(self) -> Any:
        if self._check("("):
            self._advance()
            query = Parser(self._subquery_tokens())._query_until_eof()
            return ("query", query)
        return ("table", self._expect_ident("a table name"))

    def _flow_input(self) -> Any:
        if self._check("("):
            self._advance()
            query = Parser(self._subquery_tokens())._query_until_eof()
            return ("query", query)
        return ("table", self._expect_ident("a table name"))

    def _query_until_eof(self) -> Query:
        query = self._query()
        self._expect("EOF", "end of subquery")
        return query

    def _operator(self) -> Any:
        token = self._advance()
        if token.kind != "IDENT":
            raise MustQLError(f"Expected an operator at position {token.pos}.")
        op = token.value.lower()
        if op == "where":
            return ("where", self._expr())
        if op == "project":
            return ("project", self._named_list())
        if op == "project-away":
            return ("project-away", self._ident_list())
        if op == "project-rename":
            return ("project-rename", self._named_list())
        if op == "extend":
            return ("extend", self._named_list())
        if op == "join":
            return self._join()
        if op == "summarize":
            return self._summarize()
        if op in {"sort", "order"}:
            return self._sort()
        if op in {"take", "limit"}:
            number = self._expect("NUMBER", "a number after take")
            return ("take", int(float(number.value)))
        if op == "top":
            number = self._expect("NUMBER", "a number after top")
            keys = []
            if self._check_keyword("by"):
                self._advance()
                keys = self._sort_keys()
            return ("top", int(float(number.value)), keys)
        if op == "distinct":
            cols = []
            if self._check("IDENT") and self._current().value.lower() not in {
                "where",
                "project",
                "extend",
                "join",
                "summarize",
                "sort",
                "order",
                "take",
                "limit",
                "top",
                "union",
                "search",
                "count",
                "graph",
                "flow",
            }:
                cols = self._ident_list()
            return ("distinct", cols)
        if op == "union":
            return ("union-op", self._union_inputs())
        if op == "search":
            return ("search-op", self._primary())
        if op == "count":
            return ("count",)
        if op == "graph":
            return self._graph()
        if op == "flow":
            self._expect_keyword("to")
            return ("flow-op", self._flow_input())
        raise MustQLError(f"Unknown operator '{token.value}' at position {token.pos}.")

    def _graph(self) -> Any:
        from_col = "Caller"
        to_col = "Callee"
        depth = 8
        if self._check_keyword("from"):
            self._advance()
            from_col = self._expect_ident("a graph start column")
        elif self._check("IDENT") and self._current().value.lower() not in {"to", "depth"}:
            from_col = self._advance().value
        if self._check_keyword("to"):
            self._advance()
            to_col = self._expect_ident("a graph end column")
        if self._check_keyword("depth"):
            self._advance()
            depth = int(float(self._expect("NUMBER", "a graph depth").value))
        return ("graph", from_col, to_col, depth)

    def _join(self) -> Any:
        kind = "inner"
        if self._check_keyword("kind"):
            self._advance()
            self._expect_op("=")
            kind = self._expect_ident("a join kind")
        self._expect("(", "'(' after join")
        subquery = Parser(self._subquery_tokens())._query_until_eof()
        self._expect_keyword("on")
        keys = self._join_keys()
        return ("join", kind, subquery, keys)

    def _join_keys(self) -> list[tuple[str, str]]:
        keys = [self._join_key()]
        while self._check(",") or self._check_keyword("and"):
            self._advance()
            keys.append(self._join_key())
        return keys

    def _join_key(self) -> tuple[str, str]:
        left = self._expect_ident("a join column")
        if self._check("OP") and self._current().value == "==":
            self._advance()
            right = self._expect_ident("a join column")
            return _strip_side(left), _strip_side(right)
        return _strip_side(left), _strip_side(left)

    def _subquery_tokens(self) -> list[Token]:
        depth = 1
        collected: list[Token] = []
        while self.i < len(self.tokens):
            token = self._advance()
            if token.kind == "(":
                depth += 1
            elif token.kind == ")":
                depth -= 1
                if depth == 0:
                    collected.append(Token("EOF", "", token.pos))
                    return collected
            collected.append(token)
        raise MustQLError("Unclosed subquery.")

    def _summarize(self) -> Any:
        aggs = [self._agg()]
        while self._check(","):
            self._advance()
            aggs.append(self._agg())
        groups: list[str] = []
        if self._check_keyword("by"):
            self._advance()
            groups = self._ident_list()
        return ("summarize", aggs, groups)

    def _agg(self) -> tuple[str, str, str | None]:
        alias = None
        if self._check("IDENT") and self._peek_kind() == "OP" and self._peek_value() == "=":
            alias = self._advance().value
            self._advance()
        name = self._expect_keyword_or_ident("an aggregation")
        self._expect("(", "'(' after aggregation")
        column = None
        if not self._check(")"):
            column = self._expect_ident("a column")
        self._expect(")", "')' after aggregation")
        return (alias or f"{name}_{column or 'all'}", name.lower(), column)

    def _sort(self) -> Any:
        if self._check_keyword("by"):
            self._advance()
        return ("sort", self._sort_keys())

    def _sort_keys(self) -> list[tuple[str, str]]:
        keys = []
        while True:
            col = self._expect_ident("a sort column")
            direction = "asc"
            if self._check_keyword("asc") or self._check_keyword("desc"):
                direction = self._advance().value.lower()
            keys.append((col, direction))
            if not self._check(","):
                break
            self._advance()
        return keys

    def _named_list(self) -> list[tuple[str, Any]]:
        items = [self._named_expr()]
        while self._check(","):
            self._advance()
            items.append(self._named_expr())
        return items

    def _named_expr(self) -> tuple[str, Any]:
        if self._check("IDENT") and self._peek_kind() == "OP" and self._peek_value() == "=":
            alias = self._advance().value
            self._advance()
            return alias, self._expr()
        expr = self._expr()
        if expr[0] == "col":
            return expr[1], expr
        raise MustQLError("Projected expressions need a name, for example Name = Callee.")

    def _ident_list(self) -> list[str]:
        cols = [self._expect_ident("a column")]
        while self._check(","):
            self._advance()
            cols.append(self._expect_ident("a column"))
        return cols

    def _expr(self) -> Any:
        return self._or()

    def _or(self) -> Any:
        left = self._and()
        while self._check_keyword("or"):
            self._advance()
            left = ("or", left, self._and())
        return left

    def _and(self) -> Any:
        left = self._not()
        while self._check_keyword("and"):
            self._advance()
            left = ("and", left, self._not())
        return left

    def _not(self) -> Any:
        if self._check_keyword("not"):
            self._advance()
            return ("not", self._not())
        return self._compare()

    def _compare(self) -> Any:
        left = self._add()
        if self._check_keyword("in"):
            self._advance()
            return ("in", left, self._list())
        if self._check_keyword("has_any"):
            self._advance()
            return ("has_any", left, self._list())
        for op in ("has", "contains", "startswith", "endswith", "matches"):
            if self._check_keyword(op):
                self._advance()
                return (op, left, self._add())
        if self._check("OP") and self._current().value in {"==", "!=", "<", ">", "<=", ">="}:
            op = self._advance().value
            return (op, left, self._add())
        return left

    def _add(self) -> Any:
        left = self._mul()
        while self._check("OP") and self._current().value in {"+", "-"}:
            op = self._advance().value
            left = (op, left, self._mul())
        return left

    def _mul(self) -> Any:
        left = self._unary()
        while self._check("OP") and self._current().value in {"*", "/"}:
            op = self._advance().value
            left = (op, left, self._unary())
        return left

    def _unary(self) -> Any:
        if self._check("OP") and self._current().value == "-":
            self._advance()
            return ("neg", self._unary())
        return self._primary()

    def _list(self) -> list[Any]:
        self._expect("(", "'(' after in")
        items = []
        if not self._check(")"):
            items.append(self._expr())
            while self._check(","):
                self._advance()
                items.append(self._expr())
        self._expect(")", "')' after list")
        return items

    def _primary(self) -> Any:
        token = self._current()
        if token.kind == "STRING":
            self._advance()
            return ("lit", token.value)
        if token.kind == "NUMBER":
            self._advance()
            value: Any = float(token.value) if "." in token.value else int(token.value)
            return ("lit", value)
        if token.kind == "IDENT" and token.value.lower() in {"true", "false"}:
            self._advance()
            return ("lit", token.value.lower() == "true")
        if token.kind == "IDENT" and self._peek_kind() == "(":
            name = self._advance().value
            self._advance()
            args = []
            if not self._check(")"):
                args.append(self._expr())
                while self._check(","):
                    self._advance()
                    args.append(self._expr())
            self._expect(")", "')' after function arguments")
            return ("call", name.lower(), args)
        if token.kind == "IDENT":
            self._advance()
            return ("col", token.value)
        if token.kind == "(":
            self._advance()
            expr = self._expr()
            self._expect(")", "')'")
            return expr
        raise MustQLError(f"Expected a value at position {token.pos}.")

    def _current(self) -> Token:
        return self.tokens[self.i]

    def _advance(self) -> Token:
        token = self.tokens[self.i]
        self.i += 1
        return token

    def _check(self, kind: str) -> bool:
        return self._current().kind == kind

    def _check_keyword(self, value: str) -> bool:
        token = self._current()
        return token.kind == "IDENT" and token.value.lower() == value

    def _peek_kind(self) -> str:
        return self.tokens[self.i + 1].kind if self.i + 1 < len(self.tokens) else "EOF"

    def _peek_value(self) -> str:
        return self.tokens[self.i + 1].value if self.i + 1 < len(self.tokens) else ""

    def _expect(self, kind: str, label: str) -> Token:
        token = self._current()
        if token.kind != kind:
            raise MustQLError(f"Expected {label} at position {token.pos}.")
        return self._advance()

    def _expect_op(self, value: str) -> Token:
        token = self._current()
        if token.kind != "OP" or token.value != value:
            raise MustQLError(f"Expected '{value}' at position {token.pos}.")
        return self._advance()

    def _expect_ident(self, label: str) -> str:
        token = self._current()
        if token.kind != "IDENT":
            raise MustQLError(f"Expected {label} at position {token.pos}.")
        self._advance()
        return token.value

    def _expect_keyword(self, value: str) -> None:
        if not self._check_keyword(value):
            raise MustQLError(f"Expected '{value}' at position {self._current().pos}.")
        self._advance()

    def _expect_keyword_or_ident(self, label: str) -> str:
        token = self._current()
        if token.kind == "IDENT":
            self._advance()
            return token.value
        raise MustQLError(f"Expected {label} at position {token.pos}.")


def _strip_side(name: str) -> str:
    if name.startswith("$left.") or name.startswith("$right."):
        return name.split(".", 1)[1]
    return name


def parse(text: str) -> Query:
    return Parser(Lexer(text).tokenize()).parse()


def parse_script(text: str) -> Script:
    return Parser(Lexer(text).tokenize()).parse_script()


def _truthy(value: Any) -> bool:
    return bool(value)


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _as_number(value: Any) -> float:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise MustQLError(f"Expected a number, got {value!r}.") from exc


def eval_expr(expr: Any, row: dict) -> Any:
    kind = expr[0]
    if kind == "lit":
        return expr[1]
    if kind == "col":
        if expr[1] not in row:
            raise MustQLError(f"Unknown column '{expr[1]}'.")
        return row[expr[1]]
    if kind == "call":
        return _call(expr[1], [eval_expr(arg, row) for arg in expr[2]])
    if kind == "not":
        return not _truthy(eval_expr(expr[1], row))
    if kind == "neg":
        return -_as_number(eval_expr(expr[1], row))
    if kind == "and":
        return _truthy(eval_expr(expr[1], row)) and _truthy(eval_expr(expr[2], row))
    if kind == "or":
        return _truthy(eval_expr(expr[1], row)) or _truthy(eval_expr(expr[2], row))
    if kind in {"+", "-", "*", "/"}:
        left = eval_expr(expr[1], row)
        right = eval_expr(expr[2], row)
        if kind == "+" and (isinstance(left, str) or isinstance(right, str)):
            return _as_text(left) + _as_text(right)
        left_n = _as_number(left)
        right_n = _as_number(right)
        if kind == "+":
            return left_n + right_n
        if kind == "-":
            return left_n - right_n
        if kind == "*":
            return left_n * right_n
        if right_n == 0:
            raise MustQLError("Division by zero.")
        return left_n / right_n
    if kind in {"==", "!=", "<", ">", "<=", ">="}:
        left = eval_expr(expr[1], row)
        right = eval_expr(expr[2], row)
        if kind == "==":
            return left == right
        if kind == "!=":
            return left != right
        if kind == "<":
            return left < right
        if kind == ">":
            return left > right
        if kind == "<=":
            return left <= right
        return left >= right
    if kind == "in":
        left = eval_expr(expr[1], row)
        options = [eval_expr(item, row) for item in expr[2]]
        return left in options
    if kind == "has_any":
        text = _as_text(eval_expr(expr[1], row)).lower()
        return any(_as_text(eval_expr(item, row)).lower() in text for item in expr[2])
    if kind in {"has", "contains"}:
        return _as_text(eval_expr(expr[2], row)).lower() in _as_text(eval_expr(expr[1], row)).lower()
    if kind == "startswith":
        return _as_text(eval_expr(expr[1], row)).lower().startswith(
            _as_text(eval_expr(expr[2], row)).lower()
        )
    if kind == "endswith":
        return _as_text(eval_expr(expr[1], row)).lower().endswith(
            _as_text(eval_expr(expr[2], row)).lower()
        )
    if kind == "matches":
        pattern = _as_text(eval_expr(expr[2], row))
        return re.search(pattern, _as_text(eval_expr(expr[1], row))) is not None
    raise MustQLError(f"Unsupported expression '{kind}'.")


def _call(name: str, args: list[Any]) -> Any:
    if name in {"tolower", "tolowercase"}:
        return _as_text(args[0]).lower()
    if name in {"toupper", "touppercase"}:
        return _as_text(args[0]).upper()
    if name == "strlen":
        return len(_as_text(args[0]))
    if name == "strcat":
        return "".join(_as_text(arg) for arg in args)
    if name == "substring":
        text = _as_text(args[0])
        start = int(_as_number(args[1])) if len(args) > 1 else 0
        if len(args) > 2:
            return text[start : start + int(_as_number(args[2]))]
        return text[start:]
    if name == "split":
        text = _as_text(args[0])
        sep = _as_text(args[1]) if len(args) > 1 else ","
        index = int(_as_number(args[2])) if len(args) > 2 else 0
        parts = text.split(sep)
        return parts[index] if 0 <= index < len(parts) else ""
    if name == "replace":
        return _as_text(args[0]).replace(_as_text(args[1]), _as_text(args[2]) if len(args) > 2 else "")
    if name == "trim":
        return _as_text(args[0]).strip()
    if name == "reverse":
        return _as_text(args[0])[::-1]
    if name == "indexof":
        return _as_text(args[0]).find(_as_text(args[1]))
    if name == "countof":
        return _as_text(args[0]).count(_as_text(args[1]))
    if name in {"iff", "iif"}:
        return args[1] if _truthy(args[0]) else args[2]
    if name == "isempty":
        return args[0] in (None, "")
    if name == "isnotempty":
        return args[0] not in (None, "")
    if name == "isnull":
        return args[0] is None
    if name == "isnotnull":
        return args[0] is not None
    if name == "tostring":
        return _as_text(args[0])
    if name in {"toint", "tolong"}:
        return int(_as_number(args[0]))
    if name in {"todouble", "toreal"}:
        return float(_as_number(args[0]))
    if name == "coalesce":
        for arg in args:
            if arg not in (None, ""):
                return arg
        return args[-1] if args else None
    if name == "bin":
        value = _as_number(args[0])
        size = _as_number(args[1]) if len(args) > 1 else 1
        if size == 0:
            raise MustQLError("bin size cannot be zero.")
        return math.floor(value / size) * size
    if name == "abs":
        return abs(_as_number(args[0]))
    raise MustQLError(f"Unknown function '{name}'.")


def execute(query: Query, tables: dict[str, list[dict]]) -> list[dict]:
    rows = _source_rows(query.source or ("table", query.table), tables)
    for operator in query.operators:
        rows = apply_operator(operator, rows, tables)
    return rows


def _source_rows(source: Any, tables: dict[str, list[dict]]) -> list[dict]:
    kind = source[0]
    if kind == "table":
        table = source[1]
        if table not in tables:
            raise MustQLError(
                f"Unknown table '{table}'. Available tables: {', '.join(tables)}."
            )
        return [dict(row) for row in tables[table]]
    if kind == "call":
        return _call_query_function(source[1], source[2], tables)
    if kind == "union":
        return _union_rows(source[1], tables)
    if kind == "flow":
        return query_flows(_flow_rows(source[1], tables), _flow_rows(source[2], tables), tables)
    if kind == "search":
        needle = _as_text(eval_expr(source[1], {})).lower()
        rows = []
        for table, items in tables.items():
            if table.startswith("_"):
                continue
            for row in items:
                if any(needle in _as_text(value).lower() for value in row.values()):
                    item = dict(row)
                    item["_Table"] = table
                    rows.append(item)
        return rows
    raise MustQLError(f"Unsupported query source '{kind}'.")


def _flow_rows(item: Any, tables: dict[str, list[dict]]) -> list[dict]:
    if item[0] == "table":
        return _source_rows(item, tables)
    return execute(item[1], tables)


def _union_rows(inputs: list[Any], tables: dict[str, list[dict]]) -> list[dict]:
    rows: list[dict] = []
    columns: list[str] = []
    for item in inputs:
        if item[0] == "table":
            part = _source_rows(item, tables)
        else:
            part = execute(item[1], tables)
        rows.extend(part)
        for col in _union_input_columns(item, part, tables):
            if col not in columns:
                columns.append(col)
    return _align_union(rows, columns)


def _union_input_columns(item: Any, rows: list[dict], tables: dict[str, list[dict]]) -> list[str]:
    columns: list[str] = []
    if item[0] == "table":
        columns.extend(_table_columns(item[1], tables))
    elif item[0] == "query":
        columns.extend(_query_columns(item[1], tables))
    for row in rows:
        for key in row:
            if key not in columns:
                columns.append(key)
    return columns


def _table_columns(name: str, tables: dict[str, list[dict]]) -> list[str]:
    rows = tables.get(name) or []
    if rows:
        return list(rows[0])
    return list(SCHEMA_TABLES.get(name, []))


def _query_columns(query: Query, tables: dict[str, list[dict]]) -> list[str]:
    source = query.source
    columns: list[str] = []
    if source and source[0] == "table":
        columns = _table_columns(source[1], tables)
    for operator in query.operators:
        kind = operator[0]
        if kind == "project":
            columns = [name for name, _expr in operator[1]]
        elif kind == "extend":
            for name, _expr in operator[1]:
                if name not in columns:
                    columns.append(name)
        elif kind == "project-away":
            drop = set(operator[1])
            columns = [col for col in columns if col not in drop]
        elif kind == "project-rename":
            mapping = {expr[1]: name for name, expr in operator[1] if expr[0] == "col"}
            columns = [mapping.get(col, col) for col in columns]
    return columns


def _align_union(rows: list[dict], columns: list[str] | None = None) -> list[dict]:
    names = list(columns or [])
    for row in rows:
        for key in row:
            if key not in names:
                names.append(key)
    return [{col: row.get(col) for col in names} for row in rows]


def apply_operator(operator: Any, rows: list[dict], tables: dict[str, list[dict]]) -> list[dict]:
    kind = operator[0]
    if kind == "where":
        return [row for row in rows if _truthy(eval_expr(operator[1], row))]
    if kind == "project":
        return [{name: eval_expr(expr, row) for name, expr in operator[1]} for row in rows]
    if kind == "project-away":
        drop = set(operator[1])
        return [{key: value for key, value in row.items() if key not in drop} for row in rows]
    if kind == "project-rename":
        renamed = []
        mapping = {expr[1]: name for name, expr in operator[1] if expr[0] == "col"}
        if len(mapping) != len(operator[1]):
            raise MustQLError("project-rename expects Old = New column pairs written as New = Old.")
        for row in rows:
            next_row = {}
            for key, value in row.items():
                next_row[mapping.get(key, key)] = value
            renamed.append(next_row)
        return renamed
    if kind == "extend":
        extended = []
        for row in rows:
            next_row = dict(row)
            for name, expr in operator[1]:
                next_row[name] = eval_expr(expr, row)
            extended.append(next_row)
        return extended
    if kind == "take":
        return rows[: operator[1]]
    if kind == "top":
        sorted_rows = apply_operator(("sort", operator[2] or []), rows, tables)
        return sorted_rows[: operator[1]]
    if kind == "distinct":
        cols = operator[1]
        seen = set()
        out = []
        for row in rows:
            key_cols = cols or list(row)
            key = tuple(row.get(col) for col in key_cols)
            if key in seen:
                continue
            seen.add(key)
            out.append(row if not cols else {col: row.get(col) for col in cols})
        return out
    if kind == "sort":
        sorted_rows = list(rows)
        for col, direction in reversed(operator[1]):
            sorted_rows.sort(
                key=lambda row, c=col: (row.get(c) is None, row.get(c)),
                reverse=direction == "desc",
            )
        return sorted_rows
    if kind == "summarize":
        return _summarize(rows, operator[1], operator[2])
    if kind == "join":
        return _join(rows, operator, tables)
    if kind == "union-op":
        combined = rows + _union_rows(operator[1], tables)
        return _align_union(combined)
    if kind == "search-op":
        needle = _as_text(eval_expr(operator[1], {})).lower()
        return [
            row
            for row in rows
            if any(needle in _as_text(value).lower() for value in row.values())
        ]
    if kind == "count":
        return [{"Count": len(rows)}]
    if kind == "graph":
        return _graph(rows, tables, operator[1], operator[2], operator[3])
    if kind == "flow-op":
        return query_flows(rows, _flow_rows(operator[1], tables), tables)
    raise MustQLError(f"Unsupported operator '{kind}'.")


def _summarize(rows: list[dict], aggs: list[tuple[str, str, str | None]], groups: list[str]) -> list[dict]:
    buckets: dict[tuple, list[dict]] = {}
    for row in rows:
        key = tuple(row.get(col) for col in groups)
        buckets.setdefault(key, []).append(row)
    out = []
    for key, items in buckets.items():
        result = {col: key[i] for i, col in enumerate(groups)}
        for alias, name, column in aggs:
            values = [item.get(column) for item in items] if column else items
            if name == "count":
                result[alias] = len(items)
            elif name == "dcount":
                result[alias] = len({item.get(column) for item in items})
            elif name == "min":
                result[alias] = min(values)
            elif name == "max":
                result[alias] = max(values)
            elif name == "sum":
                result[alias] = sum(values)
            elif name == "avg":
                result[alias] = (sum(values) / len(values)) if values else 0
            elif name == "make_set":
                seen = []
                for value in values:
                    if value not in seen:
                        seen.append(value)
                result[alias] = ", ".join(_as_text(value) for value in seen)
            elif name == "make_list":
                result[alias] = ", ".join(_as_text(value) for value in values)
            else:
                raise MustQLError(f"Unknown aggregation '{name}'.")
        out.append(result)
    return out


def _join(left_rows: list[dict], operator: Any, tables: dict[str, list[dict]]) -> list[dict]:
    _, kind, subquery, keys = operator
    if kind not in {"inner", "leftouter", "rightouter", "fullouter", "leftanti", "rightanti"}:
        raise MustQLError(
            "Join kind must be inner, leftouter, rightouter, fullouter, leftanti, or rightanti."
        )
    right_rows = execute(subquery, tables)
    index: dict[tuple, list[dict]] = {}
    for row in right_rows:
        index.setdefault(tuple(row.get(right) for _, right in keys), []).append(row)
    out = []
    matched_right: set[int] = set()
    for left in left_rows:
        matches = index.get(tuple(left.get(left_col) for left_col, _ in keys), [])
        if kind == "leftanti":
            if not matches:
                out.append(dict(left))
            continue
        if kind == "rightanti":
            for right in matches:
                matched_right.add(id(right))
            continue
        if not matches and kind in {"leftouter", "fullouter"}:
            out.append(dict(left))
            continue
        if not matches and kind == "rightouter":
            continue
        for right in matches:
            matched_right.add(id(right))
            if kind == "rightouter" or kind in {"inner", "leftouter", "fullouter"}:
                out.append(_merge_join(left, right, keys))
    if kind in {"rightouter", "fullouter", "rightanti"}:
        for right in right_rows:
            if id(right) not in matched_right:
                out.append(dict(right) if kind != "rightanti" else dict(right))
    return out


def _merge_join(left: dict, right: dict, keys: list[tuple[str, str]]) -> dict:
    merged = dict(left)
    key_names = {left_col for left_col, _ in keys} | {right_col for _, right_col in keys}
    for key, value in right.items():
        if key in merged and key not in key_names:
            merged[f"{key}1"] = value
        else:
            merged[key] = value
    return merged


def _graph(
    rows: list[dict],
    tables: dict[str, list[dict]],
    from_col: str,
    to_col: str,
    depth: int,
) -> list[dict]:
    edge_rows = list(tables.get("CallEdges") or [])
    if not edge_rows:
        edge_rows = rows
    elif rows and from_col in rows[0] and to_col in rows[0] and not tables.get("CallEdges"):
        edge_rows = rows
    adjacency: dict[str, list[str]] = {}
    for edge in edge_rows:
        start = _as_text(edge.get(from_col) or edge.get("Caller") or edge.get("Name"))
        end = _as_text(edge.get(to_col) or edge.get("Callee"))
        if not start or not end:
            continue
        adjacency.setdefault(start, [])
        if end not in adjacency[start]:
            adjacency[start].append(end)
    starts: list[str] = []
    for row in rows:
        value = row.get(from_col) or row.get("Name") or row.get("Caller") or row.get("Function")
        text = _as_text(value)
        if text and text not in starts:
            starts.append(text)
    if not starts:
        starts = list(adjacency)
    out = []
    seen_paths: set[tuple[str, str, str]] = set()
    for start in starts:
        queue = [(start, [start], 0)]
        visited = {start}
        while queue:
            node, path, dist = queue.pop(0)
            if dist >= depth:
                continue
            for nxt in adjacency.get(node, []):
                next_path = path + [nxt]
                key = (start, nxt, " -> ".join(next_path))
                if key not in seen_paths:
                    seen_paths.add(key)
                    out.append(
                        {
                            "Start": start,
                            "End": nxt,
                            "Depth": dist + 1,
                            "Path": " -> ".join(next_path),
                        }
                    )
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, next_path, dist + 1))
    return out


def _bind_params(tables: dict[str, list[dict]], values: dict[str, Any]) -> dict[str, list[dict]]:
    if not values:
        return tables
    bound = {}
    for name, rows in tables.items():
        if name.startswith("_"):
            bound[name] = rows
            continue
        bound[name] = [{**row, **values} for row in rows]
    return bound


def _call_query_function(name: str, args: list[Any], tables: dict[str, list[dict]]) -> list[dict]:
    functions = tables.get("_Functions") or {}
    if name not in functions:
        if name in tables and not args:
            return [dict(row) for row in tables[name]]
        raise MustQLError(f"Unknown function '{name}'.")
    params, query = functions[name]
    if len(args) != len(params):
        raise MustQLError(f"Function '{name}' expects {len(params)} argument(s).")
    values = {param: eval_expr(arg, {}) for param, arg in zip(params, args)}
    return execute(query, _bind_params(tables, values))


def run_query(text: str, tables: dict[str, list[dict]]) -> list[dict]:
    script = parse_script(text)
    env: dict[str, Any] = {name: [dict(row) for row in rows] for name, rows in tables.items()}
    env["_Functions"] = {}
    for name, query in script.lets:
        env[name] = execute(query, env)
    for name, params, query in script.functions:
        env["_Functions"][name] = (params, query)
        if not params:
            env[name] = execute(query, env)
    if script.query is None:
        raise MustQLError("Query is empty.")
    return execute(script.query, env)
