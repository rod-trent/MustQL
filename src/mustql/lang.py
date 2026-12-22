"""Lexer, parser, and evaluator for the MustQL pipeline language."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


class MustQLError(Exception):
    """Raised when a MustQL query cannot be parsed or evaluated."""


KEYWORDS = {
    "where",
    "project",
    "extend",
    "join",
    "summarize",
    "sort",
    "order",
    "by",
    "take",
    "limit",
    "distinct",
    "and",
    "or",
    "not",
    "in",
    "has",
    "contains",
    "startswith",
    "endswith",
    "matches",
    "asc",
    "desc",
    "kind",
    "true",
    "false",
    "on",
    "count",
    "dcount",
    "min",
    "max",
    "sum",
    "avg",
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
            if ch in "|(),":
                tokens.append(Token(ch, ch, self.i))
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
            self.text[self.i].isalnum() or self.text[self.i] in "._$"
        ):
            self.i += 1
        value = self.text[start : self.i]
        return Token("IDENT", value, start)


@dataclass
class Query:
    table: str
    operators: list[Any]


class Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.i = 0

    def parse(self) -> Query:
        table = self._expect_ident("a table name")
        operators = []
        while self._check("|"):
            self._advance()
            operators.append(self._operator())
        self._expect("EOF", "end of query")
        return Query(table=table, operators=operators)

    def _operator(self) -> Any:
        token = self._advance()
        if token.kind != "IDENT":
            raise MustQLError(f"Expected an operator at position {token.pos}.")
        op = token.value.lower()
        if op == "where":
            return ("where", self._expr())
        if op == "project":
            return ("project", self._named_list())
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
        if op == "distinct":
            cols = []
            if self._check("IDENT") and self._current().value.lower() not in {"where", "project"}:
                cols = self._ident_list()
            return ("distinct", cols)
        raise MustQLError(f"Unknown operator '{token.value}' at position {token.pos}.")

    def _join(self) -> Any:
        kind = "inner"
        if self._check_keyword("kind"):
            self._advance()
            self._expect_op("=")
            kind = self._expect_ident("a join kind")
        self._expect("(", "'(' after join")
        subquery = Parser(self._subquery_tokens()).parse()
        self._expect_keyword("on")
        left, right = self._join_on()
        return ("join", kind, subquery, left, right)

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
        raise MustQLError("Unclosed join subquery.")

    def _join_on(self) -> tuple[str, str]:
        left = self._expect_ident("a join column")
        if self._check("OP") and self._current().value == "==":
            self._advance()
            right = self._expect_ident("a join column")
            return _strip_side(left), _strip_side(right)
        return _strip_side(left), _strip_side(left)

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
        return ("sort", keys)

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
        left = self._primary()
        if self._check_keyword("in"):
            self._advance()
            return ("in", left, self._list())
        for op in ("has", "contains", "startswith", "endswith", "matches"):
            if self._check_keyword(op):
                self._advance()
                return (op, left, self._primary())
        if self._check("OP") and self._current().value in {"==", "!=", "<", ">", "<=", ">="}:
            op = self._advance().value
            return (op, left, self._primary())
        return left

    def _list(self) -> list[Any]:
        self._expect("(", "'(' after in")
        items = []
        if not self._check(")"):
            items.append(self._primary())
            while self._check(","):
                self._advance()
                items.append(self._primary())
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


def _truthy(value: Any) -> bool:
    return bool(value)


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def eval_expr(expr: Any, row: dict) -> Any:
    kind = expr[0]
    if kind == "lit":
        return expr[1]
    if kind == "col":
        if expr[1] not in row:
            raise MustQLError(f"Unknown column '{expr[1]}'.")
        return row[expr[1]]
    if kind == "not":
        return not _truthy(eval_expr(expr[1], row))
    if kind == "and":
        return _truthy(eval_expr(expr[1], row)) and _truthy(eval_expr(expr[2], row))
    if kind == "or":
        return _truthy(eval_expr(expr[1], row)) or _truthy(eval_expr(expr[2], row))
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


def execute(query: Query, tables: dict[str, list[dict]]) -> list[dict]:
    if query.table not in tables:
        raise MustQLError(
            f"Unknown table '{query.table}'. Available tables: {', '.join(tables)}."
        )
    rows = [dict(row) for row in tables[query.table]]
    for operator in query.operators:
        rows = apply_operator(operator, rows, tables)
    return rows


def apply_operator(operator: Any, rows: list[dict], tables: dict[str, list[dict]]) -> list[dict]:
    kind = operator[0]
    if kind == "where":
        return [row for row in rows if _truthy(eval_expr(operator[1], row))]
    if kind == "project":
        projected = []
        for row in rows:
            projected.append({name: eval_expr(expr, row) for name, expr in operator[1]})
        return projected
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
            sorted_rows.sort(key=lambda row, c=col: (row.get(c) is None, row.get(c)), reverse=direction == "desc")
        return sorted_rows
    if kind == "summarize":
        return _summarize(rows, operator[1], operator[2])
    if kind == "join":
        return _join(rows, operator, tables)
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
            else:
                raise MustQLError(f"Unknown aggregation '{name}'.")
        out.append(result)
    return out


def _join(left_rows: list[dict], operator: Any, tables: dict[str, list[dict]]) -> list[dict]:
    _, kind, subquery, left_col, right_col = operator
    if kind not in {"inner", "leftouter"}:
        raise MustQLError("Join kind must be inner or leftouter.")
    right_rows = execute(subquery, tables)
    index: dict[Any, list[dict]] = {}
    for row in right_rows:
        index.setdefault(row.get(right_col), []).append(row)
    out = []
    for left in left_rows:
        matches = index.get(left.get(left_col), [])
        if not matches and kind == "leftouter":
            merged = dict(left)
            out.append(merged)
            continue
        for right in matches:
            merged = dict(left)
            for key, value in right.items():
                if key in merged and key != left_col:
                    merged[f"{key}1"] = value
                else:
                    merged[key] = value
            out.append(merged)
    return out


def run_query(text: str, tables: dict[str, list[dict]]) -> list[dict]:
    return execute(parse(text), tables)
