"""Name matching helpers for flows and call arguments."""

from __future__ import annotations

import re

_BOUND = r"A-Za-z0-9_$"


def mentions(name: str, text: str) -> bool:
    if not name or not text:
        return False
    pattern = rf"(?<![{_BOUND}]){re.escape(name)}(?![{_BOUND}])"
    if re.search(pattern, text):
        return True
    stripped = name.lstrip("$")
    if stripped != name:
        pattern = rf"(?<![{_BOUND}]){re.escape(stripped)}(?![{_BOUND}])"
        return re.search(pattern, text) is not None
    return False


def any_mention(names: set[str] | list[str], text: str) -> bool:
    return any(mentions(name, text) for name in names if name)
