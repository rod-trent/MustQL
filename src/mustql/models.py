"""Source, sink, and sanitizer models used during extraction."""

from __future__ import annotations

# Callee or dotted name fragments that introduce external data.
SOURCE_NAMES: dict[str, str] = {
    "input": "local",
    "raw_input": "local",
    "request.args.get": "remote",
    "request.form.get": "remote",
    "request.values.get": "remote",
    "request.get_json": "remote",
    "request.json": "remote",
    "request.data": "remote",
    "request.args": "remote",
    "request.form": "remote",
    "request.values": "remote",
    "flask.request.args.get": "remote",
    "flask.request.form.get": "remote",
    "sys.argv": "local",
    "os.environ.get": "env",
    "os.getenv": "env",
    "req.query": "remote",
    "req.body": "remote",
    "req.params": "remote",
    "req.headers": "remote",
    "request.query": "remote",
    "request.body": "remote",
    "request.params": "remote",
    "process.argv": "local",
    "location.search": "remote",
    "document.URL": "remote",
    "window.location": "remote",
}

# Call names that are sensitive operations.
SINK_NAMES: dict[str, str] = {
    "eval": "code",
    "exec": "code",
    "Function": "code",
    "os.system": "command",
    "os.popen": "command",
    "subprocess.call": "command",
    "subprocess.run": "command",
    "subprocess.Popen": "command",
    "subprocess.check_output": "command",
    "subprocess.check_call": "command",
    "pickle.loads": "deserialize",
    "pickle.load": "deserialize",
    "yaml.load": "deserialize",
    "yaml.unsafe_load": "deserialize",
    "execute": "sql",
    "executemany": "sql",
    "cursor.execute": "sql",
    "child_process.exec": "command",
    "child_process.execSync": "command",
    "child_process.spawn": "command",
    "execSync": "command",
    "document.write": "html",
}

SANITIZER_NAMES: set[str] = {
    "escape",
    "html.escape",
    "markupsafe.escape",
    "cgi.escape",
    "encodeURIComponent",
    "encodeURI",
    "bleach.clean",
    "validator.escape",
}

SKIP_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".mustql",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "coverage",
    ".tox",
}

LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}


def classify_source(name: str) -> str | None:
    if name in SOURCE_NAMES:
        return SOURCE_NAMES[name]
    for candidate, kind in SOURCE_NAMES.items():
        if name == candidate or name.endswith("." + candidate) or name.startswith(candidate + "."):
            return kind
        if name.startswith(candidate + "[") or name.startswith(candidate + "."):
            return kind
    # Bracket access: request.args["q"], req.query.q
    for candidate, kind in SOURCE_NAMES.items():
        if name.startswith(candidate):
            return kind
    return None


def classify_sink(name: str, language: str | None = None) -> str | None:
    short = name.split(".")[-1]
    if language in {"javascript", "typescript"} and short in {"exec", "execSync", "spawn"}:
        return "command"
    if language == "python" and short in {"eval", "exec"}:
        return "code"
    if name in SINK_NAMES:
        return SINK_NAMES[name]
    if short in SINK_NAMES:
        return SINK_NAMES[short]
    for candidate, kind in SINK_NAMES.items():
        if name.endswith("." + candidate) or name == candidate:
            return kind
    return None


def is_sanitizer(name: str) -> bool:
    if name in SANITIZER_NAMES:
        return True
    return name.split(".")[-1] in SANITIZER_NAMES
