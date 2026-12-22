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
    "request.getParameter": "remote",
    "request.getHeader": "remote",
    "request.getQueryString": "remote",
    "getParameter": "remote",
    "r.URL.Query": "remote",
    "r.FormValue": "remote",
    "r.URL.Query.Get": "remote",
    "c.Query": "remote",
    "c.Param": "remote",
    "c.PostForm": "remote",
    "$_GET": "remote",
    "$_POST": "remote",
    "$_REQUEST": "remote",
    "params": "remote",
    "Request.QueryString": "remote",
    "Request.Form": "remote",
    "argv": "local",
    "gets": "local",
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
    "innerHTML": "html",
    "outerHTML": "html",
    "insertAdjacentHTML": "html",
    "open": "path",
    "os.Open": "path",
    "ioutil.ReadFile": "path",
    "os.ReadFile": "path",
    "fs.readFile": "path",
    "fs.readFileSync": "path",
    "send_file": "path",
    "sendFile": "path",
    "requests.get": "ssrf",
    "requests.post": "ssrf",
    "urllib.request.urlopen": "ssrf",
    "http.Get": "ssrf",
    "http.Post": "ssrf",
    "fetch": "ssrf",
    "axios.get": "ssrf",
    "Runtime.exec": "command",
    "exec": "command",
    "system": "command",
    "passthru": "command",
    "shell_exec": "command",
    "Process.Start": "command",
    "gets": "path",
    "strcpy": "path",
    "mysqli_query": "sql",
    "mysql_query": "sql",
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
    ".go": "go",
    ".java": "java",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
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
    if language == "java" and short in {"exec", "execve"}:
        return "command"
    if language == "go" and short in {"Command", "CommandContext"}:
        return "command"
    if language == "python" and short in {"eval", "exec"}:
        return "code"
    if language in {"ruby", "php", "csharp"} and short == "eval":
        return "code"
    if language in {"c", "cpp", "php", "ruby"} and short in {"system", "exec", "passthru", "shell_exec"}:
        return "command"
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
