"""Source, sink, and sanitizer models used during extraction."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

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
    "env::args": "local",
    "std::env::args": "local",
    "std::env::var": "env",
    "call.parameters": "remote",
    "call.receive": "remote",
    "request.query_params": "remote",
    "request.GET": "remote",
    "request.POST": "remote",
    "request.body": "remote",
    "request.data": "remote",
    "request.json": "remote",
    "request.args.get": "remote",
    "request.form.get": "remote",
    "request.values.get": "remote",
    "request.get_json": "remote",
    "flask.request.args": "remote",
    "django.http.request": "remote",
    "HttpRequest.GET": "remote",
    "HttpRequest.POST": "remote",
    "req.query": "remote",
    "req.body": "remote",
    "req.params": "remote",
    "req.get": "remote",
    "request.getParameter": "remote",
    "request.getQueryString": "remote",
    "Request.QueryString": "remote",
    "Request.Form": "remote",
    "Request.Params": "remote",
    "params": "remote",
    "params.require": "remote",
    "params.permit": "remote",
    "request.input": "remote",
    "request.get": "remote",
    "request()->input": "remote",
    "Request::input": "remote",
    "$request->input": "remote",
    "$request->get": "remote",
    "getParameter": "remote",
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
    "render_template_string": "ssti",
    "jinja2.Template": "ssti",
    "ejs.render": "ssti",
    "pug.render": "ssti",
    "Handlebars.compile": "ssti",
    "etree.parse": "xxe",
    "xml.etree.ElementTree.parse": "xxe",
    "DocumentBuilder.parse": "xxe",
    "simplexml_load_string": "xxe",
    "Nokogiri": "xxe",
    "redirect": "redirect",
    "HttpResponseRedirect": "redirect",
    "res.redirect": "redirect",
    "hashlib.md5": "crypto",
    "hashlib.sha1": "crypto",
    "md5": "crypto",
    "sha1": "crypto",
    "DES.new": "crypto",
    "ssl._create_unverified_context": "tls",
    "_create_unverified_context": "tls",
    "Command::new": "command",
    "std::process::Command::new": "command",
    "Runtime.getRuntime().exec": "command",
    "Process.run": "command",
    "mark_safe": "html",
    "django.utils.safestring.mark_safe": "html",
    "render_template_string": "ssti",
    "flask.render_template_string": "ssti",
    "HttpResponse": "html",
    "res.send": "html",
    "res.write": "html",
    "jdbcTemplate.query": "sql",
    "JdbcTemplate.query": "sql",
    "JdbcTemplate.execute": "sql",
    "namedParameterJdbcTemplate.query": "sql",
    "SqlCommand": "sql",
    "SqlCommand.ExecuteReader": "sql",
    "SqlCommand.ExecuteNonQuery": "sql",
    "html_safe": "html",
    "raw": "html",
    "DB::raw": "sql",
    "DB::select": "sql",
    "DB::statement": "sql",
    "Illuminate.Support.Facades.DB::raw": "sql",
    "jwt.decode": "code",
    "jsonwebtoken.decode": "code",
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
    "escapejs",
    "conditional_escape",
    "django.utils.html.escape",
    "markupsafe.Markup.escape",
    "DOMPurify.sanitize",
    "sanitizeHtml",
    "htmlspecialchars",
    "htmlentities",
    "ERB::Util.html_escape",
}

GUARD_NAMES: set[str] = {
    "login_required",
    "requires_auth",
    "require_login",
    "is_authenticated",
    "authenticated",
    "current_user",
    "authorize",
    "permission_required",
    "has_perm",
    "check_auth",
    "verify_token",
    "require_permission",
    "before_action",
    "authenticate",
    "login_required",
    "permission_required",
    "user_passes_test",
    "LoginRequiredMixin",
    "PermissionRequiredMixin",
    "passport.authenticate",
    "ensureAuthenticated",
    "requireAuth",
    "PreAuthorize",
    "Secured",
    "Authorize",
    "AuthorizeAttribute",
    "before_action",
    "authenticate_user!",
    "middleware",
    "auth:sanctum",
    "can",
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
    ".rs": "rust",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
}


_DEFAULT_SOURCES = dict(SOURCE_NAMES)
_DEFAULT_SINKS = dict(SINK_NAMES)
_DEFAULT_SANITIZERS = set(SANITIZER_NAMES)
_DEFAULT_GUARDS = set(GUARD_NAMES)

MODEL_FILES = (
    "mustql.yaml",
    "mustql.yml",
    "mustql.toml",
    "mustql.json",
    ".mustql/models.yaml",
    ".mustql/models.yml",
    ".mustql/models.toml",
    ".mustql/models.json",
)


def reset_models() -> None:
    SOURCE_NAMES.clear()
    SOURCE_NAMES.update(_DEFAULT_SOURCES)
    SINK_NAMES.clear()
    SINK_NAMES.update(_DEFAULT_SINKS)
    SANITIZER_NAMES.clear()
    SANITIZER_NAMES.update(_DEFAULT_SANITIZERS)
    GUARD_NAMES.clear()
    GUARD_NAMES.update(_DEFAULT_GUARDS)


def load_repo_models(root: Path) -> Path | None:
    reset_models()
    base = root if root.is_dir() else root.parent
    for relative in MODEL_FILES:
        path = base / relative
        if path.exists():
            apply_models(_read_model_file(path))
            return path
    return None


def apply_models(data: dict) -> None:
    for name, kind in (data.get("sources") or {}).items():
        SOURCE_NAMES[str(name)] = str(kind or "remote")
    for name, kind in (data.get("sinks") or {}).items():
        SINK_NAMES[str(name)] = str(kind or "code")
    sanitizers = data.get("sanitizers") or []
    if isinstance(sanitizers, dict):
        sanitizers = list(sanitizers)
    for name in sanitizers:
        SANITIZER_NAMES.add(str(name))
    guards = data.get("guards") or []
    if isinstance(guards, dict):
        guards = list(guards)
    for name in guards:
        GUARD_NAMES.add(str(name))


def _read_model_file(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = json.loads(text)
        return data if isinstance(data, dict) else {}
    if suffix == ".toml":
        return tomllib.loads(text)
    return _parse_simple_yaml(text)


def _parse_simple_yaml(text: str) -> dict:
    data: dict = {"sources": {}, "sinks": {}, "sanitizers": [], "guards": []}
    section = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not line.startswith(" ") and line.endswith(":"):
            section = line[:-1].strip()
            continue
        stripped = line.strip()
        if section in {"sources", "sinks"} and ":" in stripped:
            name, value = stripped.split(":", 1)
            data[section][name.strip().strip("\"'")] = value.strip().strip("\"'") or "remote"
        elif section in {"sanitizers", "guards"}:
            item = stripped[1:].strip() if stripped.startswith("-") else stripped
            if ":" in item:
                item = item.split(":", 1)[0]
            if item:
                data[section].append(item.strip("\"'"))
    return data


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
    if language == "rust" and ("Command::new" in name or short in {"arg", "args"} and "Command" in name):
        return "command"
    if language == "kotlin" and short in {"exec", "system"}:
        return "command"
    if language == "swift" and short in {"system", "eval"}:
        return "command" if short == "system" else "code"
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


def is_guard(name: str) -> bool:
    if not name:
        return False
    if name in GUARD_NAMES:
        return True
    short = name.split(".")[-1]
    if short in GUARD_NAMES:
        return True
    lowered = name.lower()
    return any(guard.lower() in lowered for guard in GUARD_NAMES)
