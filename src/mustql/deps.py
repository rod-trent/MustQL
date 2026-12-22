"""Collect declared dependencies from common manifest files."""

from __future__ import annotations

import json
import os
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

from mustql.models import SKIP_DIRS

REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)\s*(?:\[.*?\])?\s*(?:==|===|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9_.+-]+)?"
)
GO_REQUIRE = re.compile(r"^\s*([^\s]+)\s+v?([^\s]+)")
GRADLE_DEP = re.compile(
    r"""(?:implementation|api|compile|compileOnly|runtimeOnly|testImplementation|classpath)\s*[\(]?\s*['"]([^:'"]+):([^:'"]+):([^'"]+)['"]"""
)
CSPROJ_REF = re.compile(
    r"""<PackageReference\s+[^>]*Include\s*=\s*['"]([^'"]+)['"][^>]*(?:Version\s*=\s*['"]([^'"]+)['"])?""",
    re.IGNORECASE,
)
CSPROJ_REF_VER = re.compile(
    r"""<PackageReference\s+[^>]*Version\s*=\s*['"]([^'"]+)['"][^>]*Include\s*=\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
GEM_LINE = re.compile(r"^\s{4}([A-Za-z0-9_.-]+) \(([^)]+)\)")
GEMFILE_GEM = re.compile(r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""")

MANIFEST_NAMES = {
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "Pipfile",
    "package.json",
    "package-lock.json",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "packages.config",
    "packages.lock.json",
    "Gemfile",
    "Gemfile.lock",
    "composer.json",
    "composer.lock",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "Cargo.toml",
}


def collect_dependencies(root: Path) -> list[dict]:
    root = root.resolve()
    search_root = root.parent if root.is_file() else root
    rows: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    for path in _manifest_files(search_root):
        rel = path.relative_to(search_root).as_posix()
        for item in _parse_manifest(path):
            key = (item["Ecosystem"], item["Name"].lower(), item["Version"], rel)
            if key in seen:
                continue
            seen.add(key)
            rows.append(
                {
                    "File": rel,
                    "Ecosystem": item["Ecosystem"],
                    "Name": item["Name"],
                    "Version": item["Version"],
                    "Direct": item.get("Direct", True),
                }
            )
    return rows


def _manifest_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            if filename in MANIFEST_NAMES or filename.endswith(".csproj"):
                found.append(Path(dirpath) / filename)
    return found


def _parse_manifest(path: Path) -> list[dict]:
    name = path.name
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    if name.startswith("requirements") and name.endswith(".txt"):
        return _parse_requirements(text, "PyPI")
    if name == "pyproject.toml":
        return _parse_pyproject(text)
    if name == "Pipfile":
        return _parse_pipfile(text)
    if name == "package.json":
        return _parse_package_json(text)
    if name == "package-lock.json":
        return _parse_package_lock(text)
    if name == "go.mod":
        return _parse_go_mod(text)
    if name == "go.sum":
        return _parse_go_sum(text)
    if name == "pom.xml":
        return _parse_pom(text)
    if name in {"build.gradle", "build.gradle.kts"}:
        return _parse_gradle(text)
    if name.endswith(".csproj") or name == "packages.config":
        return _parse_nuget_xml(text)
    if name == "packages.lock.json":
        return _parse_nuget_lock(text)
    if name == "Gemfile":
        return _parse_gemfile(text)
    if name == "Gemfile.lock":
        return _parse_gemfile_lock(text)
    if name == "composer.json":
        return _parse_composer_json(text)
    if name == "composer.lock":
        return _parse_composer_lock(text)
    if name == "poetry.lock":
        return _parse_toml_packages(text, "PyPI")
    if name == "uv.lock":
        return _parse_toml_packages(text, "PyPI")
    if name == "Pipfile.lock":
        return _parse_pipfile_lock(text)
    if name == "yarn.lock":
        return _parse_yarn_lock(text)
    if name == "pnpm-lock.yaml":
        return _parse_pnpm_lock(text)
    if name == "Cargo.lock":
        return _parse_toml_packages(text, "crates.io", direct=False)
    if name == "Cargo.toml":
        return _parse_cargo_toml(text)
    return []


def _clean_version(value: str | None) -> str:
    if not value:
        return ""
    text = str(value).strip().strip("\"'")
    if text in {"*", "latest"}:
        return ""
    return text.lstrip("^~>=<! ").split(",")[0].split(" ")[0].strip()


def _dep(ecosystem: str, name: str, version: str, direct: bool = True) -> dict:
    return {
        "Ecosystem": ecosystem,
        "Name": name,
        "Version": _clean_version(version) if ecosystem != "Go" else str(version or "").lstrip("v"),
        "Direct": direct,
    }


def _parse_requirements(text: str, ecosystem: str) -> list[dict]:
    rows = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line:
            continue
        match = REQ_LINE.match(line)
        if not match:
            continue
        rows.append(
            {
                "Ecosystem": ecosystem,
                "Name": match.group(1),
                "Version": _clean_version(match.group(2)),
                "Direct": True,
            }
        )
    return rows


def _parse_pyproject(text: str) -> list[dict]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    rows: list[dict] = []
    for item in data.get("project", {}).get("dependencies") or []:
        rows.extend(_parse_requirements(str(item), "PyPI"))
    poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    for name, version in poetry.items():
        if str(name).lower() == "python":
            continue
        if isinstance(version, dict):
            version = version.get("version") or ""
        rows.append(
            {
                "Ecosystem": "PyPI",
                "Name": str(name),
                "Version": _clean_version(str(version)),
                "Direct": True,
            }
        )
    return rows


def _parse_pipfile(text: str) -> list[dict]:
    rows = []
    in_packages = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_packages = line.lower() in {"[packages]", "[dev-packages]"}
            continue
        if in_packages and "=" in line:
            name, version = line.split("=", 1)
            rows.append(
                {
                    "Ecosystem": "PyPI",
                    "Name": name.strip().strip("\"'"),
                    "Version": _clean_version(version.strip().strip("\"'")),
                    "Direct": True,
                }
            )
    return rows


def _parse_package_json(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, version in (data.get(section) or {}).items():
            rows.append(
                {
                    "Ecosystem": "npm",
                    "Name": name,
                    "Version": _clean_version(str(version)),
                    "Direct": True,
                }
            )
    return rows


def _parse_package_lock(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = []
    packages = data.get("packages") or {}
    if packages:
        for path, meta in packages.items():
            if not path:
                continue
            name = meta.get("name") or path.split("node_modules/")[-1]
            version = meta.get("version") or ""
            if name and version:
                rows.append(
                    {
                        "Ecosystem": "npm",
                        "Name": name,
                        "Version": version,
                        "Direct": "node_modules/" not in path or path.count("node_modules/") == 1,
                    }
                )
        return rows
    for name, meta in (data.get("dependencies") or {}).items():
        version = meta.get("version") if isinstance(meta, dict) else str(meta)
        rows.append(
            {
                "Ecosystem": "npm",
                "Name": name,
                "Version": version or "",
                "Direct": True,
            }
        )
    return rows


def _parse_go_mod(text: str) -> list[dict]:
    rows = []
    in_require = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require "):
            line = line[len("require ") :].strip()
        elif not in_require:
            continue
        match = GO_REQUIRE.match(line)
        if match and match.group(1) not in {"require", "module", "go"}:
            rows.append(_dep("Go", match.group(1), match.group(2), True))
    return rows


def _parse_go_sum(text: str) -> list[dict]:
    rows = []
    seen = set()
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 2:
            continue
        name, version = parts[0], parts[1].split("/")[0]
        key = (name, version)
        if key in seen:
            continue
        seen.add(key)
        rows.append(_dep("Go", name, version, False))
    return rows


def _local_tag(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _parse_pom(text: str) -> list[dict]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    rows = []
    for node in root.iter():
        if _local_tag(node.tag) != "dependency":
            continue
        fields = {_local_tag(child.tag): (child.text or "").strip() for child in list(node)}
        group = fields.get("groupId") or ""
        artifact = fields.get("artifactId") or ""
        if not artifact:
            continue
        name = f"{group}:{artifact}" if group else artifact
        rows.append(_dep("Maven", name, fields.get("version") or "", True))
    return rows


def _parse_gradle(text: str) -> list[dict]:
    rows = []
    for match in GRADLE_DEP.finditer(text):
        rows.append(_dep("Maven", f"{match.group(1)}:{match.group(2)}", match.group(3), True))
    return rows


def _parse_nuget_xml(text: str) -> list[dict]:
    rows = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        for match in CSPROJ_REF.finditer(text):
            rows.append(_dep("NuGet", match.group(1), match.group(2) or "", True))
        for match in CSPROJ_REF_VER.finditer(text):
            rows.append(_dep("NuGet", match.group(2), match.group(1), True))
        return rows
    for node in root.iter():
        tag = _local_tag(node.tag)
        if tag == "package":
            name = node.attrib.get("id") or ""
            version = node.attrib.get("version") or ""
            if name:
                rows.append(_dep("NuGet", name, version, True))
        if tag == "PackageReference":
            name = node.attrib.get("Include") or node.attrib.get("Update") or ""
            version = node.attrib.get("Version") or ""
            if not version:
                for child in list(node):
                    if _local_tag(child.tag) == "Version":
                        version = (child.text or "").strip()
            if name:
                rows.append(_dep("NuGet", name, version, True))
    return rows


def _parse_nuget_lock(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = []
    for framework in (data.get("dependencies") or {}).values():
        if not isinstance(framework, dict):
            continue
        for name, meta in framework.items():
            version = ""
            direct = True
            if isinstance(meta, dict):
                version = str(meta.get("resolved") or meta.get("requested") or "")
                direct = str(meta.get("type") or "").lower() != "transitive"
            rows.append(_dep("NuGet", name, version, direct))
    return rows


def _parse_gemfile(text: str) -> list[dict]:
    rows = []
    for raw in text.splitlines():
        match = GEMFILE_GEM.match(raw.split("#", 1)[0])
        if match:
            rows.append(_dep("RubyGems", match.group(1), match.group(2) or "", True))
    return rows


def _parse_gemfile_lock(text: str) -> list[dict]:
    rows = []
    in_specs = False
    for raw in text.splitlines():
        if raw.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and raw and not raw.startswith(" "):
            in_specs = False
        if not in_specs:
            continue
        match = GEM_LINE.match(raw)
        if match:
            rows.append(_dep("RubyGems", match.group(1), match.group(2), True))
    return rows


def _parse_composer_json(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = []
    for section in ("require", "require-dev"):
        for name, version in (data.get(section) or {}).items():
            if name == "php" or name.startswith("ext-"):
                continue
            rows.append(_dep("Packagist", name, str(version), True))
    return rows


def _parse_composer_lock(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = []
    for section, direct in (("packages", True), ("packages-dev", True)):
        for item in data.get(section) or []:
            name = item.get("name") or ""
            version = str(item.get("version") or "")
            if name:
                rows.append(_dep("Packagist", name, version, direct))
    return rows


def _parse_toml_packages(text: str, ecosystem: str, direct: bool = True) -> list[dict]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    rows = []
    for item in data.get("package") or []:
        name = str(item.get("name") or "")
        version = str(item.get("version") or "")
        if name:
            rows.append(_dep(ecosystem, name, version, direct))
    return rows


def _parse_pipfile_lock(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            version = ""
            if isinstance(meta, dict):
                version = str(meta.get("version") or "")
            rows.append(_dep("PyPI", name, version, True))
    return rows


def _parse_yarn_lock(text: str) -> list[dict]:
    rows = []
    current = ""
    for raw in text.splitlines():
        if raw and not raw.startswith(" ") and raw.endswith(":"):
            header = raw[:-1].split(",")[0].strip().strip("\"'")
            current = header.split("@")[0] if not header.startswith("@") else "@" + header[1:].split("@")[0]
            if header.startswith("@"):
                parts = header.split("@")
                current = "@" + parts[1]
            else:
                current = header.split("@")[0]
            continue
        if current and raw.strip().startswith("version"):
            version = raw.split("version", 1)[1].strip().strip("\"'")
            rows.append(_dep("npm", current, version, True))
            current = ""
    return rows


def _parse_pnpm_lock(text: str) -> list[dict]:
    rows = []
    for raw in text.splitlines():
        line = raw.strip().rstrip(":")
        if not line.startswith("/") and "@" not in line:
            continue
        token = line[1:] if line.startswith("/") else line
        if token.startswith("@"):
            name, _, version = token[1:].partition("@")
            name = "@" + name
        else:
            name, _, version = token.partition("@")
        version = version.split("(")[0]
        if name and version and version[0].isdigit():
            rows.append(_dep("npm", name, version, True))
    return rows


def _parse_cargo_toml(text: str) -> list[dict]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    rows = []
    for section in ("dependencies", "dev-dependencies"):
        for name, version in (data.get(section) or {}).items():
            if isinstance(version, dict):
                version = version.get("version") or ""
            rows.append(_dep("crates.io", str(name), str(version), True))
    return rows
