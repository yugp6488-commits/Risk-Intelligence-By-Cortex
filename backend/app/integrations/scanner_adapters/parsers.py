"""Dependency manifest parsers for PyPI, npm, and Maven projects."""

from __future__ import annotations

import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name


def parse_requirements(path: Path) -> list[dict[str, str]]:
    """Parse pinned `==`/`===` PyPI dependencies from a requirements file."""
    results: list[dict[str, str]] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            continue

        version = next(
            (
                s.version
                for s in req.specifier
                if s.operator in ("==", "===") and "*" not in s.version
            ),
            None,
        )
        if version:
            results.append(
                {
                    "ecosystem": "PyPI",
                    "name": canonicalize_name(req.name),
                    "version": version,
                    "manifest": path.name,
                }
            )
    return results


def parse_package_lock(path: Path) -> list[dict[str, str]]:
    """Parse resolved npm dependencies from a package-lock.json file."""
    data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    results: list[dict[str, str]] = []
    for package_path, info in data.get("packages", {}).items():
        if not package_path or not isinstance(info, dict):
            continue
        match = re.search(r"(?:^|/)node_modules/(.+)", package_path)
        if match and info.get("version"):
            results.append(
                {
                    "ecosystem": "npm",
                    "name": match.group(1),
                    "version": str(info["version"]),
                    "manifest": path.name,
                }
            )
    return results


def parse_package_json(path: Path) -> list[dict[str, str]]:
    """Parse exact-version npm dependencies from a package.json file."""
    data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    results: list[dict[str, str]] = []
    for group in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, version in data.get(group, {}).items():
            cleaned = str(version).lstrip("=v")
            if re.fullmatch(r"\d+\.\d+\.\d+", cleaned):
                results.append(
                    {
                        "ecosystem": "npm",
                        "name": name,
                        "version": cleaned,
                        "manifest": path.name,
                    }
                )
    return results


def parse_pom(path: Path) -> list[dict[str, str]]:
    """Parse Maven dependencies with literal versions from a pom.xml file."""
    results: list[dict[str, str]] = []
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return results

    ns_uri = root.tag.split("}")[0].lstrip("{") if "}" in root.tag else ""
    ns = {"m": ns_uri} if ns_uri else {}
    tag = "m:dependency" if ns else "dependency"

    for dep in root.findall(f".//{tag}", ns):

        def get(name: str, _dep: ET.Element = dep) -> str:
            node = _dep.find(f"m:{name}", ns) if ns else _dep.find(name)
            return node.text.strip() if node is not None and node.text else ""

        group = get("groupId")
        artifact = get("artifactId")
        version = get("version")
        if group and artifact and version and not version.startswith("${"):
            results.append(
                {
                    "ecosystem": "Maven",
                    "name": f"{group}:{artifact}",
                    "version": version,
                    "manifest": path.name,
                }
            )
    return results


def scan_project(project_path: str | Path) -> list[dict[str, Any]]:
    """Recursively discover supported dependency manifests inside a project directory."""
    results: list[dict[str, Any]] = []
    ignored = {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "target",
        "__pycache__",
    }
    for root, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d not in ignored]
        for filename in files:
            path = Path(root) / filename
            try:
                if filename.startswith("requirements") and filename.endswith(".txt"):
                    results.extend(parse_requirements(path))
                elif filename == "package-lock.json":
                    results.extend(parse_package_lock(path))
                elif filename == "package.json":
                    results.extend(parse_package_json(path))
                elif filename == "pom.xml":
                    results.extend(parse_pom(path))
            except (OSError, ValueError, json.JSONDecodeError):
                continue
    return results
