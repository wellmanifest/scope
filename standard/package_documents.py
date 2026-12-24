"""Required documents and relative links of a project package (PE-01).

The check reads files below the package root only. It opens no URL, and it does not
judge whether a statement in a document is true.
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path
import re
from typing import Any, Mapping, Sequence
from urllib.parse import unquote

from reference import ScopeError, validate_project_tree

REQUIRED_DOCUMENTS = (
    "README.md",
    "todo.md",
    "research.md",
    "oss.md",
    "dependencies.md",
    "examples.md",
    "bench.md",
    "evidence.md",
)

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
CODE_RE = re.compile(r"(`+)(?!`).+?(?<!`)\1(?!`)")
LINK_RE = re.compile(r"\]\(\s*(?:<([^>\n]*)>|([^\s()]+(?:\([^\s()]*\)[^\s()]*)*))(?:\s+[^)\n]*)?\)")
DEFINITION_RE = re.compile(r"^ {0,3}\[[^\]]+\]:\s*(?:<([^>]*)>|(\S+))")
HEADING_RE = re.compile(r"^ {0,3}#{1,6}\s+(.+?)(?:\s+#+)?\s*$")
ANCHOR_RE = re.compile(r"""<[a-z][^>]*\s(?:id|name)=["']([^"']+)["']""", re.IGNORECASE)
SCHEME_RE = re.compile(r"[a-z][a-z0-9+.-]*:|//", re.IGNORECASE)


def _text_lines(path: Path) -> list[str]:
    """Lines of a Markdown file without fenced code blocks."""
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise ScopeError("SCOPE-DOC-001", f"{path.name} is not UTF-8") from error
    lines, fence = [], None
    for line in text.splitlines():
        match = FENCE_RE.match(line)
        if fence is None and match and not (match[1][0] == "`" and "`" in match[2]):
            fence = match[1]
        elif fence is None:
            lines.append(line)
        elif match and match[1].startswith(fence) and not match[2].strip():
            fence = None
    return lines


def _anchors(path: Path) -> set[str]:
    """Explicit ids and the anchors that GitHub derives from ATX headings."""
    anchors: set[str] = set()
    used: dict[str, int] = {}
    for line in _text_lines(path):
        anchors.update(ANCHOR_RE.findall(line))
        heading = HEADING_RE.match(line)
        if heading is None:
            continue
        title = re.sub(r"<[^>]+>", "", re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading[1]))
        slug = re.sub(r"\s", "-", re.sub(r"[^\w\s-]", "", title.strip().lower()))
        count = used.get(slug, 0)
        used[slug] = count + 1
        anchors.add(f"{slug}-{count}" if count else slug)
    return anchors


def _targets(path: Path) -> list[str]:
    targets = []
    for line in _text_lines(path):
        text = CODE_RE.sub("", line)
        matches = list(LINK_RE.finditer(text))
        definition = DEFINITION_RE.match(text)
        if definition:
            matches.append(definition)
        targets.extend(match[1] if match[1] is not None else match[2] for match in matches)
    return targets


def _problem(source: Path, target: str, root: Path, cache: dict[Path, set[str]]) -> str | None:
    location, _, anchor = target.partition("#")
    location = unquote(location.partition("?")[0])
    path = (source.parent / location).resolve() if location else source
    if location.startswith("/") or not path.is_relative_to(root):
        return "leaves the package"
    if not path.exists():
        return "missing file"
    if anchor and path.suffix.lower() == ".md":
        if path not in cache:
            cache[path] = _anchors(path)
        if unquote(anchor) not in cache[path]:
            return "missing anchor"
    return None


def check_package_documents(
    doc: Mapping[str, Any], root: Path, exclude: Sequence[str] = ()
) -> dict[str, Any]:
    """List missing documents and broken relative links; `ok` is true when there are none.

    `exclude` holds patterns of source files, for example an unchanged historical
    import. Their number is reported, so that an exclusion is never silent.
    """
    validate_project_tree(doc)
    root = root.resolve()
    if not root.is_dir():
        raise ScopeError("SCOPE-DOC-001", f"Package root {root} is not a directory")
    paths = [
        node["path"]
        for domain in doc["domains"]
        for org in domain["orgs"]
        for node in org["projects"]
    ]
    missing = [
        f"{path}/{name}"
        for path in paths
        for name in REQUIRED_DOCUMENTS
        if not (root / path / name).is_file()
    ]
    report: dict[str, Any] = {
        "projects": len(paths),
        "files": 0,
        "excluded_files": 0,
        "relative_links": 0,
        "external_links_not_checked": 0,
        "missing_documents": missing,
        "broken_links": [],
    }
    cache: dict[Path, set[str]] = {}
    for source in sorted(root.rglob("*.md")):
        if source.is_symlink() or not source.is_file():
            continue
        name = source.relative_to(root).as_posix()
        if any(fnmatchcase(name, pattern) for pattern in exclude):
            report["excluded_files"] += 1
            continue
        report["files"] += 1
        for target in _targets(source):
            if SCHEME_RE.match(target):
                report["external_links_not_checked"] += 1
                continue
            report["relative_links"] += 1
            problem = _problem(source, target, root, cache)
            if problem:
                report["broken_links"].append(
                    {"file": name, "target": target, "problem": problem}
                )
    report["ok"] = not missing and not report["broken_links"]
    return report
