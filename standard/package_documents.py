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
COMMENT_RE = re.compile(r"<!--.*?-->|<!--.*\Z", re.DOTALL)
ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s")
WORD_RE = re.compile(r"[^\W\d_]{2,}")

# A root document with a link and fewer own words than this is a map: its content is behind the link.
MAP_WORDS = 15
# Shorter paragraphs repeat by chance, for example a one-line notice.
REPEATED_CHARACTERS = 120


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


def _own_words(path: Path) -> int:
    """Words that the document says itself, code included: no headings, comments or links."""
    count = 0
    for line in COMMENT_RE.sub("", path.read_text(encoding="utf-8")).splitlines():
        if HEADING_RE.match(line) or DEFINITION_RE.match(line):
            continue
        # LINK_RE starts at `](`, so the text before it goes in a second step.
        text = re.sub(r"!?\[[^\[\0]*\0", "", LINK_RE.sub("\0", line))
        count += len(WORD_RE.findall(re.sub(r"<[^>]+>", "", text)))
    return count


def _leads_to_content(path: Path, root: Path, seen: set[Path]) -> bool:
    """Whether a document says something itself or one of its links reaches something that does."""
    if path in seen:
        return False
    seen.add(path)
    if path.is_dir():
        return any(path.iterdir())
    if path.suffix.lower() != ".md":
        return path.stat().st_size > 0
    targets = [target for target in _targets(path) if not target.startswith("#")]
    words = _own_words(path)
    if words >= MAP_WORDS or (words and not targets):
        return True
    for target in targets:
        if SCHEME_RE.match(target):
            return True
        location = unquote(target.partition("#")[0].partition("?")[0])
        if _problem(path, location, root, {}):
            continue
        if _leads_to_content((path.parent / location).resolve(), root, seen):
            return True
    return False


def _paragraphs(path: Path) -> set[str]:
    """Paragraphs that are long enough to be a copy, without markup that a copy may change."""
    found, block = set(), []
    for line in [*COMMENT_RE.sub("", "\n".join(_text_lines(path))).splitlines(), ""]:
        if line.strip() and not HEADING_RE.match(line) and not ITEM_RE.match(line):
            block.append(line)
            continue
        text = " ".join(re.sub(r"\]\([^)]*\)|[\[\]*_`>|#-]", " ", " ".join(block)).split()).lower()
        if len(text) >= REPEATED_CHARACTERS:
            found.add(text)
        block = [line] if ITEM_RE.match(line) else []
    return found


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
    """List missing, empty and repeated documents and broken relative links; `ok` is true when there are none.

    A required document holds its content or is a map that links to it, for example `todo.md` to
    `docs/tasks.md`. Both layouts are valid, also side by side while a package moves from one to the other.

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
        "empty_documents": [],
        "repeated_content": [],
        "broken_links": [],
    }
    for path in paths:
        canonical = {
            source: _paragraphs(source)
            for source in sorted((root / path / "docs").rglob("*.md"))
            if source.is_file() and not source.is_symlink()
        }
        for name in REQUIRED_DOCUMENTS:
            source = root / path / name
            if not source.is_file():
                continue
            if not _leads_to_content(source.resolve(), root, set()):
                report["empty_documents"].append(f"{path}/{name}")
            own = _paragraphs(source)
            for other, paragraphs in canonical.items():
                if own & paragraphs:
                    report["repeated_content"].append(
                        {"file": f"{path}/{name}", "canonical": other.relative_to(root).as_posix()}
                    )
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
    report["ok"] = not any(
        report[key] for key in ("missing_documents", "empty_documents", "repeated_content", "broken_links")
    )
    return report
