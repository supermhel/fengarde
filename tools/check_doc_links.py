"""Doc link check: every repo-internal link in the docs resolves to a file or folder that exists.

    python tools/check_doc_links.py            # check, exit 1 on any dead link
    python tools/check_doc_links.py --list     # also print every link checked

Why: the docs were reorganised (docs/guides, docs/reports, docs/design, docs/archive; CLAIMS.md
moved to docs/). A moved file breaks every relative link into it and out of it, and GitHub has no
redirects, so a dead link is only found by a reader. This check makes a later move fail the gate
instead.

Checked:
  * every tracked Markdown file, except the dated records that keep the paths of their day:
    CHANGELOG.md, docs/status/log/, docs/archive/ (and node_modules);
  * in those files: Markdown links and images `[text](target)`, reference definitions
    `[id]: target`, and HTML `href=` / `src=` attributes. Fenced code blocks and inline code are
    skipped (a path in a code sample is an example, not a link);
  * a relative target resolves against the file's folder, a target starting with `/` against the
    repo root (GitHub's rule). `#anchor` and `?query` are stripped; anchors are not checked;
  * absolute links into this repo, `https://github.com/supermhel/fengarde/(blob|tree)/main/<path>`,
    in the Markdown files above and in the sources the site and the issue forms are generated from
    (docs/claims.yml, docs/site/strings.json, .github/ISSUE_TEMPLATE/*.yml): <path> must exist. The site
    strings' `{gh}/<path>` template links are checked the same way.

Not checked: external URLs, anchors, links in generated HTML (docs/*/index.html is rebuilt from
the sources above by tools/build_site.py, whose --check proves it current).
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_PREFIXES = ("docs/status/log/", "docs/archive/", "node_modules/")
EXCLUDED_FILES = frozenset({"CHANGELOG.md"})
EXTRA_SOURCES = ("docs/claims.yml", "docs/site/strings.json")
EXTRA_GLOBS = (".github/ISSUE_TEMPLATE/*.yml",)
REPO_URL = re.compile(r"https://github\.com/supermhel/fengarde/(?:blob|tree)/main/([^\s)\"'<>`#?]+)")
# the site strings write repo links as {gh}/<path>; tools/build_site.py fills in the repo URL
GH_TEMPLATE = re.compile(r"\{(?:gh|GH)\}/([^\s)\"'<>`#?]+)")
MD_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REF_DEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s+<?(\S+?)>?(?:\s|$)")
HTML_ATTR = re.compile(r"""\b(?:href|src)\s*=\s*["']([^"']+)["']""")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
INLINE_CODE = re.compile(r"(`+)(?:(?!\1).)+\1")
FENCE = re.compile(r"^\s{0,3}(```+|~~~+)")


def tracked_files(root: Path) -> list[str]:
    """Tracked files (git), or every file when there is no git checkout (a source tarball)."""
    try:
        out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True).stdout
        files = [line for line in out.splitlines() if line]
        if files:
            return files
    except (OSError, subprocess.CalledProcessError):
        pass
    return [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]


def markdown_files(files: list[str]) -> list[str]:
    return sorted(f for f in files if f.endswith(".md") and f not in EXCLUDED_FILES
                  and not f.startswith(EXCLUDED_PREFIXES))


def _md_targets(text: str) -> list[tuple[int, str]]:
    """(line number, target) for every link in Markdown text, outside fenced blocks and inline code."""
    out: list[tuple[int, str]] = []
    fence: str | None = None
    for no, line in enumerate(text.splitlines(), 1):
        m = FENCE.match(line)
        if m:
            marker = m.group(1)[0] * 3
            if fence is None:
                fence = marker
            elif marker == fence:
                fence = None
            continue
        if fence is not None:
            continue
        line = INLINE_CODE.sub("", line)
        for rx in (MD_LINK, HTML_ATTR):
            out.extend((no, t) for t in rx.findall(line))
        ref = REF_DEF.match(line)
        if ref:
            out.append((no, ref.group(1)))
    return out


def _exists(root: Path, rel: str, known: set[str]) -> bool:
    rel = rel.strip("/")
    if not rel:
        return True
    if rel in known or (root / rel).exists():
        return True
    prefix = rel + "/"
    return any(k.startswith(prefix) for k in known)


def check(root: Path = ROOT, files: list[str] | None = None, verbose: bool = False) -> tuple[list[str], int]:
    """Return (problems, links checked)."""
    root = Path(root)
    files = tracked_files(root) if files is None else files
    known = set(files)
    problems: list[str] = []
    checked = 0
    for rel in markdown_files(files):
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        base = Path(rel).parent
        for no, raw in _md_targets(text):
            target = raw.strip()
            repo = REPO_URL.match(target)
            if repo:
                resolved = unquote(repo.group(1))
            elif not target or target.startswith("#") or SCHEME.match(target) or target.startswith("//"):
                continue
            else:
                clean = unquote(re.split(r"[#?]", target, maxsplit=1)[0])
                if not clean:
                    continue
                if clean.startswith("/"):
                    resolved = clean.lstrip("/")
                else:
                    parts: list[str] = []
                    escaped = False
                    for seg in (base / clean).as_posix().split("/"):
                        if seg in ("", "."):
                            continue
                        if seg == "..":
                            if not parts:
                                escaped = True
                                break
                            parts.pop()
                        else:
                            parts.append(seg)
                    if escaped:
                        problems.append(f"{rel}:{no}: link leaves the repository: {raw}")
                        checked += 1
                        continue
                    resolved = "/".join(parts)
            checked += 1
            if verbose:
                print(f"  {rel}:{no} -> {resolved}")
            if not _exists(root, resolved, known):
                problems.append(f"{rel}:{no}: dead link {raw} (resolves to {resolved}, which does not exist)")
    extra = list(EXTRA_SOURCES) + sorted(f for g in EXTRA_GLOBS for f in files if Path(f).match(g))
    for rel in extra:
        path = root / rel
        if not path.is_file():
            continue
        for no, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            for target in REPO_URL.findall(line) + GH_TEMPLATE.findall(line):
                checked += 1
                resolved = unquote(target)
                if not _exists(root, resolved, known):
                    problems.append(f"{rel}:{no}: dead repo link .../main/{target} (does not exist)")
    return problems, checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="print every link checked")
    args = parser.parse_args(argv)
    problems, checked = check(verbose=args.list)
    for p in problems:
        print(f"[FAIL] {p}")
    if problems:
        print(f"[FAIL] doc links: {len(problems)} dead link(s) out of {checked} checked")
        return 1
    print(f"[OK] doc links: {checked} repo-internal links resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
