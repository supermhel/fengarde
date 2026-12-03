"""CHANGELOG fragments: one file per change in changelog.d/, folded into CHANGELOG.md at release.

Every open PR used to insert its entry at the same spot under ``## [Unreleased]``, so each merge put
all the others into conflict. A fragment is a new file, so two PRs cannot collide.

Fragment name: ``changelog.d/<pr-or-branch>.<type>.md``; types: added, changed, fixed, security, docs.
Content: one or more markdown bullets (``- ...``), continuation lines indented. No headings.

Run:
  python tools/changelog.py --check                       validate every fragment and CHANGELOG.md
  python tools/changelog.py --build 0.13.0 [--date D]     release: fold fragments into CHANGELOG.md, delete them
  python tools/changelog.py --guard --base SHA --head SHA --pr N     CI: who may edit CHANGELOG.md
"""
from __future__ import annotations

import argparse
import datetime
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FRAGMENT_DIR = "changelog.d"
CHANGELOG = "CHANGELOG.md"
UNRELEASED = "## [Unreleased]"
#: type -> section heading, in the order a release lists them.
TYPES = {"added": "Added", "changed": "Changed", "fixed": "Fixed", "security": "Security", "docs": "Docs"}
NAME_RE = re.compile(r"(?P<slug>[A-Za-z0-9][A-Za-z0-9_-]*)\.(?P<type>" + "|".join(TYPES) + r")\.md")
VERSION_RE = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?")
VERSION_HEADING_RE = re.compile(r"^## \[(\d+\.\d+\.\d+[^\]]*)\]", re.M)
#: The compare link at the foot of CHANGELOG.md, moved forward by a release.
LINK_RE = re.compile(r"^\[Unreleased\]: (\S+)/compare/v(\S+?)\.\.\.HEAD$", re.M)
#: Transition: pull requests up to this number were opened before the fragment rule existed and may still
#: edit CHANGELOG.md. The guard only warns for them. Delete once none of them is open.
LAST_PRE_FRAGMENT_PR = 272


def _read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def _natural(name: str) -> list[tuple[int, int, str]]:
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"(\d+)", name) if p]


def fragment_problems(name: str, text: str) -> list[str]:
    lines = text.splitlines()
    body = [ln for ln in lines if ln.strip()]
    if not body:
        return [f"{FRAGMENT_DIR}/{name}: empty fragment"]
    out = []
    if not body[0].startswith("- "):
        out.append(f"{FRAGMENT_DIR}/{name}: must start with a bullet ('- ...')")
    for n, line in enumerate(lines, 1):
        if line.strip() and not line.startswith(("- ", " ", "\t")):
            out.append(f"{FRAGMENT_DIR}/{name}:{n}: every line is a bullet or an indented continuation "
                       f"(no headings; the type in the file name picks the section): {line[:60]!r}")
    return out


def fragments(root: Path) -> list[Path]:
    d = root / FRAGMENT_DIR
    if not d.is_dir():
        return []
    return sorted((p for p in d.iterdir() if p.is_file() and NAME_RE.fullmatch(p.name)), key=lambda p: (_natural(p.name), p.name))


def check(root: Path) -> list[str]:
    problems: list[str] = []
    d = root / FRAGMENT_DIR
    if not (d / "README.md").is_file():
        problems.append(f"{FRAGMENT_DIR}/README.md is missing")
    for p in sorted(d.iterdir()) if d.is_dir() else []:
        if p.name == "README.md":
            continue
        if not p.is_file() or not NAME_RE.fullmatch(p.name):
            problems.append(f"{FRAGMENT_DIR}/{p.name}: name must be <pr-or-branch>.<type>.md with type one of "
                            f"{', '.join(TYPES)} (letters, digits, '-' and '_' before the type; no subfolders)")
            continue
        try:
            problems += fragment_problems(p.name, _read(p))
        except UnicodeDecodeError:
            problems.append(f"{FRAGMENT_DIR}/{p.name}: not UTF-8")
    text = _read(root / CHANGELOG).replace("\r\n", "\n")
    if text.split("\n").count(UNRELEASED) != 1:
        problems.append(f"{CHANGELOG} must contain exactly one '{UNRELEASED}' line")
    if re.search(r"^(<{7} |>{7} )", text, re.M):
        problems.append(f"{CHANGELOG} contains merge conflict markers")
    return problems


def _split_at_unreleased(text: str) -> tuple[str, str, str]:
    """CHANGELOG text as (up to and including the [Unreleased] line, its body, from the next '## ' heading on)."""
    head, found, rest = text.partition(UNRELEASED + "\n")
    if not found:
        raise ValueError(f"{CHANGELOG} has no '{UNRELEASED}' line")
    m = re.search(r"^## ", rest, re.M)
    return (head + found, rest[:m.start()], rest[m.start():]) if m else (head + found, rest, "")


def build(root: Path, version: str, date: str) -> list[Path]:
    """Fold every fragment into CHANGELOG.md under a new version heading and delete them."""
    problems = check(root)
    if problems:
        raise ValueError("fix the fragments first:\n  " + "\n  ".join(problems))
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"version must look like 1.2.3 or 1.2.3-rc1, got {version!r}")
    datetime.date.fromisoformat(date)
    raw = _read(root / CHANGELOG)
    newline = "\r\n" if "\r\n" in raw else "\n"
    text = raw.replace("\r\n", "\n")
    if version in VERSION_HEADING_RE.findall(text):
        raise ValueError(f"{CHANGELOG} already has a heading for {version}")
    found = fragments(root)
    if not found:
        raise ValueError(f"nothing to release: no fragments in {FRAGMENT_DIR}/")
    head, legacy, older = _split_at_unreleased(text)
    blocks = []
    for kind, title in TYPES.items():
        entries = [_read(p).replace("\r\n", "\n").strip("\n") for p in found if p.name.endswith(f".{kind}.md")]
        if entries:
            blocks.append(f"### {title}\n\n" + "\n".join(entries))
    if legacy.strip():  # entries written straight into [Unreleased] before the switch stay in this release
        blocks.append(legacy.strip("\n"))
    new = f"{head}\n## [{version}] - {date}\n\n" + "\n\n".join(blocks) + "\n\n" + older
    new = LINK_RE.sub(lambda m: (f"[Unreleased]: {m[1]}/compare/v{version}...HEAD\n"
                                 f"[{version}]: {m[1]}/compare/v{m[2]}...v{version}"), new, count=1)
    (root / CHANGELOG).write_bytes(new.replace("\n", newline).encode("utf-8"))
    for p in found:
        p.unlink()
    return found


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=root, check=True, capture_output=True,
                          encoding="utf-8", errors="replace").stdout


def _without_links(text: str, version: str) -> str:
    """Drop the two compare links a release moves or adds. Every other line has to survive a release."""
    link = re.compile(rf"\[(?:Unreleased|{re.escape(version)})\]: \S+/compare/\S+")
    return "\n".join(ln for ln in text.split("\n") if not link.fullmatch(ln))


def _missing_entries(section: str, entries: list[tuple[str, str]]) -> list[str]:
    """Names of the entries whose whole text is not in the section. One occurrence counts for one entry."""
    hay = "\n" + section.rstrip("\n") + "\n"
    missing = []
    for name, text in sorted(entries, key=lambda e: (-len(e[1]), e[0])):
        needle = "\n" + text.replace("\r\n", "\n").strip("\n") + "\n"
        if needle in hay:
            hay = hay.replace(needle, "\n\0\n", 1)
        else:
            missing.append(name)
    return sorted(missing)


def _outside_changes(intro: tuple[str, str], unreleased: str, older: tuple[str, str]) -> list[str]:
    """What differs outside the new release section; intro and older are (before, after) pairs."""
    found = ((f"text above {UNRELEASED} changed", intro[0] != intro[1]),
             (f"{UNRELEASED} is not empty", bool(unreleased.strip())),
             ("text after the new section changed", older[0].rstrip("\n") != older[1].rstrip("\n")))
    return [what for what, differs in found if differs]


def release_problem(old: str, new: str, added: set[str], consumed: list[tuple[str, str]]) -> str:
    """Why this CHANGELOG.md change is not the fold of the consumed fragments ('' if it is)."""
    m = re.match(r"## \[([^\]]+)\]", _split_at_unreleased(new)[2])
    if not m or m[1] not in added:
        return f"the new version heading is not directly under {UNRELEASED}"
    version = m[1]
    intro_old, legacy, older_old = _split_at_unreleased(_without_links(old, version))
    intro_new, unreleased, tail = _split_at_unreleased(_without_links(new, version))
    body = tail.partition("\n")[2]
    following = re.search(r"^## ", body, re.M)
    section, older_new = (body[:following.start()], body[following.start():]) if following else (body, "")
    entries = consumed + ([(f"the old {UNRELEASED} text", legacy)] if legacy.strip() else [])
    missing = _missing_entries(section, entries)
    problems = [f"not copied unchanged under {version}: {', '.join(missing)}"] if missing else []
    return "; ".join(problems + _outside_changes((intro_old, intro_new), unreleased, (older_old, older_new)))


def guard(root: Path, base: str, head: str, pr: int | None) -> tuple[bool, str]:
    """May this pull request's diff touch CHANGELOG.md? (allowed, reason). Raises on any git failure."""
    if not base or not head:
        raise ValueError("base and head commits are required")
    fork = _git(root, "merge-base", base, head).strip()
    fields = _git(root, "diff", "--name-status", "--no-renames", "-z", fork, head).split("\0")
    changed = {path: status for status, path in zip(fields[::2], fields[1::2])}
    if CHANGELOG not in changed:
        return True, f"{CHANGELOG} untouched"
    if pr is not None and pr <= LAST_PRE_FRAGMENT_PR:
        return True, (f"::warning::PR #{pr} edits {CHANGELOG}; allowed only because it was opened before the "
                      f"fragment rule (up to #{LAST_PRE_FRAGMENT_PR}). New PRs add a file in {FRAGMENT_DIR}/.")
    consumed = [p for p, s in changed.items()
                if s == "D" and p.startswith(FRAGMENT_DIR + "/") and NAME_RE.fullmatch(p[len(FRAGMENT_DIR) + 1:])]
    problem = ""
    if changed[CHANGELOG] == "M" and consumed:
        old, new = (_git(root, "show", f"{ref}:{CHANGELOG}") for ref in (fork, head))
        added = set(VERSION_HEADING_RE.findall(new)) - set(VERSION_HEADING_RE.findall(old))
        if added:
            problem = release_problem(old, new, added, [(p, _git(root, "show", f"{fork}:{p}")) for p in consumed])
            if not problem:
                return True, f"release PR: adds {', '.join(sorted(added))} and consumes {len(consumed)} fragment(s)"
            problem = f"not a clean release PR ({problem}): "
    return False, (f"{problem}this PR edits {CHANGELOG}. Add a file {FRAGMENT_DIR}/<pr-or-branch>.<type>.md instead "
                   f"(see {FRAGMENT_DIR}/README.md). PRs opened after #257 merges use {FRAGMENT_DIR}/; only numbers "
                   f"up to #{LAST_PRE_FRAGMENT_PR} are exempt. The other exception is a release PR, made with "
                   f"'python tools/changelog.py --build <version>': it adds a version heading, deletes fragments, copies their "
                   f"text unchanged under that heading and changes nothing else but the compare links.")


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    ap = argparse.ArgumentParser(description="CHANGELOG fragments")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--build", metavar="VERSION")
    mode.add_argument("--guard", action="store_true")
    ap.add_argument("--date", default=datetime.date.today().isoformat())
    ap.add_argument("--base", default="")
    ap.add_argument("--head", default="")
    ap.add_argument("--pr", type=int)
    a = ap.parse_args(argv)
    try:
        if a.check:
            problems = check(root)
            for p in problems:
                print(f"[FAIL] {p}")
            if not problems:
                print(f"[OK] changelog: {len(fragments(root))} fragment(s) valid, {CHANGELOG} has one [Unreleased] heading")
            return 1 if problems else 0
        if a.build:
            used = build(root, a.build, a.date)
            print(f"[OK] {CHANGELOG}: added {a.build} ({a.date}) from {len(used)} fragment(s), fragments deleted. "
                  "Review the diff and commit both.")
            return 0
        ok, why = guard(root, a.base, a.head, a.pr)
        print(f"[{'OK' if ok else 'FAIL'}] changelog guard: {why}" if not why.startswith("::") else why)
        return 0 if ok else 1
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:  # fail closed, with the reason
        print(f"[FAIL] changelog: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
