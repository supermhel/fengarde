"""REPRODUCE.md stays runnable (roadmap R5).

An outsider follows REPRODUCE.md literally, so a renamed script, a moved doc or a
dropped heading breaks it silently. This checks, offline:

- every relative link resolves to a file, and every `#anchor` into a Markdown
  file names a real heading (GitHub's slug rule);
- every `python3 <path>` / `python <path>` in a code block names a real file;
- every `make <target>` names a real Makefile target;
- every `fengarde-*` command is a console script in pyproject.toml;
- every claim row it names (`row-id` before "claim row(s)") exists in docs/claims.yml,
  and a status quoted for a row ("`row` stays NOT TESTED", "`row`, FAIL") is its current status;
- the snapshot is dated (YYYY-MM-DD) and the limitations section names the
  three limits the roadmap requires.

External https links are not fetched here (no network in the gate).

    python tools/test_reproduce_doc.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "guides" / "reproduce.md"


def slug(heading: str) -> str:
    text = re.sub(r"[`*_]", "", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path: Path) -> set[str]:
    out = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^#{1,6}\s+(.*)$", line)
        if m:
            out.add(slug(m.group(1)))
    return out


def code_blocks(text: str) -> str:
    return "\n".join(re.findall(r"```[a-z]*\n(.*?)```", text, flags=re.S))


def main() -> int:
    text = DOC.read_text(encoding="utf-8")
    errs: list[str] = []

    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        file_part, _, anchor = target.partition("#")
        path = (DOC.parent / file_part).resolve() if file_part else DOC  # relative to the doc, as GitHub resolves it
        if not path.exists():
            errs.append(f"link does not resolve: {target}")
        elif anchor and path.suffix == ".md" and anchor not in anchors(path):
            errs.append(f"anchor not found: {target}")

    code = code_blocks(text)
    for script in re.findall(r"\bpython3?\s+((?:tools|eval|services)/[\w./-]+\.py)", code):
        if not (ROOT / script).is_file():
            errs.append(f"script in a command does not exist: {script}")
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    targets = set(re.findall(r"^([A-Za-z0-9_.-]+):", makefile, flags=re.M))
    inline = "\n".join(re.findall(r"`([^`\n]+)`", text))
    for target in re.findall(r"\bmake\s+(?:PYTHON=\S+\s+)?([a-z][\w-]*)", code + "\n" + inline):
        if target not in targets:
            errs.append(f"make target does not exist: {target}")
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    for cmd in set(re.findall(r"\b(fengarde-[a-z]+)\b", code)):
        if not re.search(rf"^{cmd}\s*=", pyproject, flags=re.M):
            errs.append(f"console script not in pyproject.toml: {cmd}")
    for path in re.findall(r"\b((?:fixtures|tools|docs|eval)/[\w./-]+\.(?:json|py|md|yml))\b", code):
        if not (ROOT / path).exists():
            errs.append(f"file named in a command does not exist: {path}")

    claims = (ROOT / "docs" / "claims.yml").read_text(encoding="utf-8")
    row_ids = set(re.findall(r"^- id: ([a-z0-9-]+)$", claims, flags=re.M))
    named = 0
    for m in re.finditer(r"[Cc]laim\s+rows?\s+((?:`[a-z0-9-]+`(?:,\s*|\s+and\s+)?)+)", text):
        for row in re.findall(r"`([a-z0-9-]+)`", m.group(1)):
            named += 1
            if row not in row_ids:
                errs.append(f"claim row named but not in docs/claims.yml: {row}")
    statuses = "PASS|FAIL|INSUFFICIENT|NOT TESTED|AHEAD-OF-EVIDENCE"
    current = {row["id"]: row.get("status") for row in yaml.safe_load(claims)["claims"]}
    quoted = re.findall(rf"`([a-z0-9-]+)`(?:,|\s+stays)\s+({statuses})\b", text)
    for row, status in quoted:
        if current.get(row) != status:
            errs.append(f"docs/guides/reproduce.md says row {row} is {status}, docs/claims.yml says {current.get(row)!r}")
    if named == 0:
        errs.append("no claim row named (the pattern 'claim row `id`' found nothing; did the wording change?)")

    if not re.search(r"Snapshot, \d{4}-\d{2}-\d{2}", text):
        errs.append("no dated snapshot line ('Snapshot, YYYY-MM-DD')")
    limits = text.split("## Limitations", 1)[1] if "## Limitations" in text else ""
    for needle in ("Synthetic data", "Laptop-scale capacity", "rebuilt, not sealed"):
        if needle.lower() not in limits.lower():
            errs.append(f"limitations section does not cover: {needle}")

    if errs:
        print("[FAIL] docs/guides/reproduce.md:", *errs, sep="\n  - ")
        return 1
    print("[OK] docs/guides/reproduce.md: links, anchors, scripts, make targets, console scripts and claim rows "
          "resolve; snapshot dated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
