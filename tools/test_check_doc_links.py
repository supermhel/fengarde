"""tools/check_doc_links.py: positive and negative controls (planted dead links must fail, legit ones pass).

    python tools/test_check_doc_links.py
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_doc_links as cdl  # noqa: E402

FAILS: list[str] = []


def _check(name: str, cond: bool, detail: str = "") -> None:
    print(f"[{'OK' if cond else 'FAIL'}] {name}" + ("" if cond else f"\n    {detail}"))
    if not cond:
        FAILS.append(name)


def _tree(files: dict[str, str]) -> tuple[Path, list[str], tempfile.TemporaryDirectory]:
    td = tempfile.TemporaryDirectory()
    root = Path(td.name)
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return root, sorted(files), td


BASE = {
    "README.md": "See [the guide](docs/guides/a.md) and [rules](contracts/rules/) and ![logo](docs/img/x.png).\n",
    "docs/guides/a.md": "Back to [readme](../../README.md#top), [b](b.md), [design](../design/adr/001.md)\n"
                        "[ref]: ../../SSOT.md\n<a href=\"../../LICENSE\">licence</a>\n",
    "docs/guides/b.md": "Code: `[not a link](missing.md)` and\n```\n[also not](missing.md)\n```\n"
                        "External [site](https://example.com/x.md), [mail](mailto:a@b.c), [anchor](#here).\n",
    "docs/design/adr/001.md": "[repo url](https://github.com/supermhel/fengarde/blob/main/docs/guides/a.md#s)\n",
    "docs/img/x.png": "png",
    "contracts/rules/r.yml": "id: r\n",
    "SSOT.md": "# SSOT\n",
    "LICENSE": "Apache-2.0\n",
    "CHANGELOG.md": "old [link](docs/gone.md) stays as written\n",
    "docs/archive/old.md": "dated record: [link](../gone.md)\n",
    "docs/status/log/2026-01-01-x.md": "[gone](../../gone.md)\n",
    "docs/site/strings.json": '{"k": "<a href=\'{gh}/docs/guides/a.md\'>a</a>"}\n',
    "docs/claims.yml": "evidence: https://github.com/supermhel/fengarde/blob/main/README.md\n",
}


def run(files: dict[str, str]) -> list[str]:
    root, listing, td = _tree(files)
    try:
        problems, _ = cdl.check(root, listing)
        return problems
    finally:
        td.cleanup()


def main() -> int:
    problems = run(BASE)
    _check("a tree whose links all resolve passes (relative, ../, folder, image, ref def, href, anchor, "
           "repo URL, {gh}/; code, externals, CHANGELOG, archive and status log skipped)", problems == [],
           "\n    ".join(problems))

    planted = {
        "relative": ("docs/guides/a.md", "[dead](c.md)\n", "dead link c.md"),
        "parent": ("docs/guides/a.md", "[dead](../sizing.md)\n", "docs/sizing.md"),
        "root-anchored": ("README.md", "[dead](/docs/nope.md)\n", "docs/nope.md"),
        "image": ("README.md", "![x](docs/img/none.png)\n", "docs/img/none.png"),
        "ref definition": ("README.md", "[r]: docs/nope.md\n", "docs/nope.md"),
        "html href": ("README.md", '<a href="docs/nope.md">x</a>\n', "docs/nope.md"),
        "repo URL": ("README.md", "[x](https://github.com/supermhel/fengarde/blob/main/CLAIMS.md)\n", "CLAIMS.md"),
        "leaves the repo": ("README.md", "[x](../outside.md)\n", "leaves the repository"),
    }
    for name, (rel, text, needle) in planted.items():
        files = dict(BASE)
        files[rel] = files[rel] + text
        got = run(files)
        _check(f"PLANTED dead {name} link is reported", any(needle in p and p.startswith(rel) for p in got),
               "\n    ".join(got) or "(nothing reported)")

    files = dict(BASE)
    files["docs/site/strings.json"] = '{"k": "<a href=\'{gh}/docs/adr/012.md\'>a</a>"}\n'
    got = run(files)
    _check("PLANTED dead {gh}/ link in the site strings is reported", any("docs/adr/012.md" in p for p in got),
           "\n    ".join(got))
    files = dict(BASE)
    files[".github/ISSUE_TEMPLATE/f.yml"] = "url: https://github.com/supermhel/fengarde/blob/main/TESTING.md\n"
    got = run(files)
    _check("PLANTED dead repo URL in an issue form is reported", any("TESTING.md" in p for p in got),
           "\n    ".join(got))

    # the mutant this suite exists for: a check that never resolves anything would pass everything
    real = cdl._exists
    cdl._exists = lambda root, rel, known: True
    try:
        files = dict(BASE)
        files["README.md"] += "[dead](docs/nope.md)\n"
        mutant = run(files)
    finally:
        cdl._exists = real
    _check("MUTANT that skips the existence test reports nothing (the planted cases above have teeth)",
           mutant == [], "\n    ".join(mutant))

    repo, checked = cdl.check()
    _check(f"this repository: every checked link resolves ({checked} links)", repo == [] and checked > 100,
           "\n    ".join(repo))

    if FAILS:
        print(f"[FAIL] {len(FAILS)} doc-link control(s) failed")
        return 1
    print("[OK] doc-link check controls")
    return 0


if __name__ == "__main__":
    sys.exit(main())
