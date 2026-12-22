"""Claim register (roadmap R1): validate docs/claims.yml and render docs/CLAIMS.md.

    python tools/claims.py            # validate, then (re)write docs/CLAIMS.md
    python tools/claims.py --check    # validate, and fail if docs/CLAIMS.md is stale

Validation fails (exit 1) when:
  - a row misses a field, repeats an id, or uses a status/runs_in outside the enums;
  - the top-level `areas:` list (the SSOT.md section 1 rows, SSOT split M1) is missing,
    repeats a slug or lacks a title, or a row's `area` is not one of its slugs;
  - an evidence path does not exist;
  - a `manual` row lacks its recorded run (`recorded:` with a YYYY-MM-DD `date`, the `cmd`
    that was run and an `output` path that exists) or its `why_manual` (why no gate or CI
    job can run it), or a row that is not `manual` still carries either field;
  - a row's `quote` is no longer in README.md (whitespace-insensitive), so a README
    edit to a claim forces a register edit in the same PR;
  - a row with a `quote` but no README anchor (a claim that lives on another page, such
    as the performance summary moved to docs/guides/sizing.md on 2026-12-16) names a
    `source` that is not a file, or its quote is no longer in that file;
  - a README claim anchor (hero, intro, Why bullets, callouts, Try-it and any capability
    table rows) has no row, or a row points at an anchor the README no longer has;
  - a claim-table anchor on a page in CLAIM_PAGES (the capability table rows in
    docs/guides/capabilities.md, the eval table rows in docs/guides/detection-quality.md, the two
    performance tables in docs/guides/sizing.md, all moved out of the README) has no row whose `source` is that page and
    whose `anchor` names it, or a row's `anchor` is not on its page. The tables are found
    the same way as in the README (ROW_TABLES, WHOLE_TABLES).

Counts (rules, parsers, MITRE tags) are checked by tools/check_counts.py, not here.
Only dependency: pyyaml.
"""
from __future__ import annotations

import argparse
import posixpath
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
REGISTER = Path("docs/claims.yml")
RENDERED = Path("docs/CLAIMS.md")


def _href(repo_path: str) -> str:
    """A repo path as a link target from RENDERED's folder (the visible text keeps the repo path)."""
    return posixpath.relpath(repo_path, RENDERED.parent.as_posix())
README = Path("README.md")
# Pages other than the README whose claim tables (ROW_TABLES / WHOLE_TABLES below) are checked like the README's:
# every table anchor needs a register row with `source` = the page and `anchor` = the anchor. These tables moved
# out of the README (performance and eval tables 2026-12-16, the capability table 2026-12-22); prose, hero and
# callouts on these pages are not anchors.
CLAIM_PAGES = (Path("docs/guides/sizing.md"), Path("docs/guides/detection-quality.md"),
               Path("docs/guides/capabilities.md"))

STATUSES = ("PASS", "FAIL", "INSUFFICIENT", "NOT TESTED", "AHEAD-OF-EVIDENCE")
RUNS_IN = ("gate", "live-ci", "manual", "none")
REQUIRED = ("id", "claim", "source", "area", "status", "runs_in", "evidence", "exit")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# `manual` rows that may still lack `recorded` / `why_manual` (roadmap H1, 2026-12-15): each is being moved by
# another work package at the time this check landed. The set is meant to shrink only: remove an id when its row
# gets either field or leaves `manual`. The check fails for a listed id that is no row, no longer manual, or has
# started to carry `recorded` / `why_manual`; adding an id is not caught here and is a review matter.
# causal-real-capture joined at the resync with main 5ee6142e (#321, RD1): the row came in manual after this check
# was written, and H1 leaves RD1's rows as RD1 wrote them. Its last run (2026-12-10) is already in its evidence
# (eval/real/rd1-grade-2026-12-10.json); the follow-up is to add `recorded` / `why_manual` there and drop the id.
# reconstructed-real-capture left the set in PR #325, which records its 2026-12-15 regrade.
RECORD_PENDING = frozenset({"why-ai-quality", "cap-ai-triage", "perf-live", "perf-zero-infra",
                            "causal-real-capture"})


def _recorded_errors(root: Path, where: str, row: dict) -> list[str]:
    """A `manual` row names its recorded run and why it is not automated; other rows carry neither."""
    errs: list[str] = []
    rid = row.get("id")
    rec, why = row.get("recorded"), row.get("why_manual")
    if row.get("runs_in") != "manual":
        for key, val in (("recorded", rec), ("why_manual", why)):
            if val is not None:
                errs.append(f"{where}: '{key}' is only for runs_in: manual rows (this row runs in {row.get('runs_in')})")
        if rid in RECORD_PENDING:
            errs.append(f"{where}: no longer manual; remove '{rid}' from RECORD_PENDING in tools/claims.py")
        return errs
    if rid in RECORD_PENDING:
        if rec is None and why is None:
            return errs
        # Half-done or done: the exemption is stale, and the fields are checked like any other row's.
        errs.append(f"{where}: carries 'recorded' or 'why_manual' now; remove '{rid}' from RECORD_PENDING")
    if not isinstance(rec, dict):
        errs.append(f"{where}: a manual row needs 'recorded' (date, cmd, output) for its last recorded run")
    else:
        date = str(rec.get("date", ""))
        if not DATE_RE.match(date):
            errs.append(f"{where}: recorded.date must be YYYY-MM-DD, got {date!r}")
        if not str(rec.get("cmd") or "").strip():
            errs.append(f"{where}: recorded.cmd (the command that was run) is missing")
        out = str(rec.get("output") or "").strip()
        if "`" in str(rec.get("cmd") or "") + out:
            errs.append(f"{where}: recorded.cmd and recorded.output must not contain a backtick (docs/CLAIMS.md "
                        "shows both inside a code span)")
        if not out:
            errs.append(f"{where}: recorded.output (where the run's output is kept) is missing")
        elif not (root / out).exists():
            errs.append(f"{where}: recorded.output does not exist: {out}")
    if not str(why or "").strip():
        errs.append(f"{where}: a manual row needs 'why_manual': why no gate tier or CI job runs it, and the path to one")
    return errs

# Table headers whose rows are each a claim anchor (first cell, normalized): the capability tables
# (docs/guides/capabilities.md) and README Try-it table; "Command" is the eval table in
# docs/guides/detection-quality.md.
ROW_TABLES = ("Capability", "Way", "Command")
# Tables that are one claim each, keyed by how their header starts (the docs/guides/sizing.md performance tables).
WHOLE_TABLES = {"Zero-infra": "Performance: zero-infra", "Live stack": "Performance: live stack"}


def _ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _norm_cell(cell: str) -> str:
    cell = cell.replace("**", "")
    cell = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", cell)
    return _ws(cell.replace("`", ""))


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def readme_anchors(text: str, tables_only: bool = False) -> list[str]:
    """Every claim anchor in README.md, in order of appearance.

    With tables_only, only the claim-table anchors (ROW_TABLES rows, WHOLE_TABLES): what a CLAIM_PAGES page has.
    """
    anchors = [] if tables_only else ["hero", "intro"]
    lines = text.splitlines()
    section = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("## "):
            section = line[3:].strip()
        m = None if tables_only else re.match(r"^- \*\*(.+?)\*\*", line)
        if m and section == "Why FENGARDE":
            anchors.append(_ws(m.group(1)))
        m = None if tables_only else re.match(r"^> \*\*(.+?)\*\*", line)
        if m:
            anchors.append(_ws(m.group(1)))
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if line.startswith("|") and re.match(r"^\|\s*:?-{3,}", nxt):
            head = _norm_cell(_cells(line)[0])
            whole = next((v for k, v in WHOLE_TABLES.items() if head.startswith(k)), None)
            if whole:
                anchors.append(whole)
            j = i + 2
            while j < len(lines) and lines[j].startswith("|"):
                if head in ROW_TABLES:
                    anchors.append(_norm_cell(_cells(lines[j])[0]))
                j += 1
            i = j
            continue
        i += 1
    return anchors


def _data(root: Path) -> dict:
    data = yaml.safe_load((root / REGISTER).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("claims"), list):
        raise ValueError(f"{REGISTER}: top level must be a mapping with a 'claims' list")
    return data


def load(root: Path) -> list[dict]:
    return _data(root)["claims"]


def load_areas(root: Path) -> list[dict]:
    """The SSOT.md section 1 areas, in order: [{slug, title, scope}]. Validated by validate_areas."""
    areas = _data(root).get("areas")
    if not isinstance(areas, list):
        raise ValueError(f"{REGISTER}: top level needs an 'areas' list (SSOT split M1)")
    return areas


def validate_areas(areas: list) -> list[str]:
    errors: list[str] = []
    seen: set[str] = set()
    for n, a in enumerate(areas):
        if not isinstance(a, dict):
            errors.append(f"area {n + 1}: not a mapping")
            continue
        slug = str(a.get("slug", ""))
        if not ID_RE.match(slug):
            errors.append(f"area {n + 1}: slug {slug!r} must be a lowercase slug")
        if slug in seen:
            errors.append(f"area {n + 1}: duplicate slug '{slug}'")
        seen.add(slug)
        if not str(a.get("title", "")).strip():
            errors.append(f"area {n + 1} ({slug}): missing 'title'")
    return errors


def validate(root: Path, rows: list[dict], areas: list[dict] | None = None) -> list[str]:
    if areas is None:
        areas = load_areas(root)
    errors: list[str] = validate_areas(areas)
    slugs = {str(a.get("slug")) for a in areas if isinstance(a, dict)}
    readme = (root / README).read_text(encoding="utf-8")
    readme_ws = _ws(readme)
    seen: set[str] = set()
    covered: set[str] = set()
    page_covered: dict[str, set[str]] = {p.as_posix(): set() for p in CLAIM_PAGES}
    for n, row in enumerate(rows):
        where = f"row {n + 1} ({row.get('id', '?') if isinstance(row, dict) else '?'})"
        if not isinstance(row, dict):
            errors.append(f"{where}: not a mapping")
            continue
        for key in REQUIRED:
            if row.get(key) in (None, "", []):
                errors.append(f"{where}: missing '{key}'")
        rid = str(row.get("id", ""))
        if rid and not ID_RE.match(rid):
            errors.append(f"{where}: id must be a lowercase slug")
        if rid in seen:
            errors.append(f"{where}: duplicate id '{rid}'")
        seen.add(rid)
        if row.get("status") not in STATUSES:
            errors.append(f"{where}: status '{row.get('status')}' is not one of {', '.join(STATUSES)}")
        if row.get("area") and row.get("area") not in slugs:
            errors.append(f"{where}: area '{row.get('area')}' is not a slug in the top-level 'areas' list")
        if row.get("runs_in") not in RUNS_IN:
            errors.append(f"{where}: runs_in '{row.get('runs_in')}' is not one of {', '.join(RUNS_IN)}")
        for ev in row.get("evidence") or []:
            path = ev.get("path") if isinstance(ev, dict) else None
            if not path:
                errors.append(f"{where}: evidence entry without 'path'")
            elif not (root / path).exists():
                errors.append(f"{where}: evidence path does not exist: {path}")
        errors.extend(_recorded_errors(root, where, row))
        anchor = row.get("readme")
        page_anchor = row.get("anchor")
        if anchor and page_anchor:
            errors.append(f"{where}: has both 'readme' and 'anchor'; a row covers one page")
        if anchor:
            covered.add(anchor)
            if row.get("source") != "README.md":
                errors.append(f"{where}: has a README anchor but source is not README.md")
            quote = row.get("quote")
            if not quote:
                errors.append(f"{where}: README rows need a verbatim 'quote'")
            elif _ws(quote) not in readme_ws:
                errors.append(f"{where}: quote no longer in README.md (claim changed? update the row): {quote!r}")
        elif row.get("quote"):
            # A claim quoted from another page: its `source` is that file and the quote must still be in it,
            # so moving a claim out of the README keeps it checked word for word.
            src = str(row.get("source", ""))
            page = root / src
            if not src or not page.is_file():
                errors.append(f"{where}: a quoted row without a README anchor needs 'source' to be the file it "
                              f"quotes; not a file: {src!r}")
            elif _ws(str(row["quote"])) not in _ws(page.read_text(encoding="utf-8")):
                errors.append(f"{where}: quote no longer in {src} (claim changed? update the row): {row['quote']!r}")
            if page_anchor:
                if src in page_covered:
                    page_covered[src].add(str(page_anchor))
                else:
                    errors.append(f"{where}: 'anchor' is only for rows whose source is a claim page "
                                  f"({', '.join(page_covered)}); source is {src!r}")
        elif page_anchor:
            errors.append(f"{where}: rows with an 'anchor' need a verbatim 'quote' from their source page")
        exc = row.get("count_exception")
        if exc is not None:
            if not isinstance(exc, dict) or not exc.get("file") or not isinstance(exc.get("metrics"), dict):
                errors.append(f"{where}: count_exception needs 'file' and a 'metrics' mapping")
            elif row.get("status") == "PASS":
                errors.append(f"{where}: a row that carries a count_exception cannot be PASS")
    for rid in sorted(RECORD_PENDING - seen):
        errors.append(f"RECORD_PENDING in tools/claims.py lists '{rid}', which is no register row; remove it")
    anchors = readme_anchors(readme)
    for a in anchors:
        if a not in covered:
            errors.append(f"README claim has no register row: {a!r}")
    for a in sorted(covered - set(anchors)):
        errors.append(f"register row points at a README anchor that no longer exists: {a!r}")
    for rel, have in page_covered.items():
        page = root / rel
        if not page.is_file():
            errors.append(f"{rel}: claim page missing (moved? update CLAIM_PAGES in tools/claims.py)")
            continue
        found = readme_anchors(page.read_text(encoding="utf-8"), tables_only=True)
        for a in found:
            if a not in have:
                errors.append(f"{rel} claim has no register row: {a!r}")
        for a in sorted(have - set(found)):
            errors.append(f"register row points at a {rel} anchor that no longer exists: {a!r}")
    return errors


def _esc(text: str) -> str:
    return _ws(str(text)).replace("|", "\\|")


def area_tally(rows: list[dict], areas: list[dict]) -> list[dict]:
    """Per area, in `areas:` order: {slug, title, total, <status>: n}. Areas with no row stay (total 0)."""
    out = []
    for a in areas:
        mine = [r for r in rows if r.get("area") == a["slug"]]
        t = {"slug": a["slug"], "title": a["title"], "total": len(mine)}
        t.update({s: sum(1 for r in mine if r.get("status") == s) for s in STATUSES})
        out.append(t)
    return out


def render(rows: list[dict], areas: list[dict]) -> str:
    counts = {s: sum(1 for r in rows if r.get("status") == s) for s in STATUSES}
    out = [
        "# FENGARDE claim register",
        "",
        "<!-- GENERATED by tools/claims.py from docs/claims.yml. Do not edit; edit the YAML and re-run. -->",
        "",
        "Every public claim, the evidence behind it and what would change its status.",
        f"Source of truth: [`docs/claims.yml`]({_href('docs/claims.yml')}). CI fails when this file is stale,",
        "when a README claim (or a claim-table row on a page listed in `tools/claims.py` CLAIM_PAGES) has no row,",
        "when a quoted claim changes without a register edit,",
        "and when README, project page and `contracts/rules/*.yml` disagree on counts",
        "(`tools/check_counts.py`).",
        "",
        "| Status | Meaning | Rows |",
        "|---|---|---|",
        f"| PASS | a named test, command or recorded run shows it | {counts['PASS']} |",
        f"| FAIL | measured, and the claim as worded does not hold | {counts['FAIL']} |",
        f"| INSUFFICIENT | some evidence, not enough for the claim as worded | {counts['INSUFFICIENT']} |",
        f"| NOT TESTED | nothing measures it | {counts['NOT TESTED']} |",
        f"| AHEAD-OF-EVIDENCE | the public wording goes further than the evidence | {counts['AHEAD-OF-EVIDENCE']} |",
        "",
        "`Runs in`: **gate** = `run_all_tests.sh` on every PR; **live-ci** = a CI job outside the gate (live stack,",
        "browser, release or scheduled corpus run), named in the evidence; **manual** = a recorded run, not in CI:",
        "the row names its date, command and output, and why it is not automated; **none** = nothing to run.",
        "",
        "## Claims per area",
        "",
        f"One area per [`SSOT.md`]({_href('SSOT.md')}) section 1 row. An area with no row has nothing public to claim yet.",
        "",
        "| Area | Rows | PASS | FAIL | INSUFFICIENT | NOT TESTED | AHEAD-OF-EVIDENCE |",
        "|---|---|---|---|---|---|---|",
    ]
    for t in area_tally(rows, areas):
        out.append(f"| {_esc(t['title'])} (`{t['slug']}`) | {t['total']} | "
                   + " | ".join(str(t[s]) for s in STATUSES) + " |")
    out += [
        "",
        "## Rows",
        "",
        "| ID | Claim | Where | Area | Status | Runs in | Evidence | Exit condition |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        anchor = r.get("readme") or r.get("anchor")
        where = r["source"] + (f" › {anchor}" if anchor else "")
        ev = []
        for e in r["evidence"]:
            item = f"[`{e['path']}`]({_href(e['path'])})"
            if e.get("cmd"):
                item += f" (`{e['cmd']}`)"
            ev.append(item)
        claim = _esc(r["claim"])
        if r.get("note"):
            claim += f"<br>*Note: {_esc(r['note'])}*"
        # The evidence cell is pipe-escaped once below, so these items use _ws, not _esc.
        rec = r.get("recorded")
        if isinstance(rec, dict):
            ev.append(f"Recorded run {_ws(str(rec.get('date', '')))}: `{_ws(str(rec.get('cmd', '')))}`, "
                      f"output [`{rec.get('output', '')}`]({_href(str(rec.get('output', '')))})")
        if r.get("why_manual"):
            why = _ws(str(r["why_manual"])).replace("*", "\\*")  # a literal * would end the italics early
            ev.append(f"*Not automated: {why}*")
        out.append(
            f"| `{r['id']}` | {claim} | {_esc(where)} | `{r['area']}` | **{r['status']}** | {r['runs_in']} | "
            f"{'<br>'.join(ev).replace('|', chr(92) + '|')} | {_esc(r['exit'])} |"
        )
    out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if docs/CLAIMS.md is stale (no write)")
    ap.add_argument("--root", type=Path, default=root, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    root = args.root
    try:
        rows = load(root)
        areas = load_areas(root)
    except (OSError, ValueError, yaml.YAMLError) as e:
        print(f"[FAIL] cannot read {REGISTER}: {e}")
        return 1
    errors = validate(root, rows, areas)
    if errors:
        for err in errors:
            print(f"[FAIL] {err}")
        return 1
    text = render(rows, areas)
    target = root / RENDERED
    if args.check:
        current = target.read_text(encoding="utf-8").replace("\r\n", "\n") if target.exists() else ""
        if current != text:
            print(f"[FAIL] {RENDERED.as_posix()} is stale; run: python tools/claims.py")
            return 1
        print(f"[OK] {len(rows)} claims valid, every README and claim-page claim has a row, {RENDERED.as_posix()} is current")
        return 0
    target.write_text(text, encoding="utf-8", newline="\n")
    print(f"[OK] wrote {RENDERED.as_posix()} ({len(rows)} claims)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
