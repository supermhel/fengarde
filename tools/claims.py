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
  - a table in README.md, SSOT.md or a page under docs/guides/ is neither covered by rows nor
    listed under `tables_without_claim:` in the register with the reason why it makes no claim.
    Every table is found (tools/md_tables.py: indented, in a quote or list, HTML; not in a code
    block). In a ROW_TABLES table each row is an anchor; any other table is one anchor, named in
    WHOLE_TABLES or by its header row, and its register row or its `tables_without_claim` entry says
    how many rows it has (`table_rows`), so a line added to a table needs a register edit. A row
    covers an anchor with `readme:` (README.md) or with `source` = the page and `anchor`;
  - a ROW_TABLES or WHOLE_TABLES table, whose anchors do not show its columns, has a header row that
    is not in KNOWN_HEADERS;
  - two tables or table rows on one page share an anchor, a row's `anchor` is not on its page, or
    a `tables_without_claim` entry names no table, more than one table, a table a row covers, or
    gives no reason.

Not checked: a cell reworded in a table without changing its number of rows, if the row's `quote` does
not hold that cell (a table listed as making no claim has no quote at all). That is for the reviewer.

Counts (rules, parsers, MITRE tags) are checked by tools/check_counts.py, not here.
Only dependency: pyyaml.
"""
from __future__ import annotations

import argparse
import datetime
import posixpath
import re
import sys
from collections.abc import Container, Sequence
from pathlib import Path
from typing import NamedTuple

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import md_tables  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
REGISTER = Path("docs/claims.yml")
RENDERED = Path("docs/CLAIMS.md")


def _href(repo_path: str) -> str:
    """A repo path as a link target from RENDERED's folder (the visible text keeps the repo path)."""
    return posixpath.relpath(repo_path, RENDERED.parent.as_posix())
README = Path("README.md")
# Pages whose claim tables moved out of the README (performance and eval tables 2026-12-16, the capability table
# 2026-12-22): they must exist. claim_pages() is every page other than the README whose tables are checked; prose,
# hero and callouts on those pages are not anchors.
CLAIM_PAGES = (Path("docs/guides/sizing.md"), Path("docs/guides/detection-quality.md"),
               Path("docs/guides/capabilities.md"))
GUIDES = Path("docs/guides")


def claim_pages(root: Path) -> list[Path]:
    guides = {p.relative_to(root) for p in (root / GUIDES).rglob("*") if p.suffix.lower() in (".md", ".markdown")}
    return sorted({Path("SSOT.md"), *CLAIM_PAGES, *guides})


STATUSES = ("PASS", "FAIL", "INSUFFICIENT", "NOT TESTED", "AHEAD-OF-EVIDENCE")
RUNS_IN = ("gate", "live-ci", "manual", "none")
REQUIRED = ("id", "claim", "source", "area", "status", "runs_in", "evidence", "exit")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# `manual` rows that may still lack `recorded` / `why_manual`. Empty: the last five exemptions (roadmap H1)
# were removed on 2026-12-24. The check fails for a listed id that is no row, no longer manual, or has started
# to carry `recorded` / `why_manual`; an added id is caught by tools/test_claims.py, which wants the set empty.
RECORD_PENDING: frozenset[str] = frozenset()


def _real_date(text: str) -> bool:
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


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
        if not (DATE_RE.match(date) and _real_date(date)):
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
        elif not (root / out).is_file():
            errs.append(f"{where}: recorded.output is not a file: {out}")
    if not str(why or "").strip():
        errs.append(f"{where}: a manual row needs 'why_manual': why no gate tier or CI job runs it, and the path to one")
    return errs

# Table headers whose rows are each a claim anchor (first cell, normalized): the capability tables
# (docs/guides/capabilities.md) and README Try-it table; "Command" is the eval table in
# docs/guides/detection-quality.md.
ROW_TABLES = ("Capability", "Way", "Command")
# Anchors kept from before tables were named by their header (the docs/guides/sizing.md performance tables), keyed by
# how the header starts. A new table needs no entry here.
WHOLE_TABLES = {"Zero-infra": "Performance: zero-infra", "Live stack": "Performance: live stack"}
# The full header rows of those two kinds of table. Their anchors show only the first cell or a fixed name, so a
# changed column ("Held for 12 min" -> "Held for 12 months") would change every claim in the table unseen.
KNOWN_HEADERS = frozenset((
    "Capability | Status | Notes",
    "Way | Needs | What you get",
    "Command | What it proves | Needs",
    "Zero-infra (measured 2026-12-24 with 60 rules on one shared 4-vCPU cloud machine, idle inside the guest, "
    "physical host unknown; without Docker, Redis or OpenSearch, evidence sealing off; in memory, synthetic realistic "
    "mix, median of 3, two runs) | Run 1 / run 2",
    "Live stack (Redis streams + OpenSearch) | Held for 12 min | Falls behind | Limiting stage",
))


def _repeat_errors(root: Path, where: str, row: dict) -> list[str]:
    """`repeat` says whether a CI job runs the measurement again (tools/claim_repeat.py), or why none can."""
    rep = row.get("repeat")
    if rep is None:
        return []
    if not isinstance(rep, dict):
        return [f"{where}: repeat must be a mapping"]
    if "cannot" in rep:
        ok = set(rep) == {"cannot", "needs"} and all(str(v).strip() for v in rep.values())
        return [] if ok else [f"{where}: a repeat that cannot run has exactly 'cannot' and 'needs'"]
    errs = [f"{where}: repeat.{k} is missing" for k in ("job", "every", "machine", "passed") if not rep.get(k)]
    name, _, job = str(rep.get("job", "")).partition(":")
    wf = root / ".github" / "workflows" / name
    if rep.get("job") and not (wf.is_file() and re.search(rf"^  {re.escape(job)}:$", wf.read_text("utf-8"), re.M)):
        errs.append(f"{where}: repeat.job names no such job: {rep.get('job')}")
    passed = str(rep.get("passed", ""))
    if passed and passed != "not yet" and not passed.startswith("https://github.com/"):
        errs.append(f"{where}: repeat.passed is 'not yet' or the URL of the run that passed")
    return errs


def _ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _norm_cell(cell: str) -> str:
    cell = cell.replace("**", "")
    cell = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", cell)
    return _ws(cell.replace("`", ""))


class Anchor(NamedTuple):
    name: str
    line: int
    size: int | None = None   # body rows of a table that is one anchor; None for every other anchor
    known: bool = True        # False: a table named by its header, so only the register can say what it is


def _header(t: md_tables.Table) -> str:
    return " | ".join(_norm_cell(c) for c in t.header) if any(t.header) else ""


def _table_names(tables: Sequence[md_tables.Table]) -> list[str]:
    """A table's name is its header row, with the heading above it where the page has that header twice."""
    heads = [_header(t) for t in tables]
    return [h if h and heads.count(h) == 1 else f"{_norm_cell(t.section)} › {h or '(no header)'}"
            for t, h in zip(tables, heads)]


def _first_cell(t: md_tables.Table) -> tuple[str, str | None]:
    """The first header cell and, for a table in WHOLE_TABLES, its anchor."""
    head = _norm_cell(t.header[0]) if t.header else ""
    return head, next((v for k, v in WHOLE_TABLES.items() if head.startswith(k)), None)


def _header_errors(page: str, text: str, no_claim: Container[str]) -> list[str]:
    tables = md_tables.tables(text)
    return [f"{page}:{t.line}: this table's header row is new or changed: {_header(t)!r}. Its register rows name only "
            "its first cells, so check the claim of each of them against the columns, then set the header in "
            "KNOWN_HEADERS in tools/claims.py"
            for t, name in zip(tables, _table_names(tables))
            if name not in no_claim and t.rows and (_first_cell(t)[0] in ROW_TABLES or _first_cell(t)[1])
            and _header(t) not in KNOWN_HEADERS]


def table_anchors(text: str, no_claim: Container[str] = ()) -> list[Anchor]:
    """The claim anchors of every table in `text` but the ones named in `no_claim`."""
    tables = md_tables.tables(text)
    out: list[Anchor] = []
    for t, name in zip(tables, _table_names(tables)):
        head, whole = _first_cell(t)
        if name in no_claim:
            continue
        if head in ROW_TABLES and t.rows:
            out += [Anchor(_norm_cell(r[0]), t.line) for r in t.rows]
        else:
            out.append(Anchor(whole or name, t.line, len(t.rows), known=whole is not None))
    return out


def readme_anchors(text: str, no_claim: Container[str] = ()) -> list[Anchor]:
    """Every claim anchor in README.md, in order of appearance."""
    anchors = [Anchor("hero", 0), Anchor("intro", 0)]
    section = ""
    for n, line in enumerate(md_tables.split_lines(text), start=1):
        if line.startswith("## "):
            section = line[3:].strip()
        m = re.match(r"^- \*\*(.+?)\*\*", line) if section == "Why FENGARDE" else None
        m = m or re.match(r"^> \*\*(.+?)\*\*", line)
        if m:
            anchors.append(Anchor(_ws(m.group(1)), n))
    return sorted(anchors + table_anchors(text, no_claim), key=lambda a: a.line)


# The safe loader in C where pyyaml has it: the same result, ten times faster on this file.
_SAFE_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _data(root: Path) -> dict:
    data = yaml.load((root / REGISTER).read_text(encoding="utf-8"), Loader=_SAFE_LOADER)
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


def load_no_claim(root: Path) -> list:
    """The register's `tables_without_claim` list: [{page, table, table_rows, why}]. Validated by _no_claim."""
    entries = _data(root).get("tables_without_claim") or []
    if not isinstance(entries, list):
        raise ValueError(f"{REGISTER}: 'tables_without_claim' must be a list")
    return entries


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


def _no_claim(entries: list, sizes: dict[str, dict[str, list[int]]]) -> tuple[dict[str, set[str]], list[str]]:
    """({page: tables listed as making no claim}, problems). `sizes`: {page: {name: the rows of each table so named}}."""
    out: dict[str, set[str]] = {page: set() for page in sizes}
    errors: list[str] = []
    for n, e in enumerate(entries, start=1):
        where = f"tables_without_claim {n}"
        page, table, why = (str(e.get(k) or "").strip() for k in ("page", "table", "why")) if isinstance(e, dict) else ("",) * 3
        if not (page and table and why):
            errors.append(f"{where}: needs 'page', 'table' and 'why' (the reason it makes no claim)")
        elif page not in sizes:
            errors.append(f"{where}: {page} is not a page this check reads (README.md, SSOT.md, docs/guides/)")
        elif table not in sizes[page]:
            errors.append(f"{where}: no table {table!r} on {page} (removed, or its header changed? update the entry)")
        elif table in out[page]:
            errors.append(f"{where}: {table!r} on {page} is listed twice")
        else:
            out[page].add(table)
            found = sizes[page][table]
            if len(found) > 1:
                errors.append(f"{where}: {len(found)} tables on {page} are named {table!r}, so one entry would let them "
                              "all through; give each its own header or heading")
            elif e.get("table_rows") != found[0]:
                errors.append(f"{where}: table {table!r} on {page} has {found[0]} rows, table_rows is "
                              f"{e.get('table_rows')}; if it still makes no claim set it to {found[0]}, if it makes a "
                              "claim now give the table a register row")
    return out, errors


def _anchor_errors(page: str, found: list[Anchor], covered: dict[str, list[tuple[str, object]]]) -> list[str]:
    """Compare a page's anchors with the register rows on it: {anchor: [(row, its table_rows)]}."""
    label, key = ("README", "readme") if page == README.as_posix() else (page, "anchor")
    errors: list[str] = []
    names = [a.name for a in found]
    for a in found:
        if a.name not in covered and a.known:
            errors.append(f"{label} claim has no register row: {a.name!r}")
        elif a.name not in covered:
            errors.append(
                f"{page}:{a.line}: unknown table {a.name!r}. If it says what FENGARDE does, how well, or what was "
                f"measured or checked, add a row to {REGISTER.as_posix()} with source: {page}, {key}: {a.name!r}, "
                f"table_rows: {a.size}, a quote and its honest status. If it makes no claim (settings, links, "
                f"definitions), list it there under tables_without_claim with table_rows and the reason.")
        for where, size in covered.get(a.name, []):
            if size != a.size:
                errors.append(f"{where}: table_rows is {size}, " + (
                    f"but table {a.name!r} on {page} has {a.size} rows; check the claim against the table, then "
                    f"set it to {a.size}" if a.size is not None else "but its anchor is not a whole table; remove it"))
    for name in sorted({n for n in names if names.count(n) > 1}):
        errors.append(f"{page}: {names.count(name)} tables or table rows share the anchor {name!r}, so one register "
                      "row would cover them all; give each its own first cell, header or heading")
    errors += [f"register row points at a {label} anchor that no longer exists: {n!r}"
               for n in sorted(covered.keys() - set(names))]
    return errors


def validate(root: Path, rows: list[dict], areas: list[dict] | None = None, listed: list | None = None) -> list[str]:
    if areas is None:
        areas = load_areas(root)
    if listed is None:
        listed = load_no_claim(root)
    errors: list[str] = validate_areas(areas)
    slugs = {str(a.get("slug")) for a in areas if isinstance(a, dict)}
    readme = (root / README).read_text(encoding="utf-8")
    readme_ws = _ws(readme)
    seen: set[str] = set()
    texts = {README.as_posix(): readme}
    for rel in claim_pages(root):
        if (root / rel).is_file():
            texts[rel.as_posix()] = (root / rel).read_text(encoding="utf-8")
        else:
            errors.append(f"{rel.as_posix()}: claim page missing (moved? update CLAIM_PAGES in tools/claims.py)")
    covered: dict[str, dict[str, list[tuple[str, object]]]] = {page: {} for page in texts}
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
        errors.extend(_repeat_errors(root, where, row))
        anchor = row.get("readme")
        page_anchor = row.get("anchor")
        if anchor and page_anchor:
            errors.append(f"{where}: has both 'readme' and 'anchor'; a row covers one page")
        if anchor:
            covered[README.as_posix()].setdefault(str(anchor), []).append((where, row.get("table_rows")))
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
            src_page = root / src
            if not src or not src_page.is_file():
                errors.append(f"{where}: a quoted row without a README anchor needs 'source' to be the file it "
                              f"quotes; not a file: {src!r}")
            elif _ws(str(row["quote"])) not in _ws(src_page.read_text(encoding="utf-8")):
                errors.append(f"{where}: quote no longer in {src} (claim changed? update the row): {row['quote']!r}")
            if page_anchor:
                if src in covered and src != README.as_posix():
                    covered[src].setdefault(str(page_anchor), []).append((where, row.get("table_rows")))
                else:
                    errors.append(f"{where}: 'anchor' is only for rows whose source is a claim page "
                                  f"(SSOT.md or a page under docs/guides/); source is {src!r}")
        elif page_anchor:
            errors.append(f"{where}: rows with an 'anchor' need a verbatim 'quote' from their source page")
        if row.get("table_rows") is not None and not (anchor or page_anchor):
            errors.append(f"{where}: 'table_rows' is only for a row whose anchor is a whole table")
        exc = row.get("count_exception")
        if exc is not None:
            if not isinstance(exc, dict) or not exc.get("file") or not isinstance(exc.get("metrics"), dict):
                errors.append(f"{where}: count_exception needs 'file' and a 'metrics' mapping")
            elif row.get("status") == "PASS":
                errors.append(f"{where}: a row that carries a count_exception cannot be PASS")
    for rid in sorted(RECORD_PENDING - seen):
        errors.append(f"RECORD_PENDING in tools/claims.py lists '{rid}', which is no register row; remove it")
    sizes: dict[str, dict[str, list[int]]] = {page: {} for page in texts}
    for page, text in texts.items():
        tables = md_tables.tables(text)
        for t, name in zip(tables, _table_names(tables)):
            sizes[page].setdefault(name, []).append(len(t.rows))
    no_claim, problems = _no_claim(listed, sizes)
    errors += problems
    for page, text in texts.items():
        for name in sorted(no_claim[page] & covered[page].keys()):
            errors.append(f"{page}: table {name!r} has a register row and is listed under tables_without_claim; keep one")
        errors += _header_errors(page, text, no_claim[page])
        found = readme_anchors if page == README.as_posix() else table_anchors
        errors += _anchor_errors(page, found(text, no_claim[page] - covered[page].keys()), covered[page])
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
        "when a README claim or a table in README.md, SSOT.md or `docs/guides/` has no row (tables that make no claim are",
        "listed with the reason under `tables_without_claim` in the source),",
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
        rep = r.get("repeat")
        if isinstance(rep, dict) and "cannot" in rep:
            ev.append(_ws(f"*Not repeated in CI: {rep['cannot']} Needed: {rep['needs']}*"))
        elif isinstance(rep, dict):
            done = "not passed on GitHub yet" if rep["passed"] == "not yet" else f"[passed]({rep['passed']})"
            covers = f"; covers: {rep['covers']}" if rep.get("covers") else ""
            ev.append(_ws(f"*Repeat job `{rep['job']}`, {rep['every']}, on {rep['machine']}: {done}{covers}*"))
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
        listed = load_no_claim(root)
    except (OSError, ValueError, yaml.YAMLError) as e:
        print(f"[FAIL] cannot read {REGISTER}: {e}")
        return 1
    errors = validate(root, rows, areas, listed)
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
        print(f"[OK] {len(rows)} claims valid, every README claim and every table has a row or a reason, "
              f"{RENDERED.as_posix()} is current")
        return 0
    target.write_text(text, encoding="utf-8", newline="\n")
    print(f"[OK] wrote {RENDERED.as_posix()} ({len(rows)} claims)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
