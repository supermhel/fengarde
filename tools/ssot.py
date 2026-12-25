"""SSOT.md split (issue #246): check SSOT.md and the append-only status log, print the log index.

    python tools/ssot.py                  # = --check
    python tools/ssot.py --check          # hard checks (exit 1), the size limits included
    python tools/ssot.py --write          # set the State and Claims cells of section 1 from docs/claims.yml
    python tools/ssot.py --print          # the log index (by area, then newest first: date, PR number) to stdout
    python tools/ssot.py --report         # measurements: size, long lines, sections, legacy section 1, doc lint
    python tools/ssot.py --base REF [--head REF]   # append-only guard: no entry at merge-base(REF, head) changed
    python tools/ssot.py --no-loss OLD    # every non-blank line of OLD survives in SSOT.md or a log body

Hard checks (exit 1):
  - SSOT.md has a "## 1." heading and the section 2 heading is exactly SECTION2 (code comments point at it);
  - docs/status/log/README.md exists;
  - every log entry is named YYYY-MM-DD-<slug>.md, has YAML front matter with only known keys, the required
    date/area/prs, a date equal to its name, known area slugs (docs/claims.yml `areas:`), claim ids that exist,
    a `supersedes` that names another existing entry (no cycles, no entry superseded twice) and a non-empty body;
    body lines stay within LOG_WRAP characters unless the entry is `migrated: true` or the line is a table row,
    inside a code fence or carries a URL;
  - once section 1 uses the new table (header NEW_HEADER): one row per area, every area present, the state
    sentence within STATE_CAP characters, claim ids known and of that row's area, and no "not merged" or
    "branch `wp/" (a row describes main);
  - the State cell is exactly the `state` texts of that area's register rows, each followed by its claim id and by
    where it is proven, or by its status when that is not PASS; the Claims cell lists the area's other rows. A fact
    typed into SSOT.md, a clause without a row or a status that changed is a difference (--write renders both);
  - a `state` says no more than its row's `claim`: each of its words and numbers is in the claim (or its quote), each
    limiting word of the claim (QUALIFIERS) is kept, and a row that is not PASS uses no word of proof (STRONG);
  - section 2 names no claim id with another status than the register has;
  - section 3: every trust level starts with a word of TRUST. One that says "current" names the check that fails when
    the document drifts ("`tools/x.py` fails when it drifts": the script runs in run_all_tests.sh and names the
    document), or its last review ("reviewed 2026-12-25 at [`311db01e`](.../commit/<full sha>)", for one file of a
    folder with "`that-file.md` " before it). A reviewed document that changed by more than DRIFT_LIMIT since that
    commit, or did not exist then, fails. A shallow clone fetches the commit; without git only the form is checked.
Not checked: whether a claim is true (its evidence is for that); that the words of a state, all of them the claim's
own, were put together with the same meaning; a reviewed document whose text stayed while the code changed.

  - the size limits of SSOT.md (owner, 2026-12-25; report-only before, CAPS_ENFORCED): 30 KB for the file (SIZE_CAP),
    LINE_CAP characters per line, TABLE_ROW_CAP per table row, and no legacy section 1 row that says "not merged".
    The failure names the lines and says what to do. The way out is to move text to docs/status/log/, not to raise
    a limit: the numbers are the owner's.

The index is not committed: --print (and, from M2, the site
build) renders it. Only dependency: pyyaml.
"""
from __future__ import annotations

import argparse
import datetime
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import claims as claims_mod  # noqa: E402

SSOT = Path("SSOT.md")
REGISTER = claims_mod.REGISTER.as_posix()
LOG_DIR = "docs/status/log"
LOG_README = f"{LOG_DIR}/README.md"
SECTION1_PREFIX = "## 1."
SECTION2 = "## 2. What's proven vs. what's still a claim"

SIZE_CAP = 30720        # bytes (owner, #246 Q2)
LINE_CAP = 600          # characters per line outside table rows (owner, #246 Q2)
TABLE_ROW_CAP = 800     # characters per table row; set from the M1 report (owner, #246 Q2)
STATE_CAP = 300         # characters per section 1 state sentence (owner, #246 Q2)
LOG_WRAP = 120          # characters per log body line (tables, code, URLs and migrated entries exempt)
CAPS_ENFORCED = True    # owner, 2026-12-25 (#246 M4): a pull request that breaks a limit is stopped

# Words added plus words removed since the review, as a share of the words the document had then. New line breaks and
# moved text do not count, a replaced word counts twice. Measured 2026-12-25 on the 62 reviewed documents over the week
# before: the 11 that were rewritten or doubled changed by 41 % to 268 %, all others by 22 % or less. 30 % lies in that
# gap: a rewrite needs a new review, a correction does not.
DRIFT_LIMIT = 0.30
TRUST = ("current", "mostly current", "dated", "historical", "ignore")
TRUST_HEADER = "| File | Purpose | Trust level |"
DRIFT_CHECK_RE = re.compile(r"`((?:[\w.-]+/)+[\w.-]+\.py)[^`]*` fails when it drifts")
REVIEW_RE = re.compile(r"(?:`([\w./-]+)` )?\breviewed (\d{4}-\d{2}-\d{2}) at \[`([0-9a-f]{7,40})`\]\(\S*?/commit/([0-9a-f]{40})\)")
NEW_HEADER = "| Area | State | Claims | Newest log entry | History |"
ENTRY_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})-([a-z0-9][a-z0-9-]*)\.md$")
FRONT_KEYS = ("date", "area", "prs", "claims", "supersedes", "migrated")
FRONT_REQUIRED = ("date", "area", "prs")
NOT_MERGED = re.compile(r"not merged", re.IGNORECASE)
FORBIDDEN_IN_ROW = (NOT_MERGED, re.compile(r"branch `wp/"))
STEM = 5                # two words are the same when their first STEM letters are ("reads" / "read" / "reader" are not told apart)
FILLER = frozenset("a an the and or of to in on at is are be by for from with as it its that this which into".split())
# A claim that carries one of these is limited by it, so its state has to carry it too.
QUALIFIERS = frozenset("not no never only except unless but without yet synthetic laptop planned deferred optional opt-in draft "
                       "drafts advisory laptop-scale".split())
STRONG = re.compile(r"(?<!not )\b(prove[ns]?|verified|guarantee[ds]?|always|passes|enforced)\b", re.IGNORECASE)
WORD_RE = re.compile(r"[a-z0-9]+(?:[.,:_-][a-z0-9]+)*", re.IGNORECASE)
PROOF = {"gate": "gate", "live-ci": "CI", "manual": "recorded run", "none": "no run"}
STATUS_AFTER_RE = re.compile(r"`([a-z0-9][a-z0-9-]*)`(?:\s+\(?|\s*\()(" + "|".join(claims_mod.STATUSES) + r")\b")
TICK_RE = re.compile(r"`([a-z0-9][a-z0-9-]*)`")
SEP_RE = re.compile(r"^\|\s*:?-{3,}")
NUM_HEAD_RE = re.compile(r"^##\s+(\d+)\.")


# ----------------------------------------------------------------- helpers
def _ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def sections(text: str) -> list[tuple[str, int, list[str]]]:
    """[(heading, or '' for the preamble; its line number; the lines under it)], split on '## ' headings."""
    out: list[tuple[str, int, list[str]]] = [("", 1, [])]
    for i, line in enumerate(text.splitlines(), start=1):
        if line.startswith("## "):
            out.append((line, i, []))
        else:
            out[-1][2].append(line)
    return out


def section1(text: str) -> tuple[int, list[str]] | None:
    for head, start, lines in sections(text):
        if head.startswith(SECTION1_PREFIX):
            return start, lines
    return None


def _as_list(v) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def register(root: Path) -> tuple[list[dict], dict[str, str]]:
    """(areas, {claim id: area slug}) from docs/claims.yml."""
    areas = claims_mod.load_areas(root)
    return areas, {str(r.get("id")): str(r.get("area")) for r in claims_mod.load(root) if isinstance(r, dict)}


# ---------------------------------------------------------------- log
def split_front(text: str) -> tuple[dict | None, str, str]:
    """(front matter, body, problem). Front matter is the YAML between a first '---' line and the next one."""
    text = text.replace("\r\n", "\n")
    if not text.startswith("---\n"):
        return None, text, "no front matter (the file must start with a '---' line)"
    end = text.find("\n---\n", 3)
    if end < 0:
        return None, text, "front matter is not closed by a '---' line"
    try:
        front = yaml.safe_load(text[4:end]) or {}
    except yaml.YAMLError as e:
        return None, text, f"front matter is not YAML: {e}"
    if not isinstance(front, dict):
        return None, text, "front matter must be a mapping"
    return front, text[end + 5:], ""


def entries(root: Path) -> list[Path]:
    d = root / LOG_DIR
    return sorted(p for p in d.glob("*.md") if p.name != "README.md") if d.is_dir() else []


def _wrap_problems(rel: str, body: str) -> list[str]:
    out, fence = [], False
    for i, line in enumerate(body.split("\n"), start=1):
        if line.lstrip().startswith("```"):
            fence = not fence
            continue
        if fence or line.lstrip().startswith("|") or "://" in line:
            continue
        if len(line) > LOG_WRAP:
            out.append(f"{rel}: body line {i} has {len(line)} characters (wrap at {LOG_WRAP}; tables, code, "
                       "URLs and migrated entries are exempt)")
    return out


def load_log(root: Path) -> tuple[list[dict], list[str]]:
    """(entries [{name, date, area, prs, claims, supersedes, migrated, title, body}], problems)."""
    areas, claim_area = register(root)
    slugs = {a["slug"] for a in areas}
    out, problems = [], []
    for p in entries(root):
        rel = f"{LOG_DIR}/{p.name}"
        m = ENTRY_RE.match(p.name)
        if not m:
            problems.append(f"{rel}: name must be YYYY-MM-DD-<lowercase-slug>.md")
            continue
        front, body, why = split_front(p.read_text(encoding="utf-8"))
        if front is None:
            problems.append(f"{rel}: {why}")
            continue
        for k in sorted(set(front) - set(FRONT_KEYS)):
            problems.append(f"{rel}: unknown front matter key '{k}' (allowed: {', '.join(FRONT_KEYS)})")
        for k in FRONT_REQUIRED:
            if k not in front or front[k] in (None, ""):
                problems.append(f"{rel}: front matter needs '{k}'")
        date = str(front.get("date", ""))
        if date and date != m.group(1):
            problems.append(f"{rel}: date {date} differs from the date in the file name ({m.group(1)})")
        raw_area = front.get("area")
        if "area" in front and (not isinstance(raw_area, list) or not raw_area):
            problems.append(f"{rel}: area must be a non-empty list of slugs, e.g. [governance]")
        area = [str(a) for a in _as_list(raw_area)]
        for a in area:
            if a not in slugs:
                problems.append(f"{rel}: unknown area '{a}' (docs/claims.yml areas)")
        prs = _as_list(front.get("prs"))
        if any(not isinstance(n, int) or isinstance(n, bool) or n <= 0 for n in prs):
            problems.append(f"{rel}: prs must be a list of PR numbers")
        cl = [str(c) for c in _as_list(front.get("claims"))]
        for c in cl:
            if c not in claim_area:
                problems.append(f"{rel}: unknown claim id '{c}' (docs/claims.yml)")
        raw_sup = front.get("supersedes")
        sup = str(raw_sup).removesuffix(".md") if raw_sup else ""
        if "migrated" in front and not isinstance(front["migrated"], bool):
            problems.append(f"{rel}: migrated must be true or false")
        migrated = front.get("migrated") is True
        if not body.strip():
            problems.append(f"{rel}: empty body")
        if not migrated:
            problems += _wrap_problems(rel, body)
        title = next((ln.lstrip("# ").strip() for ln in body.split("\n") if ln.strip()), p.stem)
        out.append({"name": p.stem, "date": m.group(1), "area": area, "prs": prs, "claims": cl,
                    "supersedes": sup, "migrated": migrated, "title": title, "body": body})
    problems += _supersede_problems(out)
    return out, problems


def _supersede_problems(log: list[dict]) -> list[str]:
    names = {e["name"] for e in log}
    out: list[str] = []
    by_target: dict[str, str] = {}
    for e in log:
        s = e["supersedes"]
        if not s:
            continue
        rel = f"{LOG_DIR}/{e['name']}.md"
        if s == e["name"]:
            out.append(f"{rel}: supersedes itself")
        elif s not in names:
            out.append(f"{rel}: supersedes '{s}', which is not an entry")
        elif s in by_target:
            out.append(f"{rel}: '{s}' is already superseded by '{by_target[s]}'")
        else:
            by_target[s] = e["name"]
    nxt = {e["name"]: e["supersedes"] for e in log if e["supersedes"] in names and e["supersedes"] != e["name"]}
    looped: set[str] = set()
    for start in sorted(nxt):
        seen, cur = [], start
        while cur in nxt and cur not in seen:
            seen.append(cur)
            cur = nxt[cur]
        if cur in seen and cur not in looped:
            cycle = seen[seen.index(cur):]
            looped.update(cycle)
            out.append(f"{LOG_DIR}: supersedes chain loops: {' -> '.join(cycle + [cur])}")
    return out


# ------------------------------------------------------- section 1 cells from the register
def _words(text: str) -> list[str]:
    return [w.lower() for w in WORD_RE.findall(text)]


def state_problems(row: dict) -> list[str]:
    """Why a register row's `state` says more than its `claim` (see the module docstring)."""
    rid, state = row.get("id"), _ws(str(row.get("state") or ""))
    if not state:
        return []
    out = []
    if state[-1] in ".;:," or state.count("`") % 2:
        out.append(f"{REGISTER}: state of '{rid}' ends with punctuation or has an open code span: {state!r}")
    claim = str(row.get("claim", ""))
    source = {w[:STEM] if w.isalpha() else w for w in _words(f"{claim} {row.get('quote') or ''}")}
    new = [w for w in _words(state) if w not in FILLER and w != "only" and (w[:STEM] if w.isalpha() else w) not in source]
    if new:
        out.append(f"{REGISTER}: state of '{rid}' says {', '.join(map(repr, new))}, which its claim does not")
    same = {"no": "not", "drafts": "draft"}
    limits = [{same.get(w, w) for w in _words(t)} for t in (claim, state)]
    dropped = sorted(QUALIFIERS & limits[0] - limits[1])
    if dropped:
        out.append(f"{REGISTER}: state of '{rid}' drops {', '.join(map(repr, dropped))} from its claim, so it says more")
    strong = STRONG.search(state)
    if row.get("status") != "PASS" and strong:
        out.append(f"{REGISTER}: state of '{rid}' says {strong[0]!r}, but its status is {row.get('status')}")
    return out


def section1_cells(rows: list[dict], area: str) -> tuple[str, str, str]:
    """(State cell, Claims cell, the state sentences without the ids) of an area, from its register rows."""
    mine = [r for r in rows if isinstance(r, dict) and r.get("area") == area]
    stated = [r for r in mine if r.get("state")]
    cells = []
    for r in stated:
        proof = PROOF.get(str(r.get("runs_in")), "?") if r.get("status") == "PASS" else r.get("status")
        cells.append(f"{_ws(str(r['state']))} (`{r['id']}`: {proof}).")
    rest = ", ".join(f"`{r['id']}`" for r in mine if not r.get("state")) or "none"
    return " ".join(cells).replace("|", "\\|"), rest, " ".join(f"{_ws(str(r['state']))}." for r in stated)


def write_section1(root: Path) -> int:
    """Set the State and Claims cells of every section 1 row from the register; the number of rows changed."""
    rows, p = claims_mod.load(root), root / SSOT
    slugs = {a["slug"] for a in claims_mod.load_areas(root)}
    lines, inside, changed = p.read_text(encoding="utf-8").split("\n"), False, 0
    for i, line in enumerate(lines):
        inside = line.strip() == NEW_HEADER or (inside and line.startswith("|"))
        cells = _cells(line) if inside else []
        area = TICK_RE.findall(cells[0]) if len(cells) == 5 else []
        if len(area) == 1 and area[0] in slugs:
            cells[1:3] = section1_cells(rows, area[0])[:2]
            new = "| " + " | ".join(cells) + " |"
            changed += new != line
            lines[i] = new
    p.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return changed


def status_problems(root: Path, text: str) -> list[str]:
    """Section 2 names claims with their status; each must be the register's."""
    status = {str(r.get("id")): r.get("status") for r in claims_mod.load(root) if isinstance(r, dict)}
    out = []
    for head, start, lines in sections(text):
        if not head.startswith("## 2."):
            continue
        for off, line in enumerate(lines, start=1):
            stated = dict(STATUS_AFTER_RE.findall(line))
            for cid in TICK_RE.findall(line):
                if cid not in status:
                    continue
                if cid not in stated:
                    out.append(f"{SSOT}:{start + off}: write the status of `{cid}` right after it: `{cid}` ({status[cid]})")
                elif stated[cid] != status[cid]:
                    out.append(f"{SSOT}:{start + off}: `{cid}` is {status[cid]} in {REGISTER}, not {stated[cid]}")
    return out


# ---------------------------------------------------------------- SSOT.md
def check_ssot(root: Path) -> list[str]:
    p = root / SSOT
    if not p.exists():
        return [f"{SSOT} does not exist"]
    text = p.read_text(encoding="utf-8")
    lines = text.splitlines()
    problems = []
    if not any(ln.startswith(SECTION1_PREFIX) for ln in lines):
        problems.append(f"{SSOT}: no '{SECTION1_PREFIX}' heading (the doc lint and its readers key on the number)")
    if SECTION2 not in lines:
        problems.append(f"{SSOT}: the section 2 heading must stay exactly '{SECTION2}' (code comments point at it)")
    if not (root / LOG_README).exists():
        problems.append(f"{LOG_README} does not exist")
    return problems + check_new_section1(root, text) + status_problems(root, text) + trust_problems(root, text)


def check_new_section1(root: Path, text: str) -> list[str]:
    """Validate section 1 once it uses NEW_HEADER (M2 writes it); the legacy table is report-only."""
    s1 = section1(text)
    if not s1 or not any(ln.strip() == NEW_HEADER for ln in s1[1]):
        return []
    start, lines = s1
    areas, claim_area = register(root)
    rows = claims_mod.load(root)
    slugs = [a["slug"] for a in areas]
    problems: list[str] = [p for r in rows if isinstance(r, dict) for p in state_problems(r)]
    seen: list[str] = []
    in_table = False
    for off, line in enumerate(lines, start=1):
        n = start + off
        if line.strip() == NEW_HEADER:
            in_table = True
            continue
        if not in_table or SEP_RE.match(line):
            continue
        if not line.startswith("|"):
            in_table = in_table and not line.strip()
            continue
        cells = _cells(line)
        where = f"{SSOT}:{n}"
        if len(cells) != 5:
            problems.append(f"{where}: a section 1 row has 5 cells (Area | State | Claims | Newest log entry | History)")
            continue
        area = TICK_RE.findall(cells[0])
        if len(area) != 1 or area[0] not in slugs:
            problems.append(f"{where}: the Area cell names one known slug in backticks, got {cells[0]!r}")
            continue
        a = area[0]
        if a in seen:
            problems.append(f"{where}: area '{a}' has a second row")
        seen.append(a)
        state, rest, bare = section1_cells(rows, a)
        if len(bare) > STATE_CAP:
            problems.append(f"{where}: the state of '{a}' has {len(bare)} characters without the ids (cap {STATE_CAP})")
        if not state:
            problems.append(f"{where}: no register row of '{a}' has a 'state', so nothing can be said here")
        if cells[1] != state:
            problems.append(f"{where}: the state of '{a}' is not what its claims say. A fact belongs in the 'state' of a "
                            f"register row; then run python tools/ssot.py --write. Expected: {state}")
        if cells[2] != rest:
            problems.append(f"{where}: the Claims cell of '{a}' must list the area's other rows: {rest}")
        for cid in TICK_RE.findall(cells[2]):
            if cid not in claim_area:
                problems.append(f"{where}: claim id '{cid}' is not in docs/claims.yml")
            elif claim_area[cid] != a:
                problems.append(f"{where}: claim '{cid}' belongs to area '{claim_area[cid]}', not '{a}'")
        for rx in FORBIDDEN_IN_ROW:
            if rx.search(line):
                problems.append(f"{where}: a section 1 row describes main; '{rx.pattern}' belongs in the PR, "
                                f"not in {SSOT}")
    problems += [f"{SSOT}: section 1 has no row for area '{a}'" for a in slugs if a not in seen]
    return problems


# ----------------------------------------------------------- section 3: trust levels
def _files_of(root: Path, cell: str) -> tuple[list[str], list[str]]:
    """(files, problems) named in backticks in a File cell: files, globs and folders (their *.md), as repo paths."""
    out, problems = [], []
    for name in re.findall(r"`([^`]+)`", cell):
        if name.endswith("/") and "*" not in name:
            hits = [p for p in (root / name).rglob("*.md")] or ([root / name] if (root / name).is_dir() else [])
        else:
            hits = list(root.glob(name))
        if not hits:
            problems.append(f"no file {name!r}")
        out += [p.relative_to(root).as_posix() for p in hits]
    return sorted(set(out)), problems


def _have_commit(root: Path, sha: str) -> bool:
    """Is the commit here? CI's gate job clones one commit only, so ask the remote for this one, three times."""
    def has() -> bool:
        return subprocess.run(["git", "cat-file", "-e", f"{sha}^{{commit}}"], cwd=root, capture_output=True).returncode == 0
    for wait in (0, 2, 5):
        if has():
            return True
        time.sleep(wait)
        subprocess.run(["git", "fetch", "--quiet", "--no-tags", "--depth=1", "origin", sha], cwd=root, capture_output=True)
    return has()


def drift(root: Path, sha: str, rel: str) -> float | None:
    """Changed words of `rel` between the commit and the working tree, as a share of its words then; None: no such file."""
    old = subprocess.run(["git", "show", f"{sha}:{rel}"], cwd=root, capture_output=True)
    if old.returncode:
        return None
    a, b = (Counter(t.decode("utf-8", "replace").split()) for t in (old.stdout, (root / rel).read_bytes()))
    return ((a - b) + (b - a)).total() / max(1, a.total())


def trust_problems(root: Path, text: str) -> list[str]:
    rows: list[tuple[int, list[str]]] = []
    inside = False
    for n, line in enumerate(text.splitlines(), start=1):
        inside = line.strip() == TRUST_HEADER or (inside and line.startswith("|"))
        if inside and line.strip() != TRUST_HEADER and not SEP_RE.match(line):
            rows.append((n, _cells(line)))
    if not rows:
        return [f"{SSOT}: section 3 has no table '{TRUST_HEADER}'"]
    problems: list[str] = []
    gate_file = root / "run_all_tests.sh"
    gate = [ln.split("#")[0] for ln in gate_file.read_text(encoding="utf-8").splitlines()] if gate_file.exists() else []
    single = {f for _, c in rows for f in re.findall(r"`([^`]+)`", c[0]) if not f.endswith("/") and "*" not in f}
    is_repo = (root / ".git").exists()
    for n, cells in rows:
        where = f"{SSOT}:{n}"
        if len(cells) != 3:
            problems.append(f"{where}: a section 3 row has 3 cells")
            continue
        trust = cells[2].replace("**", "")
        if not trust.lower().startswith(TRUST):
            problems.append(f"{where}: the trust level starts with one of {', '.join(TRUST)}, got {trust[:40]!r}")
        if not re.search(r"\bcurrent\b", trust, re.IGNORECASE):
            continue
        files, bad = _files_of(root, cells[0].split("(from ")[0])
        problems += [f"{where}: {b}" for b in bad]
        checks, reviews = DRIFT_CHECK_RE.findall(trust), REVIEW_RE.findall(trust)
        if not checks and not reviews:
            problems.append(f"{where}: says current, so it needs '`tools/x.py` fails when it drifts' or 'reviewed YYYY-MM-DD "
                            "at [`sha`](https://github.com/.../commit/<full sha>)'")
        for script in checks:
            names = [Path(f).name for f in files] if not cells[0].startswith("`") or len(files) == 1 else [cells[0].split("`")[1]]
            if not (root / script).is_file():
                problems.append(f"{where}: no file {script}")
            elif not any(script in ln and "fail=1" in ln for ln in gate):
                problems.append(f"{where}: {script} does not run in run_all_tests.sh, so nothing fails when the document drifts")
            elif not any(name in (root / script).read_text(encoding="utf-8") for name in names):
                problems.append(f"{where}: {script} does not name {' or '.join(names)}")
        if not reviews:
            continue
        base = [r for r in reviews if not r[0]]
        own = {name: r for r in reviews if (name := r[0])}
        if len(base) > 1:
            problems.append(f"{where}: two reviews for the same files")
        for _, date, short, sha in reviews:
            tomorrow = datetime.date.today() + datetime.timedelta(days=1)          # a reviewer east of the CI runner
            if not claims_mod._real_date(date) or datetime.date.fromisoformat(date) > tomorrow:
                problems.append(f"{where}: {date} is not a day a review can have")
            if not sha.startswith(short):
                problems.append(f"{where}: the link of {short} goes to commit {sha[:8]}")
        for name in own:
            if not any(f == name or f.endswith("/" + name) for f in files):
                problems.append(f"{where}: reviewed file {name} is not in this row")
        for f in files:
            if f in single and f"`{f}`" not in cells[0]:
                continue   # it has a row of its own
            mine = next((r for name, r in own.items() if f == name or f.endswith("/" + name)), base[0] if base else None)
            if mine is None:
                problems.append(f"{where}: {f} has no review")
            elif is_repo and not _have_commit(root, mine[3]):
                problems.append(f"{where}: commit {mine[2]} of the review is not in this clone and could not be fetched")
            elif is_repo:
                d = drift(root, mine[3], f)
                if d is None:
                    problems.append(f"{where}: {f} did not exist at {mine[2]}, so it was not reviewed there. Review it, then add "
                                    f"'`{Path(f).name}` reviewed <date> at <commit>' to the row")
                elif d > DRIFT_LIMIT:
                    problems.append(f"{where}: {f} changed by {d:.0%} since its review at {mine[2]} (limit {DRIFT_LIMIT:.0%}). "
                                    "Read it against the code again, then set the date and commit")
    return problems


def cap_findings(text: str) -> dict:
    lines = text.splitlines()
    s1 = section1(text)
    legacy: list[int] = []
    if s1 and not any(ln.strip() == NEW_HEADER for ln in s1[1]):
        legacy = [s1[0] + i for i, ln in enumerate(s1[1], start=1) if ln.startswith("|") and NOT_MERGED.search(ln)]
    return {"bytes": len(text.encode("utf-8")), "lines": len(lines),
            "long_lines": [(i, len(ln)) for i, ln in enumerate(lines, start=1)
                           if not ln.startswith("|") and len(ln) > LINE_CAP],
            "long_rows": [(i, len(ln)) for i, ln in enumerate(lines, start=1)
                          if ln.startswith("|") and len(ln) > TABLE_ROW_CAP],
            "legacy_not_merged": legacy}


def cap_problems(f: dict) -> list[str]:
    """One sentence per broken limit: where, how much, and what to do."""
    def where(pairs: list) -> str:
        return ", ".join(f"line {i} has {n}" for i, n in pairs[:5]) + (f" and {len(pairs) - 5} more" if len(pairs) > 5 else "")

    move = f"move history and detail to a new file in {LOG_DIR}/ and link it"
    out = []
    if f["bytes"] > SIZE_CAP:
        out.append(f"{SSOT} is {f['bytes']} bytes (cap {SIZE_CAP}), {f['bytes'] - SIZE_CAP} too many: {move}")
    if f["long_lines"]:
        out.append(f"{len(f['long_lines'])} line(s) over {LINE_CAP} characters in {SSOT} ({where(f['long_lines'])}): "
                   f"wrap the line, or {move}")
    if f["long_rows"]:
        out.append(f"{len(f['long_rows'])} table row(s) over {TABLE_ROW_CAP} characters in {SSOT} "
                   f"({where(f['long_rows'])}): a row cannot be wrapped, so shorten it: {move}")
    if f["legacy_not_merged"]:
        out.append(f"{len(f['legacy_not_merged'])} legacy section 1 row(s) in {SSOT} say 'not merged' (line "
                   f"{', '.join(map(str, f['legacy_not_merged'][:5]))}): a row describes main, so say what is merged and "
                   "leave open work to its pull request")
    return out


# ---------------------------------------------------------------- index
def newest_first(log: list[dict]) -> list[dict]:
    """Entries newest first: by date, then (same day) by the highest PR number, then by name.

    Dates have day granularity; the PR number breaks a same-day tie as a proxy for merge order (PR numbers follow
    opening order, so a PR opened earlier can merge later), which the file name does not give. An entry with no PR
    sorts after a same-day entry that has one. Section 1's "Newest log entry" cell is the first entry of the area
    in this order.
    """
    def key(e: dict) -> tuple[str, int, str]:
        return e["date"], max((n for n in e["prs"] if isinstance(n, int)), default=0), e["name"]

    return sorted(log, key=key, reverse=True)


def render_index(root: Path) -> str:
    areas, _ = register(root)
    log, _ = load_log(root)
    superseded = {e["supersedes"]: e["name"] for e in log if e["supersedes"]}
    newest = newest_first(log)

    def row(e: dict) -> str:
        prs = ", ".join(f"#{n}" for n in e["prs"]) or "none"
        mark = f" (superseded by `{superseded[e['name']]}`)" if e["name"] in superseded else ""
        title = e["title"].replace("|", "\\|")
        return f"| {e['date']} | [{title}]({LOG_DIR}/{e['name']}.md){mark} | {prs} |"

    table = ["| Date | Entry | PRs |", "|---|---|---|"]
    out = ["# Status log index", "",
           f"<!-- GENERATED by tools/ssot.py --print from {LOG_DIR}/. Not committed. -->", "",
           f"{len(log)} entries, newest first. A superseded entry stays in place, marked.", "", "## By area", ""]
    for a in areas:
        mine = [e for e in newest if a["slug"] in e["area"]]
        out += [f"### {a['title']} (`{a['slug']}`)", ""]
        out += [*table, *(row(e) for e in mine), ""] if mine else ["No entries yet.", ""]
    out += ["## By date", ""]
    out += [*table, *(row(e) for e in newest), ""] if newest else ["No entries yet.", ""]
    return "\n".join(out)


# ---------------------------------------------------------------- guard
def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=root, check=True, capture_output=True,
                          encoding="utf-8", errors="replace").stdout


def guard(root: Path, base: str, head: str) -> list[str]:
    """Problems if the diff from merge-base(base, head) to head changes or removes a log entry. Raises on git errors.

    Same shape as tools/changelog.py's guard: compare against the merge base, so a branch that is behind main is
    not blamed for entries main added after it forked."""
    if not base or not head:
        raise ValueError("base and head commits are required")
    fork = _git(root, "merge-base", base, head).strip()
    fields = _git(root, "diff", "--name-status", "--no-renames", "-z", fork, head, "--", LOG_DIR).split("\0")
    out = []
    for status, path in zip(fields[::2], fields[1::2]):
        if not path or path == LOG_README or status == "A":
            continue
        verb = {"M": "changed", "D": "deleted", "T": "changed type"}.get(status[:1], f"status {status}")
        out.append(f"{path}: {verb}. The log is append-only: add a new entry with "
                   f"'supersedes: {Path(path).stem}' instead (see {LOG_README}).")
    return out


# ---------------------------------------------------------------- no-loss
def no_loss(root: Path, old_path: Path) -> list[str]:
    """Old non-blank lines, whitespace-normalised, missing from SSOT.md + every log body (normalised, joined).

    Normalising whitespace on both sides is what lets M2 re-wrap text without the proof failing; a migrated entry
    keeps its lines verbatim anyway (exempt from wrapping)."""
    log, _ = load_log(root)
    corpus = _ws((root / SSOT).read_text(encoding="utf-8") + "\n" + "\n".join(e["body"] for e in log))
    missing = []
    for i, line in enumerate(old_path.read_text(encoding="utf-8").splitlines(), start=1):
        w = _ws(line)
        if w and w not in corpus:
            missing.append(f"{old_path.name}:{i}: not found in {SSOT} or {LOG_DIR}: {w[:100]!r}")
    return missing


# ---------------------------------------------------------------- report
def report(root: Path) -> list[str]:
    text = (root / SSOT).read_text(encoding="utf-8")
    f = cap_findings(text)

    def longest(pairs: list) -> str:
        return f", longest {max(n for _, n in pairs)}" if pairs else ""

    out = [f"{SSOT}: {f['bytes']} bytes (cap {SIZE_CAP}), {f['lines']} lines",
           f"lines over {LINE_CAP} characters (table rows excluded): {len(f['long_lines'])}{longest(f['long_lines'])}",
           f"table rows over {TABLE_ROW_CAP} characters: {len(f['long_rows'])}{longest(f['long_rows'])}",
           "", "per section:"]
    for head, start, lines in sections(text):
        size = len("\n".join([head, *lines]).encode("utf-8"))
        out.append(f"  line {start:>4}  {size:>7} B  {(head or '(preamble)')[:70]}")
    s1 = section1(text)
    if s1:
        rows = [ln for ln in s1[1] if ln.startswith("|") and not SEP_RE.match(ln)]
        out += ["", f"legacy section 1: {len(rows)} table rows (header included), {len(f['legacy_not_merged'])} say "
                f"'not merged', longest {max((len(r) for r in rows), default=0)} characters"]
    areas, claim_area = register(root)
    out += ["", f"new-format section 1, worst-case row per area (state at the {STATE_CAP}-character cap, newest log "
            "entry '2026-12-31, PR #9999', a history link to the area index):"]
    worst = 0
    for a in areas:
        ids = sorted(c for c, ar in claim_area.items() if ar == a["slug"])
        cells = [f"{a['title']} (`{a['slug']}`)", "x" * STATE_CAP, ", ".join(f"`{c}`" for c in ids) or "none",
                 "2026-12-31, PR #9999", f"[log](docs/status/INDEX.md#{a['slug']})"]
        n = len("| " + " | ".join(cells) + " |")
        worst = max(worst, n)
        out.append(f"  {a['slug']:<18} {len(ids):>2} claims  {n:>4} characters")
    out += [f"  worst case {worst} characters; TABLE_ROW_CAP is {TABLE_ROW_CAP}", "", *lint_all_sections(root)]
    return out


def lint_all_sections(root: Path) -> list[str]:
    """The scorecard doc lint over every SSOT.md section (the gate scans 2 and 3 today), counted per section."""
    try:
        sys.path.insert(0, str(root / "eval"))
        import generate_scorecard as gs  # noqa: PLC0415
        import scorecard_registry as reg  # noqa: PLC0415
    except Exception as e:  # noqa: BLE001 - report-only: a failed import must not fail the report
        return [f"doc lint: not run ({type(e).__name__}: {e})"]
    text = (root / SSOT).read_text(encoding="utf-8")
    heads = {start: head for head, start, _ in sections(text)}
    numbered = tuple(sorted({m.group(1) for h in heads.values() if (m := NUM_HEAD_RE.match(h))}, key=int))
    saved = (reg.SSOT_SCANNED_SECTIONS, reg.DOC_LINT_FILES)
    try:
        reg.DOC_LINT_FILES = ("SSOT.md",)
        base = gs.lint_docs(root)
        reg.SSOT_SCANNED_SECTIONS = numbered
        every = gs.lint_docs(root)
    finally:
        reg.SSOT_SCANNED_SECTIONS, reg.DOC_LINT_FILES = saved
    per: dict[str, int] = {}
    starts = sorted(heads)
    for p in every:
        m = re.search(r"SSOT\.md:(\d+):", p)
        if m:
            start = max(s for s in starts if s <= int(m.group(1)))
            sec = NUM_HEAD_RE.match(heads[start])
            per[sec.group(1) if sec else "?"] = per.get(sec.group(1) if sec else "?", 0) + 1
    out = [f"doc lint on {SSOT}, sections {', '.join(saved[0])} (today's gate): {len(base)} finding(s)",
           f"doc lint on {SSOT}, every section ({', '.join(numbered)}): {len(every)} finding(s)"]
    return out + [f"  section {k}: {v}" for k, v in sorted(per.items())]


# ---------------------------------------------------------------- main
def check(root: Path) -> list[str]:
    _, log_problems = load_log(root)
    return check_ssot(root) + log_problems


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="hard checks (the default)")
    mode.add_argument("--write", action="store_true", help="set section 1's State and Claims cells from docs/claims.yml")
    mode.add_argument("--print", dest="print_index", action="store_true", help="print the log index")
    mode.add_argument("--report", action="store_true", help="print measurements (never fails)")
    mode.add_argument("--base", default="", help="append-only guard against merge-base(BASE, --head)")
    mode.add_argument("--no-loss", type=Path, metavar="OLD", help="check that every line of OLD still occurs")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--root", type=Path, default=root, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:  # migrated titles carry arrows; a Windows console's code page cannot print them
        reconfigure(encoding="utf-8")
    root = a.root
    try:
        if a.write:
            print(f"[OK] ssot: {write_section1(root)} section 1 row(s) rewritten")
            return 0
        if a.print_index:
            print(render_index(root))
            return 0
        if a.report:
            print("\n".join(report(root)))
            return 0
        if a.base or a.no_loss:
            problems = guard(root, a.base, a.head) if a.base else no_loss(root, a.no_loss)
            for p in problems:
                print(f"[FAIL] {p}")
            if not problems:
                print(f"[OK] ssot guard: no existing {LOG_DIR} entry changed or deleted" if a.base else
                      f"[OK] ssot no-loss: every non-blank line of {a.no_loss} is in {SSOT} or {LOG_DIR}")
            return 1 if problems else 0
        problems = check(root)
        caps = cap_problems(cap_findings((root / SSOT).read_text(encoding="utf-8"))) if (root / SSOT).exists() else []
        if CAPS_ENFORCED:
            problems += caps
        for p in problems:
            print(f"[FAIL] {p}")
        if caps and not CAPS_ENFORCED:
            print(f"[REPORT] caps not enforced (CAPS_ENFORCED is False): {'; '.join(caps)}")
        if not (root / ".git").exists():
            print("[NOTICE] not a git checkout: the change of each document since its review was not measured")
        if not problems:
            n = len(entries(root))
            print(f"[OK] ssot: {SSOT} headings stable, {n} log entr{'y' if n == 1 else 'ies'} valid")
        return 1 if problems else 0
    except (OSError, ValueError, yaml.YAMLError, subprocess.CalledProcessError) as exc:  # fail closed, with reason
        print(f"[FAIL] ssot: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
