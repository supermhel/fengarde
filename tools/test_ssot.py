"""Tests for tools/ssot.py (SSOT split, issue #246).

Each negative test plants one defect in a throwaway copy of the files ssot.py reads and asserts the check fails
for that reason; the guard tests build a small git repository. Zero infra; pyyaml and git only.

    python tools/test_ssot.py
"""
from __future__ import annotations

import atexit
import contextlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "eval"))
sys.path.append(str(ROOT / "eval" / "twin"))  # fingerprint (appended: nothing there may shadow tools/)

import yaml  # noqa: E402

import claims  # noqa: E402
import rule_cascade  # noqa: E402
import scorecard_registry as reg  # noqa: E402
import fingerprint  # noqa: E402  (eval/twin: the scorecard input stamp)
import ssot  # noqa: E402

COPY = ["SSOT.md", "docs/claims.yml", ssot.LOG_README]
SHA = "a" * 40
TRUST_STUB = f"{ssot.TRUST_HEADER}\n|---|---|---|\n| `SSOT.md` | Status | Historical |\n"


def make_tree() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="ssot-test-"))
    atexit.register(shutil.rmtree, tmp, True)
    for rel in COPY:
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tmp / rel)
    text = (tmp / "SSOT.md").read_text(encoding="utf-8")          # section 3 names files this tree does not have
    head, _, rest = text.partition(ssot.TRUST_HEADER + "\n")
    rest = re.sub(r"\A(?:\|[^\n]*\n)+", "", rest)
    (tmp / "SSOT.md").write_text(f"{head}{TRUST_STUB}{rest}", encoding="utf-8")
    return tmp


def run(root: Path, *args: str) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = ssot.main(list(args) + ["--root", str(root)])
    return code, buf.getvalue()


def entry(root: Path, name: str, front: str, body: str = "# A title\n\nShort body.\n") -> Path:
    p = root / ssot.LOG_DIR / name
    p.write_text(f"---\n{front.strip()}\n---\n{body}", encoding="utf-8", newline="\n")
    return p


GOOD = "date: 2026-12-04\narea: [governance]\nprs: [279]\nclaims: [why-honest]"


def fails_with(root: Path, needle: str, *args: str) -> None:
    code, out = run(root, *args)
    assert code == 1 and needle in out, f"expected failure containing {needle!r}, got {code}: {out}"


def passes(root: Path, *args: str) -> str:
    code, out = run(root, *args)
    assert code == 0, out
    return out


CASES: list = []


def case(fn):
    CASES.append(fn)
    return fn


# ------------------------------------------------------------- real repo + headings
@case
def real_repo_meets_every_cap():
    # The real SSOT.md meets every cap, with the caps enforced.
    assert ssot.CAPS_ENFORCED is True
    assert ssot.cap_problems(ssot.cap_findings((ROOT / "SSOT.md").read_text(encoding="utf-8"))) == []
    out = passes(ROOT, "--check")
    assert "[REPORT]" not in out, out


def append(root: Path, text: str) -> None:
    p = root / "SSOT.md"
    p.write_text(p.read_text(encoding="utf-8").rstrip("\n") + "\n\n" + text + "\n", encoding="utf-8", newline="\n")


@case
def file_cap_stops_the_check():
    t = make_tree()
    size = (t / "SSOT.md").stat().st_size
    append(t, "x\n" * ((ssot.SIZE_CAP - size - 2) // 2))
    while (t / "SSOT.md").stat().st_size < ssot.SIZE_CAP:
        with (t / "SSOT.md").open("a", encoding="utf-8", newline="\n") as fh:
            fh.write("\n")
    passes(t, "--check")  # exactly at the cap
    with (t / "SSOT.md").open("a", encoding="utf-8", newline="\n") as fh:
        fh.write("\n")
    fails_with(t, "bytes (cap 30720), 1 too many: move history and detail to a new file in docs/status/log/", "--check")


@case
def line_cap_stops_the_check():
    t = make_tree()
    append(t, "x" * ssot.LINE_CAP)
    passes(t, "--check")
    append(t, "x" * (ssot.LINE_CAP + 1))
    n = len((t / "SSOT.md").read_text(encoding="utf-8").splitlines())
    fails_with(t, f"1 line(s) over 600 characters in SSOT.md (line {n} has 601): wrap the line, or move", "--check")


@case
def table_row_cap_stops_the_check():
    t = make_tree()
    append(t, "|" + "x" * (ssot.TABLE_ROW_CAP - 1))
    passes(t, "--check")
    append(t, "|" + "x" * ssot.TABLE_ROW_CAP)
    n = len((t / "SSOT.md").read_text(encoding="utf-8").splitlines())
    fails_with(t, f"1 table row(s) over 800 characters in SSOT.md (line {n} has 801): a row cannot be wrapped, so "
                  "shorten it: move", "--check")


@case
def legacy_not_merged_row_stops_the_check():
    t = make_tree()
    (t / "SSOT.md").write_text(f"# x\n\n## 1. Current state\n\n| Item | State |\n|---|---|\n| a | Not merged yet |\n\n"
                               f"{ssot.SECTION2}\n\nmore\n", encoding="utf-8")
    fails_with(t, "1 legacy section 1 row(s) in SSOT.md say 'not merged' (line 7): a row describes main, so say", "--check")


@case
def small_ssot_has_no_cap_findings():
    t = make_tree()
    (t / "SSOT.md").write_text(f"# x\n\n## 1. Current state\n\ntext\n\n{ssot.SECTION2}\n\nmore\n\n{TRUST_STUB}", encoding="utf-8")
    out = passes(t)
    assert "[REPORT]" not in out, out


@case
def section2_heading_must_stay_verbatim():
    t = make_tree()
    p = t / "SSOT.md"
    p.write_text(p.read_text(encoding="utf-8").replace(ssot.SECTION2, "## 2. Proven vs claim"), encoding="utf-8")
    fails_with(t, "section 2 heading must stay exactly")


@case
def section1_number_must_stay():
    t = make_tree()
    p = t / "SSOT.md"
    p.write_text(p.read_text(encoding="utf-8").replace("\n## 1. ", "\n## Current: "), encoding="utf-8")
    fails_with(t, "no '## 1.' heading")


@case
def log_readme_required():
    t = make_tree()
    (t / ssot.LOG_README).unlink()
    fails_with(t, "README.md does not exist")


# ------------------------------------------------------------- log entries
@case
def good_entry_passes_and_is_indexed():
    t = make_tree()
    entry(t, "2026-12-04-claim-areas.md", GOOD, "# Claim areas land\n\nBody.\n")
    entry(t, "2026-12-01-older.md", "date: 2026-12-01\narea: [governance]\nprs: []")
    assert "2 log entries valid" in passes(t)
    out = passes(t, "--print")
    gov = out.split("### Governance, community, launch (`governance`)")[1].split("###")[0]
    assert gov.index("2026-12-04") < gov.index("2026-12-01"), gov
    assert "[Claim areas land](docs/status/log/2026-12-04-claim-areas.md)" in out and "| #279 |" in out, out
    assert "### Supply chain (`supply-chain`)\n\nNo entries yet." in out, out


@case
def same_day_entries_order_by_highest_pr():
    # Dates have day granularity: a same-day tie goes to the highest PR number (a proxy for merge order), not the file name.
    t = make_tree()
    entry(t, "2026-12-15-zz-earlier.md", "date: 2026-12-15\narea: [evidence]\nprs: [319]", "# Earlier PR\n\nBody.\n")
    entry(t, "2026-12-15-aa-later.md", "date: 2026-12-15\narea: [evidence]\nprs: [300, 329]", "# Later PR\n\nBody.\n")
    entry(t, "2026-12-15-mm-no-pr.md", "date: 2026-12-15\narea: [evidence]\nprs: []", "# No PR\n\nBody.\n")
    entry(t, "2026-12-14-older.md", "date: 2026-12-14\narea: [evidence]\nprs: [999]", "# Older day\n\nBody.\n")
    log, problems = ssot.load_log(t)
    assert not problems, problems
    order = [e["name"] for e in ssot.newest_first(log)]
    assert order == ["2026-12-15-aa-later", "2026-12-15-zz-earlier", "2026-12-15-mm-no-pr", "2026-12-14-older"], order
    out = passes(t, "--print")
    ev = out.split("(`evidence`)")[1].split("###")[0]
    assert ev.index("Later PR") < ev.index("Earlier PR") < ev.index("No PR") < ev.index("Older day"), ev


@case
def bad_name_fails():
    t = make_tree()
    entry(t, "claim-areas.md", GOOD)
    fails_with(t, "name must be YYYY-MM-DD-<lowercase-slug>.md")


@case
def missing_front_matter_fails():
    t = make_tree()
    (t / ssot.LOG_DIR / "2026-12-04-x.md").write_text("# no front matter\n", encoding="utf-8")
    fails_with(t, "no front matter")


@case
def unclosed_front_matter_fails():
    t = make_tree()
    (t / ssot.LOG_DIR / "2026-12-04-x.md").write_text("---\ndate: 2026-12-04\n# body\n", encoding="utf-8")
    fails_with(t, "not closed")


@case
def unknown_key_fails():
    t = make_tree()
    entry(t, "2026-12-04-x.md", GOOD + "\nauthor: me")
    fails_with(t, "unknown front matter key 'author'")


@case
def missing_required_key_fails():
    t = make_tree()
    entry(t, "2026-12-04-x.md", "date: 2026-12-04\narea: [governance]")
    fails_with(t, "front matter needs 'prs'")


@case
def area_must_be_a_non_empty_list():
    for bad in ("area: []", "area: governance"):
        t = make_tree()
        entry(t, "2026-12-04-x.md", GOOD.replace("area: [governance]", bad))
        fails_with(t, "area must be a non-empty list")


@case
def date_must_match_name():
    t = make_tree()
    entry(t, "2026-12-05-x.md", GOOD)
    fails_with(t, "differs from the date in the file name")


@case
def unknown_area_fails():
    t = make_tree()
    entry(t, "2026-12-04-x.md", GOOD.replace("governance", "kafka"))
    fails_with(t, "unknown area 'kafka'")


@case
def unknown_claim_fails():
    t = make_tree()
    entry(t, "2026-12-04-x.md", GOOD.replace("why-honest", "no-such-claim"))
    fails_with(t, "unknown claim id 'no-such-claim'")


@case
def bad_prs_fail():
    t = make_tree()
    entry(t, "2026-12-04-x.md", GOOD.replace("[279]", "[pr-279]"))
    fails_with(t, "prs must be a list of PR numbers")


@case
def empty_body_fails():
    t = make_tree()
    entry(t, "2026-12-04-x.md", GOOD, "\n")
    fails_with(t, "empty body")


@case
def long_line_fails_unless_exempt():
    t = make_tree()
    long = "word " * 30
    entry(t, "2026-12-04-x.md", GOOD, f"# t\n\n{long}\n")
    fails_with(t, "has 150 characters (wrap at 120")
    entry(t, "2026-12-04-x.md", GOOD, f"# t\n\n| {long} |\n\n```\n{long}\n```\n\nsee https://example.org/{long}\n")
    passes(t)
    entry(t, "2026-12-04-x.md", GOOD + "\nmigrated: true", f"# t\n\n{long}\n")
    passes(t)


@case
def migrated_must_be_boolean():
    t = make_tree()
    entry(t, "2026-12-04-x.md", GOOD + "\nmigrated: yes-ish")
    fails_with(t, "migrated must be true or false")


# ------------------------------------------------------------- supersedes
@case
def supersedes_marks_the_old_entry():
    t = make_tree()
    entry(t, "2026-12-01-old.md", GOOD.replace("12-04", "12-01"))
    entry(t, "2026-12-04-fix.md", GOOD + "\nsupersedes: 2026-12-01-old")
    passes(t)
    assert "(superseded by `2026-12-04-fix`)" in passes(t, "--print")


@case
def supersedes_unknown_fails():
    t = make_tree()
    entry(t, "2026-12-04-fix.md", GOOD + "\nsupersedes: 2026-11-01-ghost.md")
    fails_with(t, "supersedes '2026-11-01-ghost', which is not an entry")


@case
def supersedes_self_fails():
    t = make_tree()
    entry(t, "2026-12-04-fix.md", GOOD + "\nsupersedes: 2026-12-04-fix")
    fails_with(t, "supersedes itself")


@case
def superseded_twice_fails():
    t = make_tree()
    entry(t, "2026-12-01-old.md", GOOD.replace("12-04", "12-01"))
    entry(t, "2026-12-04-a.md", GOOD + "\nsupersedes: 2026-12-01-old")
    entry(t, "2026-12-04-b.md", GOOD + "\nsupersedes: 2026-12-01-old")
    fails_with(t, "is already superseded by")


@case
def supersedes_loop_fails():
    t = make_tree()
    entry(t, "2026-12-04-a.md", GOOD + "\nsupersedes: 2026-12-04-b")
    entry(t, "2026-12-04-b.md", GOOD + "\nsupersedes: 2026-12-04-a")
    fails_with(t, "supersedes chain loops")


# ------------------------------------------------------------- new-format section 1
def new_ssot(root: Path, mutate=None) -> None:
    areas = claims.load_areas(root)
    rows = {a["slug"]: [f"{a['title']} (`{a['slug']}`)", *ssot.section1_cells(claims.load(root), a["slug"])[:2],
                        "2026-12-04, PR #1", "[log](docs/status/INDEX.md)"] for a in areas}
    if mutate:
        mutate(rows)
    table = "\n".join("| " + " | ".join(c) + " |" for c in rows.values())
    text = (f"# FENGARDE\n\nPreamble.\n\n## 1. Current state\n\n{ssot.NEW_HEADER}\n|---|---|---|---|---|\n"
            f"{table}\n\n{ssot.SECTION2}\n\nDefinitions.\n\n## 3. Docs\n\n{TRUST_STUB}")
    (root / "SSOT.md").write_text(text, encoding="utf-8")


@case
def new_section1_passes():
    t = make_tree()
    new_ssot(t)
    out = passes(t)
    assert "[REPORT]" not in out, out


@case
def new_section1_missing_area_fails():
    t = make_tree()
    new_ssot(t, lambda rows: rows.pop("ha"))
    fails_with(t, "section 1 has no row for area 'ha'")


@case
def new_section1_not_merged_fails():
    t = make_tree()
    new_ssot(t, lambda rows: rows["ha"].__setitem__(1, "Sentinel failover, not merged yet."))
    fails_with(t, "a section 1 row describes main; 'not merged'")


@case
def new_section1_branch_fails():
    t = make_tree()
    new_ssot(t, lambda rows: rows["ha"].__setitem__(1, "On branch `wp/ha-v2`."))
    fails_with(t, "branch `wp/")


@case
def new_section1_long_state_fails():
    t = make_tree()
    set_field(t, "cap-ha", "claim", "x" * 301)
    set_field(t, "cap-ha", "state", "x" * 301)
    new_ssot(t)
    fails_with(t, "characters without the ids (cap 300)")


@case
def new_section1_claim_of_other_area_fails():
    t = make_tree()
    new_ssot(t, lambda rows: rows["ha"].__setitem__(2, "`cap-ha`, `why-honest`"))
    fails_with(t, "claim 'why-honest' belongs to area 'governance', not 'ha'")


@case
def new_section1_unknown_claim_fails():
    t = make_tree()
    new_ssot(t, lambda rows: rows["ha"].__setitem__(2, "`cap-ha-v9`"))
    fails_with(t, "claim id 'cap-ha-v9' is not in docs/claims.yml")


def set_field(root: Path, rid: str, key: str, value: str | None) -> None:
    """Set (or, with None, remove) one field of a register row in the throwaway tree."""
    p = root / "docs/claims.yml"
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    row = next(r for r in data["claims"] if r["id"] == rid)
    row.pop(key, None)
    if value is not None:
        row[key] = value
    p.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")


@case
def state_typed_into_ssot_fails():
    # Each edit is a fact, a stronger word or a lost limit in SSOT.md that no register row says.
    base = make_tree()
    set_field(base, "perf-live", "status", "INSUFFICIENT")   # whatever its status is today
    new_ssot(base)
    good = (base / "SSOT.md").read_text(encoding="utf-8")
    for old, new in (("Sentinel promotion under 8 s", "Sentinel promotion under 2 s"),
                     ("(`cap-ha`: CI).", "(`cap-ha`: CI). Every service resumes."),
                     ("(`cap-ha`: CI).", "(`cap-ha`: gate)."), ("(`perf-live`: INSUFFICIENT)", "(`perf-live`: gate)"),
                     ("(`perf-live`: INSUFFICIENT)", "(`perf-live`)"), ("quality not proven", "quality proven"),
                     ("Kafka is not implemented (`notdone-kafka`: gate). ", "Kafka is implemented. ")):
        assert good.count(old) == 1, old
        (base / "SSOT.md").write_text(good.replace(old, new), encoding="utf-8")
        fails_with(base, "is not what its claims say")


@case
def state_says_no_more_than_its_claim():
    for rid, state, needle in (
            ("cap-ha", "HA profile: Sentinel promotion under 2 s, no acked message lost", "says '2'"),
            ("cap-ha", "HA profile with automatic failback, no acked message lost", "says 'automatic', 'failback'"),
            ("why-ocsf", "Every source normalizes to one schema; the events name OCSF 1.10.0", "drops 'but', 'not', 'yet'"),
            ("reconstructed-synthetic", "Reconstructed process links pass without Sysmon and are never causal", "drops 'synthetic'"),
            ("try-one-minute", "`fengarde-demo`: raw lines to an incident, no Docker", "drops 'draft', 'synthetic'"),
            ("cap-ha", "HA profile, no acked message lost.", "ends with punctuation"),
            ("perf-live", "Live stack verified at 100 events/s, synthetic mix, without its memory lock, not SIEM-scale",
             "says 'verified'")):
        t = make_tree()
        set_field(t, rid, "state", state)
        new_ssot(t)
        fails_with(t, f"state of '{rid}' {needle}")
    t = make_tree()                                          # a word of proof is wrong even when the claim has it
    set_field(t, "perf-live", "status", "INSUFFICIENT")
    set_field(t, "perf-live", "claim", "Live stack verified at 100 events/s.")
    set_field(t, "perf-live", "state", "Live stack verified at 100 events/s")
    new_ssot(t)
    fails_with(t, "says 'verified', but its status is INSUFFICIENT")


@case
def status_change_in_the_register_turns_ssot_red():
    t = make_tree()
    new_ssot(t)
    set_field(t, "cap-ha", "status", "FAIL")
    fails_with(t, "(`cap-ha`: FAIL).")
    passes(t, "--write")
    passes(t)
    assert "(`cap-ha`: FAIL)" in (t / "SSOT.md").read_text(encoding="utf-8")


@case
def area_without_a_state_and_a_claim_missing_from_its_cell_fail():
    t = make_tree()
    set_field(t, "cap-ha", "state", None)
    new_ssot(t)
    fails_with(t, "no register row of 'ha' has a 'state'")
    t = make_tree()
    new_ssot(t, lambda rows: rows["demo"].__setitem__(2, "none"))
    fails_with(t, "the Claims cell of 'demo' must list the area's other rows: `testing-paths`")


@case
def section2_status_must_be_the_registers():
    for line, needle in (("- `perf-live` (PASS)", "`perf-live` is INSUFFICIENT in docs/claims.yml, not PASS"),
                         ("- `perf-live` is fine.", "write the status of `perf-live` right after it")):
        t = make_tree()
        set_field(t, "perf-live", "status", "INSUFFICIENT")
        new_ssot(t)
        p = t / "SSOT.md"
        p.write_text(p.read_text(encoding="utf-8").replace("Definitions.", line), encoding="utf-8")
        fails_with(t, needle)
        p.write_text(p.read_text(encoding="utf-8").replace(line, "- `perf-live` (INSUFFICIENT)"), encoding="utf-8")
        passes(t)


# ------------------------------------------------------------- section 3: trust levels
def trust_tree(rows: str) -> Path:
    """A throwaway tree with section 3 = `rows` and its small documents, not a git repository yet."""
    t = make_tree()
    new_ssot(t)
    p = t / "SSOT.md"
    p.write_text(p.read_text(encoding="utf-8").replace("| `SSOT.md` | Status | Historical |\n", rows), encoding="utf-8")
    (t / "docs/guides").mkdir(parents=True)
    for name in ("a.md", "b.md"):
        (t / "docs/guides" / name).write_text("".join(f"line {i}\n" for i in range(40)), encoding="utf-8")
    (t / "tools").mkdir()
    (t / "tools/check_a.py").write_text("PAGE = 'docs/guides/a.md'\n", encoding="utf-8")
    (t / "run_all_tests.sh").write_text("$PY tools/check_a.py --check || { fail=1; }\n# $PY tools/ssot.py || { fail=1; }\n",
                                        encoding="utf-8")
    return t


def review(sha: str = SHA, date: str = "2026-12-25") -> str:
    return f"reviewed {date} at [`{sha[:8]}`](https://github.com/supermhel/fengarde/commit/{sha})"


@case
def current_needs_a_check_or_a_review():
    for row, needle in (
            ("| `docs/guides/a.md` | G | Current |", "says current, so it needs"),
            ("| `docs/guides/a.md` | G | **Mostly current** (re-checked 2026-08-06) |", "says current, so it needs"),
            ("| `docs/guides/a.md` | G | Up to date |", "the trust level starts with one of"),
            ("| `docs/guides/c.md` | G | Current, " + review() + " |", "no file 'docs/guides/c.md'"),
            ("| `docs/guides/a.md` | G | Current; `tools/none.py` fails when it drifts |", "no file tools/none.py"),
            ("| `docs/guides/b.md` | G | Current; `tools/check_a.py --check` fails when it drifts |", "does not name b.md"),
            ("| `docs/guides/a.md` | G | Current, " + review(date="2026-13-45") + " |", "is not a day a review can have"),
            ("| `docs/guides/a.md` | G | Current, " + review(date="2999-01-01") + " |", "is not a day a review can have"),
            ("| `docs/guides/a.md` | G | Current, " + review().replace("[`aaaaaaaa`]", "[`bbbbbbbb`]") + " |",
             "goes to commit aaaaaaaa"),
            ("| `docs/guides/` | G | Current, `a.md` " + review() + " |", "docs/guides/b.md has no review"),
            ("| `docs/guides/` | G | Current, " + review() + "; `z.md` " + review() + " |", "z.md is not in this row"),
            ("| `docs/guides/` | G | Current, " + review() + ", " + review() + " |", "two reviews for the same files")):
        fails_with(trust_tree(row + "\n"), needle)
    for row in ("| `docs/guides/a.md` | G | Current; `tools/check_a.py --check` fails when it drifts |",
                "| `docs/guides/` | G | Current, " + review() + "; `a.md` " + review() + " |",
                "| `docs/guides/a.md` | G | Dated: read in August |"):
        assert "[NOTICE] not a git checkout" in passes(trust_tree(row + "\n"))
    t = trust_tree("| `docs/guides/a.md` | G | Current; `tools/check_a.py --check` fails when it drifts |\n")
    (t / "run_all_tests.sh").write_text("# $PY tools/check_a.py --check || { fail=1; }\n", encoding="utf-8")
    fails_with(t, "does not run in run_all_tests.sh")


@case
def reviewed_document_may_not_change_much():
    t = trust_tree("| `docs/guides/` | G | Current, " + review() + " |\n")
    git(t, "init", "-q")
    commit(t, "reviewed state")
    sha = git(t, "rev-parse", "HEAD").strip()
    p, a, b = t / "SSOT.md", t / "docs/guides/a.md", t / "docs/guides/b.md"
    p.write_text(p.read_text(encoding="utf-8").replace(SHA, sha).replace(SHA[:8], sha[:8]), encoding="utf-8")
    old = a.read_text(encoding="utf-8")
    passes(t)
    a.write_text(old + "more\n" * 24, encoding="utf-8")            # exactly the limit: 24 of 80 words
    passes(t)
    a.write_text(old + "more\n" * 25, encoding="utf-8")
    fails_with(t, "docs/guides/a.md changed by 31% since its review")
    commit(t, "a commit does not hide it")
    fails_with(t, "docs/guides/a.md changed by 31% since its review")
    new = git(t, "rev-parse", "HEAD").strip()
    text = p.read_text(encoding="utf-8")
    p.write_text(text[:-3] + f"; `a.md` {review(new)} |\n", encoding="utf-8")   # a new review of that file only
    passes(t)
    b.write_text("rewritten\n", encoding="utf-8")
    fails_with(t, "docs/guides/b.md changed by")
    b.write_text(old, encoding="utf-8")
    (t / "docs/guides/new.md").write_text("never read\n", encoding="utf-8")
    fails_with(t, "docs/guides/new.md did not exist at")
    (t / "docs/guides/new.md").unlink()
    p.write_text(text.replace(sha, SHA).replace(sha[:8], SHA[:8]), encoding="utf-8")
    fails_with(t, "is not in this clone and could not be fetched")


@case
def shallow_clone_fetches_the_reviewed_commit():
    # CI's gate job clones one commit; the reviewed one is older.
    t = trust_tree("| `docs/guides/` | G | Current, " + review() + " |\n")
    git(t, "init", "-q", "-b", "main")
    commit(t, "reviewed state")
    sha = git(t, "rev-parse", "HEAD").strip()
    p = t / "SSOT.md"
    p.write_text(p.read_text(encoding="utf-8").replace(SHA, sha).replace(SHA[:8], sha[:8]), encoding="utf-8")
    (t / "docs/guides/a.md").write_text("rewritten\n", encoding="utf-8")
    commit(t, "later")
    clone = Path(tempfile.mkdtemp(prefix="ssot-shallow-"))
    atexit.register(shutil.rmtree, clone, True)
    git(clone, "clone", "-q", "--depth=1", t.as_uri(), "c")
    assert subprocess.run(["git", "cat-file", "-e", sha], cwd=clone / "c", capture_output=True).returncode != 0
    fails_with(clone / "c", "docs/guides/a.md changed by")


@case
def new_section1_duplicate_and_unknown_area_fail():
    t = make_tree()
    new_ssot(t, lambda rows: rows.update(dup=list(rows["ha"]), bad=["Kafka (`kafka`)", "s", "none", "d", "h"]))
    code, out = run(t)
    assert code == 1 and "area 'ha' has a second row" in out and "one known slug in backticks" in out, out


@case
def new_section1_wrong_cell_count_fails():
    t = make_tree()
    new_ssot(t, lambda rows: rows["ha"].pop())
    fails_with(t, "a section 1 row has 5 cells")


# ------------------------------------------------------------- append-only guard
def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           "-c", "commit.gpgsign=false", *args], cwd=root, check=True, capture_output=True,
                          text=True).stdout.strip()


def guard_repo() -> Path:
    t = make_tree()
    git(t, "init", "-q", "-b", "main")
    entry(t, "2026-12-01-old.md", GOOD.replace("12-04", "12-01"))
    git(t, "add", "-A")
    git(t, "commit", "-q", "-m", "base")
    git(t, "checkout", "-q", "-b", "pr")
    return t


def commit(t: Path, msg: str) -> None:
    git(t, "add", "-A")
    git(t, "commit", "-q", "-m", msg)


@case
def guard_allows_new_entries_and_readme_edits():
    t = guard_repo()
    entry(t, "2026-12-04-new.md", GOOD + "\nsupersedes: 2026-12-01-old")
    (t / ssot.LOG_README).write_text("# Status log\n\nReworded.\n", encoding="utf-8")
    commit(t, "add")
    assert "no existing" in passes(t, "--base", "main")


@case
def guard_fails_on_edit():
    t = guard_repo()
    entry(t, "2026-12-01-old.md", GOOD.replace("12-04", "12-01"), "# Rewritten\n\nHistory changed.\n")
    commit(t, "edit")
    fails_with(t, "2026-12-01-old.md: changed. The log is append-only", "--base", "main")


@case
def guard_fails_on_delete():
    t = guard_repo()
    (t / ssot.LOG_DIR / "2026-12-01-old.md").unlink()
    commit(t, "delete")
    fails_with(t, "2026-12-01-old.md: deleted", "--base", "main")


@case
def guard_fails_on_rename():
    t = guard_repo()
    (t / ssot.LOG_DIR / "2026-12-01-old.md").rename(t / ssot.LOG_DIR / "2026-12-01-renamed.md")
    commit(t, "rename")
    fails_with(t, "2026-12-01-old.md: deleted", "--base", "main")


@case
def guard_compares_against_the_merge_base():
    t = guard_repo()
    entry(t, "2026-12-04-pr.md", GOOD)
    commit(t, "pr adds")
    git(t, "checkout", "-q", "main")
    entry(t, "2026-12-03-main.md", GOOD.replace("12-04", "12-03"))
    commit(t, "main adds")
    git(t, "checkout", "-q", "pr")
    passes(t, "--base", "main")  # the PR branch lacks main's newer entry: not a deletion


@case
def guard_fails_closed_on_git_error():
    t = make_tree()
    fails_with(t, "[FAIL] ssot:", "--base", "no-such-ref")


# ------------------------------------------------------------- no-loss proof
@case
def no_loss_passes_rewrapped_and_fails_on_a_dropped_line():
    t = make_tree()
    old = t / "old-ssot.md"
    old.write_text("# Old\n\n| row one | a long cell that M2 moves to the log |\n\nkept in place\n", encoding="utf-8")
    (t / "SSOT.md").write_text(f"# Old\n\n## 1. x\n\nkept   in\nplace\n\n{ssot.SECTION2}\n", encoding="utf-8")
    entry(t, "2026-12-04-moved.md", GOOD + "\nmigrated: true",
          "# Moved\n\n| row one | a long cell that M2 moves to the log |\n")
    assert "every non-blank line" in passes(t, "--no-loss", str(old))
    old.write_text(old.read_text(encoding="utf-8") + "a line nobody moved\n", encoding="utf-8")
    fails_with(t, "not found in SSOT.md or docs/status/log: 'a line nobody moved'", "--no-loss", str(old))


# ------------------------------------------------------------- what must NOT read the log
@case
def log_is_outside_the_scorecard_and_rule_cascade_inputs():
    t = Path(tempfile.mkdtemp(prefix="ssot-glob-"))
    atexit.register(shutil.rmtree, t, True)
    planted = t / ssot.LOG_DIR / "2026-12-04-x.py"  # even a .py file in the log must not count as a scorecard input
    planted.parent.mkdir(parents=True)
    planted.write_text("x = 1\n", encoding="utf-8")
    (planted.parent / "2026-12-04-y.md").write_text("y\n", encoding="utf-8")
    hits = fingerprint.fingerprint_files(t)
    assert not hits, f"the scorecard input fingerprint reads the status log: {hits}"
    assert not any(ssot.LOG_DIR in f for f in reg.DOC_LINT_FILES), reg.DOC_LINT_FILES
    assert not any(ssot.LOG_DIR in f for f in rule_cascade.COUNT_FILES), rule_cascade.COUNT_FILES


@case
def report_measures_without_failing():
    code, out = run(ROOT, "--report")
    assert code == 0, out
    for needle in ("bytes (cap 30720)", "per section:", "legacy section 1:", "worst case", "doc lint on SSOT.md"):
        assert needle in out, (needle, out)


def main() -> int:
    failed = 0
    for fn in CASES:
        try:
            fn()
            print(f"  ok   {fn.__name__}")
        except (AssertionError, subprocess.CalledProcessError) as e:
            failed += 1
            print(f"  FAIL {fn.__name__}: {e}")
    print(f"[{'FAIL' if failed else 'OK'}] ssot check, index, guard, no-loss: {len(CASES) - failed}/{len(CASES)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
