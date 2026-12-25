"""Tests for the claim register (tools/claims.py) and the count check (tools/check_counts.py).

Each negative test plants one mismatch in a throwaway copy of the files the two
tools read and asserts the check fails for that reason. Zero infra; pyyaml only.

    python tools/test_claims.py
"""
from __future__ import annotations

import atexit
import contextlib
import io
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import check_counts  # noqa: E402
import claims  # noqa: E402

SITE_PAGES = ["docs/index.html", "docs/evaluators/index.html", "docs/mittelstand/index.html",
              "docs/mssp/index.html", "docs/claims/index.html", "docs/reproduce/index.html",
              "docs/demo/index.html", "docs/rules/index.html"]
COPY = ["README.md", "docs/CLAIMS.md", "docs/claims.yml", "docs/site/strings.json", *SITE_PAGES,
        *[d.as_posix() for d in check_counts.SWEPT_DOCS],
        *[p.as_posix() for p in claims.CLAIM_PAGES],
        "services/ws2-normalization/parsers/__init__.py"]


def make_tree() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="claims-test-"))
    atexit.register(shutil.rmtree, tmp, True)
    for rel in COPY:
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tmp / rel)
    shutil.copytree(ROOT / "contracts" / "rules", tmp / "contracts" / "rules")
    # Pages that quoted rows without a README anchor quote (claims.py checks the quote is still there).
    for row in claims.load(ROOT):
        src = str(row.get("source", ""))
        if row.get("quote") and not row.get("readme") and (ROOT / src).is_file() and not (tmp / src).exists():
            (tmp / src).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / src, tmp / src)
    # check_counts.py reads the rule count of a measured row from its raw file, so that one is copied whole.
    for row in claims.load(ROOT):
        if row.get("id") in check_counts.MEASURED_ROWS:
            out = row["recorded"]["output"]
            (tmp / out).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / out, tmp / out)
    # Evidence paths only need to exist; placeholders keep the copy small.
    for row in claims.load(ROOT):
        paths = [ev["path"] for ev in row["evidence"]]
        if isinstance(row.get("recorded"), dict) and row["recorded"].get("output"):
            paths.append(row["recorded"]["output"])
        for path in paths:
            src, dst = ROOT / path, tmp / path
            if dst.exists():
                continue
            if src.is_dir():
                dst.mkdir(parents=True, exist_ok=True)
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.touch()
    return tmp


def run(fn, root: Path, *args: str) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = fn(list(args) + ["--root", str(root)])
    return code, buf.getvalue()


def edit(root: Path, rel: str, old: str, new: str, count: int = 1) -> None:
    p = root / rel
    text = p.read_text(encoding="utf-8")
    assert old in text, f"test setup: {old!r} not in {rel}"
    p.write_text(text.replace(old, new, count), encoding="utf-8")


def edit_register(root: Path, mutate) -> None:
    p = root / "docs" / "claims.yml"
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    mutate(data["claims"])
    p.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")


CASES: list = []


def case(fn):
    CASES.append(fn)
    return fn


# ------------------------------------------------------------------ real repo
@case
def real_repo_passes():
    code, out = run(claims.main, ROOT, "--check")
    assert code == 0, out
    code, out = run(check_counts.main, ROOT)
    assert code == 0, out
    # the site generates its counts (roadmap P1), so no site exception is registered any more
    assert "KNOWN" not in out and "site    rules      60 == 60" in out, out


@case
def copied_tree_passes():
    t = make_tree()
    assert run(claims.main, t, "--check")[0] == 0
    assert run(check_counts.main, t)[0] == 0


# ------------------------------------------------------------- count check
@case
def readme_rule_count_mismatch_fails():
    t = make_tree()
    edit(t, "docs/guides/capabilities.md", "**Detection rules (60)**", "**Detection rules (59)**")
    code, out = run(check_counts.main, t)
    assert code == 1 and "Detection rules (N)' says 59" in out, out


@case
def extra_rule_file_fails():
    t = make_tree()
    shutil.copyfile(t / "contracts/rules/common_bruteforce.yml", t / "contracts/rules/zz_planted.yml")
    code, out = run(check_counts.main, t)
    assert code == 1 and "the repo has 61" in out, out


@case
def stray_readme_count_fails():
    t = make_tree()
    edit(t, "README.md", "Built for the European", "Ships 62 rules. Built for the European")
    code, out = run(check_counts.main, t)
    assert code == 1 and "'62 rules' mentioned" in out, out


@case
def stray_mitre_count_fails():
    t = make_tree()
    edit(t, "README.md", "Built for the European", "45 MITRE-tagged rules ship. Built for the European")
    code, out = run(check_counts.main, t)
    assert code == 1 and "'45 mitre' mentioned" in out, out


@case
def capitalised_stray_count_fails():
    t = make_tree()
    edit(t, "README.md", "Built for the European", "We ship 57 Rules. Built for the European")
    code, out = run(check_counts.main, t)
    assert code == 1 and "'57 rules' mentioned" in out, out


@case
def readme_pattern_removed_fails():
    t = make_tree()
    edit(t, "docs/guides/capabilities.md", "rules carry a MITRE tag", "rules are tagged")
    code, out = run(check_counts.main, t)
    assert code == 1 and "MITRE share not found" in out, out


@case
def parser_registry_drift_fails():
    t = make_tree()
    edit(t, "services/ws2-normalization/parsers/__init__.py", ", ZeekJsonParser(),", ", ")
    code, out = run(check_counts.main, t)
    assert code == 1 and "says 23 for parsers" in out, out


PLANTED_EXCEPTION = {"file": "site", "metrics": {"rules": 46}}


def plant_exception(rows) -> None:
    row = next(r for r in rows if r["status"] != "PASS")
    row["count_exception"] = dict(PLANTED_EXCEPTION)


@case
def site_page_typed_wrong_number_fails():
    t = make_tree()
    edit(t, "docs/mssp/index.html", "</main>", "<p>Ships 50 rules.</p></main>")
    code, out = run(check_counts.main, t)
    assert code == 1 and "site: rules mentions [50, 60], expected 60" in out, out


@case
def site_german_typed_wrong_number_fails():
    t = make_tree()
    edit(t, "docs/rules/index.html", "</main>", "<p>57 Regeln</p></main>")
    code, out = run(check_counts.main, t)
    assert code == 1 and "site: rules mentions [57, 60]" in out, out


@case
def site_strings_typed_number_fails():
    # strings.json must carry {rules}, not a number that goes stale when a rule is added
    t = make_tree()
    edit(t, "docs/site/strings.json", "{rules} Regeln, alle aufgelistet.", "57 Regeln, alle aufgelistet.")
    code, out = run(check_counts.main, t)
    assert code == 1 and "site: rules mentions [57, 60]" in out, out


@case
def site_parser_number_fails():
    t = make_tree()
    edit(t, "docs/evaluators/index.html", "</main>", "<p>19 parsers</p></main>")
    code, out = run(check_counts.main, t)
    assert code == 1 and "site: parsers mentions [19, 23]" in out, out


@case
def stale_site_exception_fails():
    # an exception registered while the site already shows the true count must be removed
    t = make_tree()
    edit_register(t, plant_exception)
    code, out = run(check_counts.main, t)
    assert code == 1 and "rules now matches the repo (60); remove the stale count_exception" in out, out


@case
def site_exception_pins_the_registered_number():
    t = make_tree()
    edit_register(t, plant_exception)
    edit(t, "docs/mssp/index.html", "</main>", "<p>Ships 50 rules.</p></main>")
    code, out = run(check_counts.main, t)
    assert code == 1 and "expected 60 or the registered exception 46" in out, out


@case
def readme_try_it_row_must_match_site():
    t = make_tree()
    edit(t, "README.md", "all 60 rules the repo ships today", "all 59 rules the repo ships today")
    code, out = run(check_counts.main, t)
    assert code == 1 and "Try-it page row says 59 for page:rules, what the site shows has 60" in out, out


@case
def site_count_error_names_the_file():
    t = make_tree()
    edit(t, "docs/evaluators/index.html", "</main>", "<p>50 detection rules</p></main>")
    code, out = run(check_counts.main, t)
    assert code == 1 and "(50 in docs/evaluators/index.html)" in out, out


MEASURED = "docs/claims.yml, row 'perf-zero-infra': "


def _measured(rows) -> dict:
    return next(r for r in rows if r["id"] == "perf-zero-infra")


def _type_61(t: Path, *fields: str) -> None:
    def mutate(rows):
        for f in fields:
            old = _measured(rows)[f]
            assert "60 rules" in old, f"test setup: no '60 rules' in {f}"
            _measured(rows)[f] = old.replace("60 rules", "61 rules")
    edit_register(t, mutate)


def _add_rule(t: Path) -> None:
    shutil.copyfile(t / "contracts/rules/common_bruteforce.yml", t / "contracts/rules/zz_planted.yml")


@case
def measured_claim_with_a_typed_rule_count_fails():
    # without a new rule, and with one: typing 61 everywhere does not replace a run
    for extra in (False, True):
        t = make_tree()
        if extra:
            _add_rule(t)
        _type_61(t, "claim", "quote", "note")
        code, out = run(check_counts.main, t)
        assert code == 1, out
        for field in ("claim", "quote"):
            assert (f"{MEASURED}its {field} names [61] rules, but benchmark/raw/zero-infra-2026-12-24-cloud.json "
                    "was measured with 60. Do not type the count: run `python tools/fengarde_loadtest.py") in out, out
        assert f"{MEASURED}mentions [61] rules" in out, out


@case
def measured_claim_without_a_rule_count_fails():
    t = make_tree()
    edit_register(t, lambda rows: _measured(rows).update(claim="Zero-infra throughput: fast."))
    code, out = run(check_counts.main, t)
    assert code == 1 and f"{MEASURED}its claim names no rules" in out, out


@case
def new_rule_makes_a_measured_pass_row_fail_with_the_way_out():
    t = make_tree()
    _add_rule(t)
    code, out = run(check_counts.main, t)
    line = next((x for x in out.splitlines() if MEASURED in x), "")
    assert code == 1 and "PASS with a run on 60 rules, the repo has 61. Either run `python tools/" in line, out
    assert "docs/guides/sizing.md" in line and "or set the row to INSUFFICIENT and leave its 60 as it is" in line, out


@case
def measured_row_that_is_not_pass_keeps_its_own_count():
    t = make_tree()
    _add_rule(t)
    edit_register(t, lambda rows: _measured(rows).update(status="INSUFFICIENT"))
    _, out = run(check_counts.main, t)
    assert "perf-zero-infra" not in out, out
    # its entry on the claims page is not swept against the repo; the entries around it still are
    text = check_counts.site_text(t / "docs/claims/index.html")
    assert "Zero-infra throughput (one process in memory" not in text and "60 detection rules" in text


@case
def measured_row_with_an_unusable_raw_file_fails():
    raw = "benchmark/raw/zero-infra-2026-12-24-cloud.json"
    for content, want in (('{"runs": [{"scenario": "e2e"}]}', "must hold one rule count, found []"),
                          ('{"runs": [{"rules": 60}, {"rules": 61}]}', "must hold one rule count, found [60, 61]"),
                          ("", "cannot read the rule count")):
        t = make_tree()
        (t / raw).write_text(content, encoding="utf-8")
        code, out = run(check_counts.main, t)
        assert code == 1 and MEASURED in out and want in out, out


@case
def live_row_is_held_to_the_count_of_its_raw_file():
    raw = check_counts.ROOT / next(r for r in claims.load(ROOT) if r["id"] == "perf-live")["recorded"]["output"]
    assert check_counts.raw_rule_counts(raw) == {60}, raw
    where = "docs/claims.yml, row 'perf-live': "

    def live(rows) -> dict:
        return next(r for r in rows if r["id"] == "perf-live")
    # a typed count, a container that loaded another number, and a new rule without a new run
    t = make_tree()
    edit_register(t, lambda rows: live(rows).update(claim=live(rows)["claim"].replace("60 rules", "61 rules")))
    code, out = run(check_counts.main, t)
    assert code == 1 and f"{where}its claim names [61] rules" in out, out
    for content, want in (('{"context": {"start": {"ws4": [{"rules_loaded": 60}, {"rules_loaded": 59}]}}}', "[59, 60]"),
                          ('{"context": {"start": {"ws4": []}}}', "[]")):
        t = make_tree()
        (t / raw.relative_to(check_counts.ROOT)).write_text(content, encoding="utf-8")
        code, out = run(check_counts.main, t)
        assert code == 1 and f"{where}its raw file" in out and f"must hold one rule count, found {want}" in out, out
    t = make_tree()
    _add_rule(t)
    code, out = run(check_counts.main, t)
    assert code == 1 and f"{where}PASS with a run on 60 rules, the repo has 61" in out, out


@case
def measured_row_that_is_gone_fails():
    t = make_tree()
    edit_register(t, lambda rows: rows.remove(_measured(rows)))
    code, out = run(check_counts.main, t)
    assert code == 1 and f"{MEASURED}missing (renamed? update MEASURED_ROWS" in out, out


@case
def site_without_pages_fails():
    t = make_tree()
    for rel in SITE_PAGES:
        (t / rel).unlink()
    (t / "docs/site/strings.json").unlink()
    code, out = run(check_counts.main, t)
    assert code == 1 and "no pages with data-page= found" in out, out


# ------------------------------------------------------------ claim register
@case
def readme_claim_without_row_fails():
    t = make_tree()
    edit(t, "docs/guides/capabilities.md", "| Triage workflow |", "| Planted capability | ✅ Works | x |\n| Triage workflow |")
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "docs/guides/capabilities.md claim has no register row: 'Planted capability'" in out, out


@case
def why_bullet_without_row_fails():
    t = make_tree()
    edit(t, "README.md", "- **Honest status.**", "- **Planted bullet.** x\n- **Honest status.**")
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "'Planted bullet.'" in out, out


@case
def changed_claim_wording_fails():
    # e.g. a PR flips a capability row to "Partial" without touching the register
    t = make_tree()
    edit(t, "docs/guides/capabilities.md", "| Entity resolution (WS-9) | ✅ Works |", "| Entity resolution (WS-9) | ⚠️ Partial |")
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "(cap-ws9): quote no longer in docs/guides/capabilities.md" in out, out


@case
def removed_readme_claim_fails():
    t = make_tree()
    edit(t, "docs/guides/capabilities.md", "| Outbound webhooks |", "| Outgoing hooks |")
    code, out = run(claims.main, t, "--check")
    assert code == 1 and ("register row points at a docs/guides/capabilities.md "
                          "anchor that no longer exists: 'Outbound webhooks'") in out, out


@case
def deleted_capability_row_fails():
    t = make_tree()
    p = t / "docs/guides/capabilities.md"
    lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [ln for ln in lines if not ln.startswith("| Versioned REST API |")]
    assert len(kept) == len(lines) - 1, "test setup: the REST API row is not there exactly once"
    p.write_text("".join(kept), encoding="utf-8")
    code, out = run(claims.main, t, "--check")
    assert code == 1 and ("register row points at a docs/guides/capabilities.md anchor that no longer exists: "
                          "'Versioned REST API'") in out, out


@case
def missing_capability_page_fails():
    t = make_tree()
    (t / "docs/guides/capabilities.md").unlink()
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "docs/guides/capabilities.md: claim page missing" in out, out
    code, out = run(check_counts.main, t)
    assert code == 1 and "docs/guides/capabilities.md: missing" in out, out


@case
def stray_capability_page_count_fails():
    t = make_tree()
    edit(t, "docs/guides/capabilities.md", "Every row below", "Ships 62 rules. Every row below")
    code, out = run(check_counts.main, t)
    assert code == 1 and "docs/guides/capabilities.md: '62 rules' mentioned" in out, out


@case
def swept_doc_count_mismatch_fails():
    # the WS table moved from the README to docs/design/architecture.md (2026-12-16) keeps its counts checked
    t = make_tree()
    edit(t, "docs/design/architecture.md", "(23 parsers)", "(22 parsers)")
    code, out = run(check_counts.main, t)
    assert code == 1 and "docs/design/architecture.md: '22 parsers' mentioned" in out, out


@case
def swept_doc_count_reworded_fails():
    # a count on a swept page reworded to words must not switch the sweep off silently
    t = make_tree()
    edit(t, "docs/design/architecture.md", "(60 rules)", "(sixty rules)")
    code, out = run(check_counts.main, t)
    assert code == 1 and "docs/design/architecture.md: no '<n> rules' mention left" in out, out


@case
def changed_quote_on_other_page_fails():
    # a claim moved out of the README (performance summary, 2026-12-16) stays checked word for word on its page
    t = make_tree()
    edit(t, "docs/guides/sizing.md", "it held 100 events/s for 12 minutes, in all three runs",
         "it held 900 events/s for 12 minutes, in all three runs")
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "(perf-live): quote no longer in docs/guides/sizing.md" in out, out


@case
def claim_page_row_without_register_row_fails():
    # the eval table moved to docs/guides/detection-quality.md (2026-12-16): a new row there still needs a register row
    t = make_tree()
    edit(t, "docs/guides/detection-quality.md", "| `make nis2-demo` |",
         "| `make eval-everything` | Proves FENGARDE catches every real-world attack with 100% recall | Zero infra |\n"
         "| `make nis2-demo` |")
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "docs/guides/detection-quality.md claim has no register row: 'make eval-everything'" in out, out


@case
def removed_claim_page_table_fails():
    # the zero-infra performance table in docs/guides/sizing.md is one anchor; renaming its header loses it
    t = make_tree()
    edit(t, "docs/guides/sizing.md", "| Zero-infra (measured", "| In-memory (measured")
    code, out = run(claims.main, t, "--check")
    assert code == 1 and ("register row points at a docs/guides/sizing.md anchor that no longer exists: "
                          "'Performance: zero-infra'") in out, out


@case
def anchor_outside_claim_pages_fails():
    t = make_tree()

    def mutate(rows):
        # a quoted row on a page that is not in CLAIM_PAGES may not carry an anchor
        next(r for r in rows if r["id"] == "perf-ci-envelope").update(source="README.md", anchor="Planted")
        next(r for r in rows if r["id"] == "hero").update(anchor="Planted")
    edit_register(t, mutate)
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "(perf-ci-envelope): 'anchor' is only for rows whose source is a claim page" in out, out
    assert "(hero): has both 'readme' and 'anchor'" in out, out


@case
def quoted_row_with_missing_source_fails():
    t = make_tree()

    def mutate(rows):
        next(r for r in rows if r["id"] == "perf-live")["source"] = "docs/guides/no-such-page.md"
    edit_register(t, mutate)
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "(perf-live): a quoted row without a README anchor needs 'source'" in out, out


@case
def bad_status_fails():
    t = make_tree()
    edit_register(t, lambda rows: rows[0].update(status="MOSTLY"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "status 'MOSTLY' is not one of" in out, out


@case
def missing_evidence_path_fails():
    t = make_tree()
    edit_register(t, lambda rows: rows[0]["evidence"].append({"path": "tools/does_not_exist.py"}))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "evidence path does not exist: tools/does_not_exist.py" in out, out


@case
def duplicate_id_fails():
    t = make_tree()
    edit_register(t, lambda rows: rows[1].update(id=rows[0]["id"]))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "duplicate id" in out, out


@case
def exception_on_pass_row_fails():
    t = make_tree()
    edit_register(t, plant_exception)
    edit_register(t, lambda rows: [r.update(status="PASS") for r in rows if r.get("count_exception")])
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "cannot be PASS" in out, out


def edit_areas(root: Path, mutate) -> None:
    p = root / "docs" / "claims.yml"
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    mutate(data)
    p.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")


# ------------------------------------------------------- areas (SSOT split M1)
@case
def missing_area_fails():
    t = make_tree()
    edit_register(t, lambda rows: rows[0].pop("area"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "missing 'area'" in out, out


@case
def unknown_area_fails():
    t = make_tree()
    edit_register(t, lambda rows: rows[0].update(area="kafka"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "area 'kafka' is not a slug in the top-level 'areas' list" in out, out


@case
def missing_areas_list_fails():
    t = make_tree()
    edit_areas(t, lambda data: data.pop("areas"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "needs an 'areas' list" in out, out


@case
def duplicate_or_untitled_area_fails():
    t = make_tree()
    edit_areas(t, lambda data: data["areas"].extend([dict(data["areas"][0]), {"slug": "Bad Slug", "title": ""}]))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "duplicate slug" in out and "must be a lowercase slug" in out and "missing 'title'" in out, out


@case
def every_area_is_tallied_even_with_no_rows():
    rows, areas = claims.load(ROOT), claims.load_areas(ROOT)
    assert len(areas) == 22, len(areas)
    tally = claims.area_tally(rows, areas)
    assert [t["slug"] for t in tally] == [a["slug"] for a in areas]
    assert sum(t["total"] for t in tally) == len(rows)
    for t in tally:
        assert t["total"] == sum(t[s] for s in claims.STATUSES), t
    text = (ROOT / "docs" / "CLAIMS.md").read_text(encoding="utf-8")
    for t in tally:
        assert f"| {t['title']} (`{t['slug']}`) | {t['total']} |" in text, f"area {t['slug']} missing from docs/CLAIMS.md"
    # an area with no row still gets its line (planted: the real register may have none such)
    empty = areas + [{"slug": "planted-empty", "title": "Planted empty"}]
    assert "| Planted empty (`planted-empty`) | 0 | 0 | 0 | 0 | 0 | 0 |" in claims.render(rows, empty)


@case
def stale_rendered_file_fails_then_regenerates():
    t = make_tree()
    edit_register(t, lambda rows: rows[0].update(exit="Planted change."))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "CLAIMS.md is stale" in out, out
    assert run(claims.main, t)[0] == 0
    assert run(claims.main, t, "--check")[0] == 0


# ------------------------------------------------- manual rows name their recorded run (H1)
def _row(rows, rid):
    return next(r for r in rows if r["id"] == rid)


def _first_manual(rows):
    return next(r for r in rows if r["runs_in"] == "manual" and r["id"] not in claims.RECORD_PENDING)


@case
def manual_row_without_recorded_run_fails():
    t = make_tree()
    edit_register(t, lambda rows: _first_manual(rows).pop("recorded"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "needs 'recorded'" in out, out


@case
def manual_row_without_why_manual_fails():
    t = make_tree()
    edit_register(t, lambda rows: _first_manual(rows).pop("why_manual"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "needs 'why_manual'" in out, out


@case
def recorded_output_that_does_not_exist_fails():
    t = make_tree()
    edit_register(t, lambda rows: _first_manual(rows)["recorded"].update(output="docs/reports/planted-missing.md"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "recorded.output does not exist" in out, out


@case
def recorded_date_must_be_iso():
    t = make_tree()
    edit_register(t, lambda rows: _first_manual(rows)["recorded"].update(date="2 Dec 2026"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "recorded.date must be YYYY-MM-DD" in out, out


@case
def recorded_impossible_date_fails():
    t = make_tree()
    edit_register(t, lambda rows: _first_manual(rows)["recorded"].update(date="2026-99-99"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "recorded.date must be YYYY-MM-DD" in out, out


@case
def recorded_output_that_is_a_folder_fails():
    t = make_tree()
    edit_register(t, lambda rows: _first_manual(rows)["recorded"].update(output="."))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "recorded.output is not a file" in out, out


@case
def record_pending_is_empty():
    assert not claims.RECORD_PENDING, f"no exemption may come back: {sorted(claims.RECORD_PENDING)}"


@case
def recorded_backtick_fails():
    t = make_tree()
    edit_register(t, lambda rows: _first_manual(rows)["recorded"].update(cmd="make `demo`"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "must not contain a backtick" in out, out


@case
def recorded_fields_on_an_automated_row_fail():
    t = make_tree()
    edit_register(t, lambda rows: next(r for r in rows if r["runs_in"] == "gate").update(why_manual="planted"))
    code, out = run(claims.main, t, "--check")
    assert code == 1 and "'why_manual' is only for runs_in: manual rows" in out, out


@contextlib.contextmanager
def _planted_pending():
    """RECORD_PENDING is empty, so exempt one real manual row for the length of a case."""
    pending = next(r["id"] for r in claims.load(claims.ROOT) if r["runs_in"] == "manual")
    before = claims.RECORD_PENDING
    claims.RECORD_PENDING = frozenset({pending})
    try:
        yield pending
    finally:
        claims.RECORD_PENDING = before


@case
def pending_exemption_must_shrink():
    with _planted_pending() as pending:
        t = make_tree()
        edit_register(t, lambda rows: _row(rows, pending).update(runs_in="gate"))
        code, out = run(claims.main, t, "--check")
        assert code == 1 and f"remove '{pending}' from RECORD_PENDING" in out, out
        t = make_tree()
        edit_register(t, lambda rows: _row(rows, pending).update(
            runs_in="manual", recorded={"date": "2026-12-15", "cmd": "planted", "output": "README.md"}, why_manual="x"))
        code, out = run(claims.main, t, "--check")
        assert code == 1 and f"remove '{pending}' from RECORD_PENDING" in out, out


@case
def half_done_pending_row_fails_and_is_checked():
    with _planted_pending() as pending:
        t = make_tree()

        def half_done(rows):
            _row(rows, pending).pop("recorded")
            _row(rows, pending).update(why_manual="planted half-done")

        edit_register(t, half_done)
        code, out = run(claims.main, t, "--check")
        assert code == 1 and f"remove '{pending}' from RECORD_PENDING" in out and "needs 'recorded'" in out, out


@case
def pending_id_that_is_no_row_fails():
    with _planted_pending() as pending:
        t = make_tree()
        edit_register(t, lambda rows: _row(rows, pending).update(id="planted-renamed"))
        code, out = run(claims.main, t, "--check")
        assert code == 1 and f"lists '{pending}', which is no register row" in out, out


@case
def why_manual_asterisk_is_escaped():
    rows = claims.load(ROOT)
    r = _first_manual(rows)
    r["why_manual"] = "outputs in raw/run{1,2}.* and more"
    text = claims.render(rows, claims.load_areas(ROOT))
    assert "run{1,2}.\\* and more*" in text, "a literal * in why_manual must be escaped"


@case
def recorded_run_is_rendered():
    rows = claims.load(ROOT)
    text = claims.render(rows, claims.load_areas(ROOT))
    r = _first_manual(rows)
    assert f"Recorded run {r['recorded']['date']}" in text and "Not automated:" in text


def main() -> int:
    failed = 0
    for fn in CASES:
        try:
            fn()
            print(f"  ok   {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL {fn.__name__}: {e}")
    print(f"[{'FAIL' if failed else 'OK'}] claim register + count check: {len(CASES) - failed}/{len(CASES)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
