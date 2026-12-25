"""Tests for the project-site generator (tools/build_site.py --check).

Each negative test plants one defect in a throwaway copy of the files the generator
reads and asserts --check fails for that reason. Zero infra; pyyaml only.

    python tools/test_build_site.py
"""
from __future__ import annotations

import atexit
import contextlib
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import build_site  # noqa: E402

COPY = [p[1] for p in build_site.PAGES] + [
    "docs/site/strings.json", "docs/site/data.js", "docs/site/site.css", "docs/site/site.js",
    "docs/claims.yml", str(build_site.APP_TSX), "services/ws2-normalization/parsers/__init__.py",
    str(build_site.site_attack.SCORECARD), str(build_site.site_attack.WAIVERS),
]


def make_tree() -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="site-test-"))
    atexit.register(shutil.rmtree, tmp, True)
    for rel in COPY:
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tmp / rel)
    shutil.copytree(ROOT / "contracts" / "rules", tmp / "contracts" / "rules")
    # Repo links only need their target to exist; placeholders keep the copy small.
    corpus = "".join((ROOT / rel).read_text(encoding="utf-8") for rel in COPY if rel.startswith("docs/"))
    for rel in set(build_site.REPO_LINK_RE.findall(corpus)):
        rel = rel.rstrip(".,;:")
        src, dst = ROOT / rel, tmp / rel
        if dst.exists() or not src.exists():
            continue
        if src.is_dir():
            dst.mkdir(parents=True, exist_ok=True)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.touch()
    return tmp


def run(root: Path, *args: str) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = build_site.main(list(args) + ["--root", str(root)])
    return code, buf.getvalue()


def edit(root: Path, rel: str, old: str, new: str) -> None:
    p = root / rel
    text = p.read_text(encoding="utf-8")
    assert old in text, f"test setup: {old!r} not in {rel}"
    p.write_text(text.replace(old, new, 1), encoding="utf-8")


def edit_strings(root: Path, mutate) -> None:
    p = root / build_site.STRINGS
    data = json.loads(p.read_text(encoding="utf-8"))
    mutate(data)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


CASES: list = []


def case(fn):
    CASES.append(fn)
    return fn


@case
def real_repo_is_current():
    code, out = run(ROOT, "--check")
    assert code == 0, out


@case
def copied_tree_is_current():
    code, out = run(make_tree(), "--check")
    assert code == 0, out


@case
def missing_german_key_fails():
    t = make_tree()
    edit_strings(t, lambda d: d["de"].pop("l_lanes_p"))
    code, out = run(t, "--check")
    assert code == 1 and "key 'l_lanes_p' has English but no German" in out, out


@case
def missing_english_key_fails():
    t = make_tree()
    edit_strings(t, lambda d: d["en"].pop("l_lanes_p"))
    code, out = run(t, "--check")
    assert code == 1 and "key 'l_lanes_p' has German but no English" in out, out


@case
def placeholder_mismatch_fails():
    # e.g. a translator types the count instead of keeping {rules}
    t = make_tree()
    edit_strings(t, lambda d: d["de"].update(ru_h_html=d["de"]["ru_h_html"].replace("{rules}", "58")))
    code, out = run(t, "--check")
    assert code == 1 and "key 'ru_h_html' placeholders differ" in out, out


@case
def unknown_string_key_on_page_fails():
    t = make_tree()
    edit(t, "docs/mssp/index.html", "</main>", '<p data-i18n="zz_planted">x</p></main>')
    code, out = run(t, "--check")
    assert code == 1 and "data-i18n key 'zz_planted' is not in" in out, out


@case
def unknown_claim_id_fails():
    t = make_tree()
    edit(t, "docs/evaluators/index.html", 'data-claim="hero"', 'data-claim="zz-planted"')
    code, out = run(t, "--check")
    assert code == 1 and "data-claim 'zz-planted' is not a row" in out, out


@case
def third_party_load_fails():
    t = make_tree()
    edit(t, "docs/rules/index.html", "</main>", '<script src="https://cdn.example.com/x.js"></script></main>')
    code, out = run(t, "--check")
    assert code == 1 and "loads from another host" in out, out


@case
def third_party_font_in_css_fails():
    t = make_tree()
    p = t / "docs/site/site.css"
    p.write_text("@import url('https://fonts.example.com/css');\n" + p.read_text(encoding="utf-8"), encoding="utf-8")
    code, out = run(t, "--check")
    assert code == 1 and "docs/site/site.css: loads from another host" in out, out


@case
def link_to_missing_repo_file_fails():
    # REPRODUCE.md is linked only once it exists (roadmap R3); until then /reproduce marks it "coming"
    t = make_tree()
    edit(t, "docs/reproduce/index.html", "</main>",
         '<a href="https://github.com/supermhel/fengarde/blob/main/ZZ_PLANTED.md">x</a></main>')
    code, out = run(t, "--check")
    assert code == 1 and "links to ZZ_PLANTED.md, which does not exist" in out, out


@case
def coming_item_whose_file_exists_fails():
    # a page may list unmerged work as coming, naming its path; once the path exists the page must link it
    t = make_tree()
    edit(t, "docs/reproduce/index.html", "</main>",
         '<ul id="coming"><li data-coming="ZZ_PLANTED.md"><span data-i18n="coming">x</span></li></ul></main>')
    assert run(t)[0] == 0  # regenerate the planted page; while the path is missing, the site is current
    code, out = run(t, "--check")
    assert code == 0, out
    (t / "ZZ_PLANTED.md").write_text("# planted\n", encoding="utf-8")
    code, out = run(t, "--check")
    assert code == 1 and "ZZ_PLANTED.md now exists in the repository but the page still marks it as coming" in out, out


@case
def new_rule_makes_site_stale_then_regenerates():
    t = make_tree()
    shutil.copyfile(t / "contracts/rules/common_bruteforce.yml", t / "contracts/rules/common_zz_planted.yml")
    # the copy tags T1110 too; the gate re-renders the scorecard with the new rule count, so do the same here
    # (count read from the row, not hard-coded: other PRs add T1110 rules too)
    line = scorecard_line(t, "T1110")
    cells = line.split(" | ")
    count, rest = cells[3].split(" ", 1)
    cells[3] = f"{int(count) + 1} {rest}"
    edit(t, SCORECARD, line, " | ".join(cells))
    code, out = run(t, "--check")
    assert code == 1 and "generated site parts are stale" in out, out
    assert run(t)[0] == 0
    code, out = run(t, "--check")
    assert code == 0, out
    rules_page = (t / "docs/rules/index.html").read_text(encoding="utf-8")
    assert "common_zz_planted.yml" in rules_page, "new rule not listed"
    n = len(list((t / "contracts/rules").glob("*.yml")))
    assert f'"rules": {n}' in (t / "docs/site/data.js").read_text(encoding="utf-8")


@case
def claims_page_area_table_matches_the_register():
    page = (ROOT / "docs/claims/index.html").read_text(encoding="utf-8")
    rows = build_site.claims_mod.load(ROOT)
    for t in build_site.claims_mod.area_tally(rows, build_site.claims_mod.load_areas(ROOT)):
        cells = "".join(f'<td class="n{" z" if not t[st] else ""}">{t[st]}</td>' for st in build_site.STATUSES)
        assert f'<span class="mono slug">{t["slug"]}</span></th><td class="n tot">{t["total"]}</td>{cells}' in page, \
            f"area {t['slug']}: row missing or counts differ from docs/claims.yml"


@case
def claims_page_area_table_box_is_reachable_by_keyboard():
    # whether it scrolls, and whether any page is wider than the screen, needs a browser: tools/console_e2e/pages.mjs
    page = (ROOT / "docs/claims/index.html").read_text(encoding="utf-8")
    assert '<div class="area-tally-wrap" tabindex="0" role="region" aria-labelledby="areasH">' in page
    assert page.count(' id="areasH"') == 1, "the box has no name: its heading is gone"


@case
def claim_moved_to_another_area_makes_site_stale():
    t = make_tree()
    edit(t, "docs/claims.yml", "  area: entity-resolution\n", "  area: correlation\n")
    code, out = run(t, "--check")
    assert code == 1 and "generated site parts are stale" in out, out
    assert run(t)[0] == 0
    page = (t / "docs/claims/index.html").read_text(encoding="utf-8")
    assert '<span class="mono slug">entity-resolution</span></th><td class="n tot">0</td>' in page, "old area kept"


@case
def rule_without_site_domain_fails():
    # a new rule family must be placed in a /rules group, not silently dropped
    t = make_tree()
    shutil.copyfile(t / "contracts/rules/common_bruteforce.yml", t / "contracts/rules/zz_planted.yml")
    code, out = run(t, "--check")
    assert code == 1 and "zz_planted.yml: no site domain" in out, out


# ---------------------------------------------------------------- /attack (tools/site_attack.py)
SCORECARD = str(build_site.site_attack.SCORECARD)
WAIVERS = str(build_site.site_attack.WAIVERS)


def scorecard_line(root: Path, tid: str) -> str:
    for line in (root / SCORECARD).read_text(encoding="utf-8").splitlines():
        if line.startswith(f"| {tid} |"):
            return line
    raise AssertionError(f"test setup: no scorecard row {tid}")


def not_exercised(root: Path, tid: str) -> None:
    """Rewrite a technique's end-to-end cell to the scorecard's NOT EXERCISED flag."""
    line = scorecard_line(root, tid)
    cells = line.split(" | ")
    cells[6] = build_site.site_attack.NOT_EXERCISED
    edit(root, SCORECARD, line, " | ".join(cells))


def article(root: Path, tid: str) -> str:
    page = (root / "docs/attack/index.html").read_text(encoding="utf-8")
    start = page.index(f'<article class="trow" id="{tid}"')
    return page[start:page.index("</article>", start)]


@case
def attack_page_lists_exactly_the_claimed_techniques():
    t = make_tree()
    m = build_site.site_attack.model(t, errs := [])
    assert not errs, errs
    claimed = set()
    for f in (t / "contracts/rules").glob("*.yml"):
        mb = (build_site.yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("mitre")
        if mb:
            claimed.add(str(mb["technique"]))
    page = (t / "docs/attack/index.html").read_text(encoding="utf-8")
    listed = set(build_site.re.findall(r'<article class="trow" id="([^"]+)"', page))
    assert listed == claimed == {x["id"] for x in m["techniques"]}, (listed ^ claimed)
    for tid in listed:
        a = article(t, tid)
        assert "attack.mitre.org/techniques/" in a or "atlas.mitre.org/techniques/" in a, tid


@case
def attack_scorecard_flip_makes_page_stale_and_shows_not_exercised():
    t = make_tree()
    not_exercised(t, "T1005")
    code, out = run(t, "--check")
    assert code == 1 and "generated site parts are stale" in out and "docs/attack/index.html" in out, out
    assert run(t)[0] == 0
    a = article(t, "T1005")
    assert 'data-status="notex"' in a and "at_st_notex" in a and "Storyline steps" not in a, a


@case
def attack_all_rules_waived_and_not_exercised_shows_waived():
    t = make_tree()
    not_exercised(t, "T1005")
    edit(t, WAIVERS, "unexercised:\n",
         'unexercised:\n  bank_mass_card_read: "2026-12-09 planted waiver reason"\n')
    assert run(t)[0] == 0
    a = article(t, "T1005")
    assert 'data-status="waived"' in a and "2026-12-09" in a and "planted waiver reason" in a, a


@case
def attack_one_waived_rule_keeps_technique_fired():
    # T0855: ot_write_unlisted_source is waived, the technique still fired through other rules
    t = make_tree()
    a = article(t, "T0855")
    assert 'data-status="fired"' in a and 'class="waiv"' in a, a


@case
def attack_scorecard_missing_technique_fails():
    t = make_tree()
    line = scorecard_line(t, "T1005")
    edit(t, SCORECARD, line + "\n", "")
    code, out = run(t, "--check")
    assert code == 1 and "no per-technique row for T1005 (attack), which a rule claims" in out, out


@case
def attack_scorecard_row_no_rule_claims_fails():
    t = make_tree()
    line = scorecard_line(t, "T1005")
    edit(t, SCORECARD, line + "\n", line + "\n" + line.replace("| T1005 |", "| T1006 |", 1) + "\n")
    code, out = run(t, "--check")
    assert code == 1 and "per-technique row T1006 (attack) is claimed by no rule" in out, out


@case
def attack_scorecard_rule_count_drift_fails():
    t = make_tree()
    edit(t, SCORECARD, "| T0855 | attack-ics | TA0106 | 4 |", "| T0855 | attack-ics | TA0106 | 5 |")
    code, out = run(t, "--check")
    assert code == 1 and "T0855 lists 5 rule(s), contracts/rules has 4" in out, out


@case
def attack_unreadable_end_to_end_cell_fails():
    t = make_tree()
    line = scorecard_line(t, "T1005")
    cells = line.split(" | ")
    cells[6] = "maybe"
    edit(t, SCORECARD, line, " | ".join(cells))
    code, out = run(t, "--check")
    assert code == 1 and "T1005: end-to-end cell is neither" in out, out


@case
def attack_waiver_for_missing_rule_fails():
    t = make_tree()
    edit(t, WAIVERS, "unexercised:\n", 'unexercised:\n  zz_planted_rule: "2026-12-09 planted"\n')
    code, out = run(t, "--check")
    assert code == 1 and "unexercised waiver for 'zz_planted_rule', which is not a rule" in out, out


@case
def attack_untagged_rule_needs_a_reason():
    t = make_tree()
    edit(t, WAIVERS, "  agent_tool_call_burst:", "  zz_was_agent_tool_call_burst:")
    code, out = run(t, "--check")
    assert code == 1 and "agent_tool_call_burst.yml: no mitre block and no no_technique reason" in out, out


@case
def attack_missing_german_key_fails():
    t = make_tree()
    edit_strings(t, lambda d: d["de"].pop("at_st_waived"))
    code, out = run(t, "--check")
    assert code == 1 and "key 'at_st_waived' has English but no German" in out, out


@case
def attack_decorative_expectation_fails():
    # the end-to-end column comes from DECLARED expected_rules; it means "fired" only while this count is 0
    t = make_tree()
    edit(t, SCORECARD, "| decorative_expectations (all storylines) | 0 |",
         "| decorative_expectations (all storylines) | 1 |")
    code, out = run(t, "--check")
    assert code == 1 and "decorative_expectations is 1: a storyline step declares a rule that did not fire" in out, out


@case
def attack_scorecard_without_decorative_row_fails():
    t = make_tree()
    edit(t, SCORECARD, "| decorative_expectations (all storylines) | 0 |", "| renamed_row | 0 |")
    code, out = run(t, "--check")
    assert code == 1 and "row '| decorative_expectations (all storylines) |' not found" in out, out


@case
def attack_scorecard_tactic_drift_fails():
    t = make_tree()
    edit(t, SCORECARD, "| T0855 | attack-ics | TA0106 | 4 |", "| T0855 | attack-ics | TA0107 | 4 |")
    code, out = run(t, "--check")
    assert code == 1 and "T0855 tactic 'TA0107', the rules' mitre blocks say 'TA0106'" in out, out


@case
def attack_mitre_list_with_two_entries_fails():
    t = make_tree()
    edit(t, "contracts/rules/common_bruteforce.yml", "mitre:\n  tactic: TA0006      # Credential Access\n",
         "mitre:\n  - tactic: TA0006\n    technique: T1110\n  - tactic: TA0006\n    technique: T1110.001\n"
         "zz_old_mitre:\n  tactic: TA0006\n")
    code, out = run(t, "--check")
    assert code == 1 and "common_bruteforce.yml: mitre is a list of 2 entries" in out, out


@case
def attack_no_technique_for_missing_rule_fails():
    t = make_tree()
    edit(t, WAIVERS, "no_technique:\n", 'no_technique:\n  zz_planted_rule: "2026-12-09 planted"\n')
    code, out = run(t, "--check")
    assert code == 1 and "no_technique entry for 'zz_planted_rule', which is not a rule" in out, out


@case
def attack_no_technique_undated_fails():
    t = make_tree()
    edit(t, WAIVERS, '  agent_tool_call_burst: "2026-10-03 ', '  agent_tool_call_burst: "')
    code, out = run(t, "--check")
    assert code == 1 and "no_technique entry for 'agent_tool_call_burst' is not 'YYYY-MM-DD reason'" in out, out


@case
def attack_stale_no_technique_fails():
    t = make_tree()
    edit(t, WAIVERS, "no_technique:\n", 'no_technique:\n  common_bruteforce: "2026-12-09 planted"\n')
    code, out = run(t, "--check")
    assert code == 1 and "no_technique entry for 'common_bruteforce' is stale" in out, out


@case
def attack_hostile_rule_title_is_escaped():
    t = make_tree()
    edit(t, "contracts/rules/common_bruteforce.yml", "title: Authentication brute-force from single source",
         "title: '<script>alert(1)</script> & \"x\"'")
    assert run(t)[0] == 0
    a = article(t, "T1110")
    assert "&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;x&quot;" in a and "<script>" not in a, a


def main() -> int:
    failed = 0
    for fn in CASES:
        try:
            fn()
            print(f"  ok   {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL {fn.__name__}: {e}")
    print(f"[{'FAIL' if failed else 'OK'}] project site generator: {len(CASES) - failed}/{len(CASES)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
