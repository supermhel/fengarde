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
def rule_without_site_domain_fails():
    # a new rule family must be placed in a /rules group, not silently dropped
    t = make_tree()
    shutil.copyfile(t / "contracts/rules/common_bruteforce.yml", t / "contracts/rules/zz_planted.yml")
    code, out = run(t, "--check")
    assert code == 1 and "zz_planted.yml: no site domain" in out, out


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
