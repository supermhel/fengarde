"""The nightly checks can go red (roadmap D13/D14). Zero-infra, no network, no pytest.

Run: python tools/test_nightly_checks.py
"""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "eval" / "detection_accuracy"))

import determinism_check as det  # noqa: E402
import fetch_corpora as fc  # noqa: E402
import rule_health_check as health  # noqa: E402

FAILURES: list[str] = []
RULES = ROOT / "contracts" / "rules"
# A companion and its sibling: the companion is suppressed whenever the sibling covers the same events.
PAIR = ("common_bruteforce.yml", "common_bruteforce_by_account.yml")


def check(name: str, ok: object, detail: str = "") -> None:
    print(("[OK] " if ok else "[FAIL] ") + name + ("" if ok else f" -- {detail}"))
    if not ok:
        FAILURES.append(name)


def quiet(fn, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        value = fn(*args)
    return value, out.getvalue()


def test_rule_health(tmp: Path) -> None:
    rules = tmp / "rules"
    rules.mkdir()
    for name in PAIR:
        shutil.copy(RULES / name, rules / name)
    (total, dead), _ = quiet(health.check, rules)
    check("a sibling and its companion both fire", total == 2 and not dead, f"{total} {dead}")

    broken = yaml.safe_load((RULES / PAIR[1]).read_text(encoding="utf-8"))
    selection = next(v for k, v in broken["detection"].items() if k != "condition")
    selection["class_uid"] = 999999          # no parser emits it
    (rules / PAIR[1]).write_text(yaml.safe_dump(broken), encoding="utf-8")
    rc, out = quiet(health.main, ["--rules-dir", str(rules)])
    check("a rule that cannot fire turns the check red", rc == 1, out)
    check("and is named, alone", f"rule_never_fired:{broken['id']}" in out and "1 of 2" in out, out)

    empty = tmp / "empty"
    empty.mkdir()
    rc, out = quiet(health.main, ["--rules-dir", str(empty)])
    check("no rule loaded is a failure, not a pass", rc == 1 and "no rule was loaded" in out, out)


FAKE = '''import json, os
SEEN = []
def _stub_compositions(seed):
    return ["a", "b", "c"]
def run(seed, *, llm, out):
    cases = []
    for comp in _stub_compositions(seed):
        SEEN.append(comp)
        cases.append({"composition": comp, "grade": %s})
    doc = {"seed": seed, "cases": cases}
    out.write_text(json.dumps(doc))
    return doc
'''


def fake_dir(tmp: Path, name: str, grade: str) -> Path:
    d = tmp / name
    d.mkdir()
    (d / "adversary_c.py").write_text(FAKE % grade, encoding="utf-8")
    return d


def test_determinism(tmp: Path) -> None:
    cases, diffs = det.check(adversary_dir=fake_dir(tmp, "stable", "ord(comp)"))
    check("two equal runs compare equal", cases == 3 and not diffs, f"{cases} {diffs}")
    for name, grade, what in (
            ("hashseed", "hash(comp)", "a grade that follows the hash seed"),
            ("order", "len(SEEN)", "a grade that follows the grading order"),
            ("pid", "os.getpid()", "a grade that follows the process")):
        _, diffs = det.check(adversary_dir=fake_dir(tmp, name, grade))
        check(f"{what} is reported by its path", any(d.startswith("cases[0].grade:") for d in diffs), str(diffs))
    rc, out = quiet(det.main, ["--adversary-dir", str(tmp / "order")])
    check("a difference turns the check red", rc == 1 and "cases[0].grade" in out, out)
    rc, out = quiet(det.main, ["--adversary-dir", str(fake_dir(tmp, "crash", "1 / 0"))])
    check("a run that fails turns the check red", rc == 1 and "failed" in out, out)
    none = fake_dir(tmp, "none", "1")
    (none / "adversary_c.py").write_text(
        (none / "adversary_c.py").read_text(encoding="utf-8").replace('["a", "b", "c"]', "[]"), encoding="utf-8")
    rc, out = quiet(det.main, ["--adversary-dir", str(none)])
    check("no case compared is a failure, not a pass", rc == 1 and "no case" in out, out)
    check("a missing key is named", det.differences({"a": 1}, {}) == ["a: only in run 1"])
    check("1 and 1.0 differ", det.differences([1], [1.0]) != [])


def test_corpus_pin(tmp: Path) -> None:
    corpora = fc.load_manifest()["corpora"]
    unpinned = [n for n, c in corpora.items() if not c.get("pin")]
    check("every corpus in the manifest is pinned", not unpinned, str(unpinned))
    doc = json.loads(fc.DEFAULT_MANIFEST.read_text(encoding="utf-8"))
    doc["corpora"]["evtx-to-mitre"]["pin"] = None
    manifest = tmp / "manifest.json"
    manifest.write_text(json.dumps(doc), encoding="utf-8")
    calls: list = []
    real = fc.fetch_corpus

    def spy(*a, **k):
        calls.append(a)
        return {"ok": False, "errors": []}

    fc.fetch_corpus = spy
    try:
        rc, out = quiet(fc.main, ["--manifest", str(manifest), "--corpus", "evtx-to-mitre"])
    finally:
        fc.fetch_corpus = real
    check("an unpinned corpus fails before any fetch", rc == 1 and not calls and "has no pin" in out, out)


def steps(workflow: str) -> list[dict]:
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8"))
    return next(iter(doc["jobs"].values()))["steps"]


def test_workflows() -> None:
    for workflow, command in (("nightly-eval.yml", "python tools/rule_health_check.py"),
                              ("nightly-adversary.yml", "python tools/determinism_check.py")):
        found = [s for s in steps(workflow) if s.get("run", "").strip() == command]
        # A bare command: no `if:`, no `continue-on-error`, so its exit code reaches the job.
        check(f"{workflow} runs `{command}` and can fail on it",
              len(found) == 1 and set(found[0]) <= {"name", "run"}, str(found))
    fetch = " ".join(s.get("run", "") for s in steps("nightly-eval.yml"))
    check("the nightly loads evtx-to-mitre through the pinned manifest",
          "fetch_corpora.py" in fetch and "--corpus evtx-to-mitre" in fetch)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="nightly-checks-") as d:
        tmp = Path(d)
        test_rule_health(tmp)
        test_determinism(tmp)
        test_corpus_pin(tmp)
        test_workflows()
    print("[FAIL] " + ", ".join(FAILURES) if FAILURES else "[OK] nightly checks can go red")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
