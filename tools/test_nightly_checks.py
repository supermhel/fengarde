"""The nightly checks can go red (roadmap D13/D14). Zero-infra, no network, no pytest.

Run: python tools/test_nightly_checks.py
"""
from __future__ import annotations

import contextlib
import copy
import io
import itertools
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "eval" / "detection_accuracy"))

import determinism_check as det  # noqa: E402
import fetch_corpora as fc  # noqa: E402

FAILURES: list[str] = []
health: Any = None              # rule_health_check, imported in main()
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
    for selection in (v for k, v in broken["detection"].items() if k != "condition"):
        selection["class_uid"] = 999999      # no parser emits it; every `or` branch, one live branch would fire
    (rules / PAIR[1]).write_text(yaml.safe_dump(broken), encoding="utf-8")
    rc, out = quiet(health.main, ["--rules-dir", str(rules)])
    check("a rule that cannot fire turns the check red", rc == 1, out)
    check("and is named, alone", f"rule_never_fired:{broken['id']}" in out and "1 of 2" in out, out)

    test_replay_is_honest()

    empty = tmp / "empty"
    empty.mkdir()
    rc, out = quiet(health.main, ["--rules-dir", str(empty)])
    check("no rule loaded is a failure, not a pass", rc == 1 and "no rule was loaded" in out, out)


def test_replay_is_honest() -> None:
    total = len(list(RULES.glob("*.yml")))
    real_process, real_events = health.Detector.process, health.fire_check._real_events
    # The verdict comes from the Detector, not from Rule.evaluate: a Detector that matches nothing fails them all.
    health.Detector.process = lambda self, event: (event, [], None)
    try:
        (count, dead), _ = quiet(health.check, None)
    finally:
        health.Detector.process = real_process
    check("a Detector that matches nothing leaves every rule dead", count == total and len(dead) == total,
          f"{count} {len(dead)}")

    distinct = [r for r in health.Detector(plugin_rule_dirs=[]).rules if r.distinct_field]
    rule = next(r for r in distinct if r.distinct_field == "dst_endpoint.port")

    def without_field():
        events = copy.deepcopy(real_events())
        for event in events:
            health.fire_check._del_path(event, rule.distinct_field)
        return events

    health.fire_check._real_events = without_field
    try:
        (_, dead), _ = quiet(health.check, None)
    finally:
        health.fire_check._real_events = real_events
    needing = {r.id for r in distinct if r.distinct_field == rule.distinct_field}
    check("a parser output that lacks the distinct_field kills exactly the rules that count it",
          set(dead) == needing, f"{dead} vs {sorted(needing)}")


def test_misspelled_field_and_counters(tmp: Path) -> None:
    rules = tmp / "misspelled"
    rules.mkdir()
    name = "common_port_scan.yml"
    text = (RULES / name).read_text(encoding="utf-8")
    broken = yaml.safe_load(text)
    holder = broken if "distinct_field" in broken else broken["siem"]
    holder["distinct_field"] = "dst_endpoint.prot"
    (rules / name).write_text(yaml.safe_dump(broken), encoding="utf-8")
    (_, dead), _ = quiet(health.check, rules)
    check("a misspelled distinct_field is red", dead == [broken["id"]], str(dead))

    made, seen = [], []
    real_counter: Any = health.DequeWindowCounter
    real_try = health.fire_check._try_fire

    class Counter(real_counter):
        def __init__(self):
            super().__init__()
            made.append(self)

    def spy(rule, events):
        if rule.stateful:
            seen.append((rule._counter is made[-1], id(rule._counter)))
        return real_try(rule, events)

    health.DequeWindowCounter, health.fire_check._try_fire = Counter, spy
    try:
        quiet(health.check, None)
    finally:
        health.DequeWindowCounter, health.fire_check._try_fire = real_counter, real_try
    check("every rule is replayed on its own empty windows",
          len(seen) > 1 and all(new for new, _ in seen) and len({c for _, c in seen}) == len(seen), str(len(seen)))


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
    check("a key only in run 1 is named", det.differences({"a": 1}, {}) == ["a: only in run 1"])
    check("a key only in run 2 is named", det.differences({}, {"a": 1}) == ["a: only in run 2"])
    check("lists of unequal length differ", det.differences({"a": [1]}, {"a": [1, 2]}) != [])
    check("differences beyond the first case are named",
          det.differences({"cases": [1, 2, 3]}, {"cases": [1, 5, 6]})
          == ["cases[1]: run 1 = 2 | run 2 = 5", "cases[2]: run 1 = 3 | run 2 = 6"])
    check("1 and 1.0 differ", det.differences([1], [1.0]) != [])

    late = fake_dir(tmp, "exit", "1")
    (late / "adversary_c.py").write_text(
        "import atexit, os\natexit.register(os._exit, 3)\n"
        + (late / "adversary_c.py").read_text(encoding="utf-8"), encoding="utf-8")
    rc, out = quiet(det.main, ["--adversary-dir", str(late)])
    check("a worker that exits non-zero after writing its output is red", rc == 1 and "exit 3" in out, out)

    real_dir = det.ADVERSARIAL
    det.ADVERSARIAL = (tmp / "stable").resolve()
    try:
        rc, out = quiet(det.main, ["--adversary-dir", str(tmp / "stable")])
    finally:
        det.ADVERSARIAL = real_dir
    check("real runs without raw data are red", rc == 1 and "no raw event" in out, out)


def raw_faults() -> int:
    """Child process (report.py takes over the module name `main`): the real chain, detector, make_alert and
    correlator, with the three faults injected one at a time."""
    sys.path.insert(0, str(ROOT / "eval" / "adversarial"))
    import layer_a  # noqa: F401  (imports report in the order it needs)
    import report
    import scenario

    def grade() -> dict:
        parsed = [e for e in scenario.run_chain(7).events if e.parsed]
        alerts = report._build_chain_alerts(parsed)
        correlator = report._ensure_ws8().Correlator(now_fn=lambda: 0.0)
        for item in alerts:
            correlator.ingest_alert(item["alert"])
        return {"count": len(alerts)}

    adversary = SimpleNamespace(_grade_composition=grade)
    det._capture(adversary)
    ws4 = report._WS4_MOD
    make_alert, process = ws4.make_alert, ws4.Detector.process
    tick = itertools.count()

    def random_id(*args, **kwargs):
        return {**make_alert(*args, **kwargs), "alert_id": f"random-{next(tick)}"}

    def jitter(self, event):
        event, matched, action = process(self, event)
        event["siem"]["score"] += next(tick)
        return event, matched, action

    def shuffled(self, event):
        event, matched, action = process(self, event)
        return event, matched[::-1], action

    clean = adversary._grade_composition()
    check("the raw events, alerts and incidents of the real pipeline are captured",
          clean["count"] > 0 and all(any(clean["raw"][k]) for k in det.KINDS if k != "detections"), str(clean["count"]))
    again = det.differences(clean, adversary._grade_composition())
    check("two clean gradings are equal", not again, str(again[:3]))
    for name, owner, attr, fault, where in (
            ("a random alert_id", ws4, "make_alert", random_id, "alert_id"),
            ("a jittering siem.score", ws4.Detector, "process", jitter, "siem.score"),
            ("shuffled matches", ws4.Detector, "process", shuffled, "rule_id")):
        real = getattr(owner, attr)
        setattr(owner, attr, fault)
        try:
            diffs = det.differences(clean, adversary._grade_composition())
        finally:
            setattr(owner, attr, real)
        check(f"{name} is reported", any(where in d.split(":")[0] for d in diffs), str(diffs[:3]))
    # A field of an event that raised no alert: only the event capture can see it.
    def quiet_event(self, event):
        event, matched, action = process(self, event)
        if not matched:
            event["siem"]["jitter"] = next(tick)
        return event, matched, action

    ws2 = scenario._get_ws2()
    normalize = ws2.normalize_one

    def quiet_parse(payload):
        event, errors = normalize(payload)
        if event and payload == target:
            event["siem"]["jitter"] = next(tick)
        return event, errors

    fired = {item["step"] for item in report._build_chain_alerts(
        [e for e in scenario.run_chain(7).events if e.parsed])}
    silent = [e for e in scenario.run_chain(7).events if e.parsed and e.step not in fired]
    check("the chain has an event without an alert", silent and any(e.step == "plc_state_change" for e in silent),
          str([e.step for e in silent]))
    target = next(e.raw_payload for e in silent if e.step == "plc_state_change")
    clean = adversary._grade_composition()      # the two calls above added to the capture
    for name, owner, attr, change, where in (
            ("a changed field on a detected event without an alert", ws4.Detector, "process", quiet_event,
             "raw.processed"),
            ("a changed field on a parsed plc_state_change event", ws2, "normalize_one", quiet_parse,
             "raw.events")):
        real = getattr(owner, attr)
        setattr(owner, attr, change)
        try:
            diffs = det.differences(clean, adversary._grade_composition())
        finally:
            setattr(owner, attr, real)
        check(f"{name} is reported", any(d.startswith(where) and "siem.jitter" in d for d in diffs), str(diffs[:3]))
    return 1 if FAILURES else 0


def test_raw_faults() -> None:
    done = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--raw-faults"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    lines = [line for line in done.stdout.splitlines() if line.startswith(("[OK]", "[FAIL]"))]
    print("\n".join(lines))
    check("raw-data fault controls ran", done.returncode == 0 and len(lines) == 8, done.stderr[-800:])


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

    dest = tmp / "checkout"
    (dest / ".git").mkdir(parents=True)

    def other_head(cmd, **kwargs):
        return SimpleNamespace(returncode=0, stdout="f" * 40 if "rev-parse" in cmd else "", stderr="")

    state = fc.fetch_corpus("evtx-to-mitre", corpora["evtx-to-mitre"], dest, run=other_head)
    check("a checkout that is not the pinned commit fails",
          not state["ok"] and state["pin_matches"] is False, str(state))


def workflow_problems(doc: dict, command: str) -> list[str]:
    """Why this nightly would not run `command` every night and fail on it."""
    problems = []
    # PyYAML reads the key `on` as True.
    triggers = doc.get("on", doc.get(True)) or {}
    if not any(entry.get("cron") for entry in triggers.get("schedule") or []):
        problems.append("no schedule")
    job = next(iter(doc["jobs"].values()))
    if "continue-on-error" in job or "if" in job:
        problems.append("job-level continue-on-error or if")
    found = [s for s in job["steps"] if s.get("run", "").strip() == command]
    if len(found) != 1:
        problems.append("the command is not run exactly once")
    elif set(found[0]) - {"name", "run", "if"} or found[0].get("if") != "${{ !cancelled() }}":
        problems.append("the step can be skipped or its failure ignored")
    return problems


def loads_pinned(doc: dict) -> bool:
    lines = [line.split("#")[0] for s in next(iter(doc["jobs"].values()))["steps"]
             for line in s.get("run", "").splitlines()]
    return any("fetch_corpora.py" in line and "--corpus evtx-to-mitre" in line for line in lines)


def test_workflows() -> None:
    def load(workflow: str) -> dict:
        return yaml.safe_load((ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8"))

    for workflow, command in (("nightly-eval.yml", "python tools/rule_health_check.py"),
                              ("nightly-adversary.yml", "python tools/determinism_check.py"),
                              ("nightly-sealer.yml",
                               "python services/ws10-sealer/test_copy_run.py --part random --runs 600 --seed today"),
                              ("nightly-sealer.yml", "python services/ws10-sealer/test_copy_run.py --part crashes --every"),
                              ("nightly-sealer.yml",
                               "python services/ws10-sealer/test_copy_command.py --only crashes --every")):
        doc = load(workflow)
        check(f"{workflow} runs `{command}` every night and can fail on it",
              not workflow_problems(doc, command), str(workflow_problems(doc, command)))

        def broken(change) -> list[str]:
            bad = copy.deepcopy(doc)
            job = next(iter(bad["jobs"].values()))
            change(bad, job, next(s for s in job["steps"] if s.get("run", "").strip() == command))
            return workflow_problems(bad, command)

        check(f"{workflow}: continue-on-error on the job is caught",
              broken(lambda d, j, s: j.update({"continue-on-error": True})))
        check(f"{workflow}: continue-on-error on the step is caught",
              broken(lambda d, j, s: s.update({"continue-on-error": True})))
        check(f"{workflow}: a step skipped after an earlier failure is caught",
              broken(lambda d, j, s: s.pop("if")))
        check(f"{workflow}: a lost schedule is caught",
              broken(lambda d, j, s: d.pop(True if True in d else "on")))
    doc = load("nightly-eval.yml")
    check("the nightly loads evtx-to-mitre through the pinned manifest", loads_pinned(doc))
    for s in next(iter(doc["jobs"].values()))["steps"]:
        if "--corpus evtx-to-mitre" in s.get("run", ""):
            s["run"] = s["run"].replace("--corpus evtx-to-mitre", "# --corpus evtx-to-mitre")
    check("a commented-out --corpus is caught", not loads_pinned(doc))


def main() -> int:
    if "--raw-faults" in sys.argv[1:]:
        return raw_faults()
    # Imported here, not at the top: it binds `main` to WS-4's, which the --raw-faults child must not inherit.
    global health
    import rule_health_check as health
    with tempfile.TemporaryDirectory(prefix="nightly-checks-") as d:
        tmp = Path(d)
        test_rule_health(tmp)
        test_misspelled_field_and_counters(tmp)
        test_determinism(tmp)
        test_raw_faults()
        test_corpus_pin(tmp)
        test_workflows()
    print("[FAIL] " + ", ".join(FAILURES) if FAILURES else "[OK] nightly checks can go red")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
