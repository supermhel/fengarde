"""The recorded shipping runs (docs/reports/shipping-proof/) still belong to the committed configs and pages.

    python tools/test_shipping_proof.py

It starts no shipper. It reads the output of tools/shipping_proof.py and checks: a config whose settings changed after its
run, or the settings of a Lua script or parsers file it loads, is red until the run is repeated; every recorded record goes
through today's WS-2 code again and must reach the same parser; the counts are taken again from the times of the single
records and must equal the report and the outage table in the shipping README, and so must the lists of missing and
doubled records in the files.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in ("services", "services/ws2-normalization", "tools"):
    sys.path.insert(0, str(ROOT / _p))
sys.path.insert(0, str(ROOT / "services" / "ws2-normalization"))
import md_tables  # noqa: E402
import shipping_proof as sp  # noqa: E402
from adapters import docker_json  # noqa: E402
from test_shipping_recipes import RAN_ON_WINDOWS  # noqa: E402

README = ROOT / "docs" / "guides" / "shipping" / "README.md"
REPORT = ROOT / "docs" / "reports" / "shipping-proof-2026-12-25.md"
SAMPLE = ROOT / "docs" / "guides" / "shipping" / "samples" / "docker-sshd-stderr.fluentbit.json"
WINDOWS_ONLY = {"fluent-bit-windows.conf"}

DOWN: tuple[str, ...] = ("down",)
#: README outage table: start of the row -> (run, case, phases) whose `x of y` the row must state
OUTAGE_ROWS: dict[str, list[tuple[str, str, tuple[str, ...]]]] = {
    "Fluent Bit `http`, **before**": [("outage-refused", "fluent-bit-n8n-plain", ("down",)),
                                      ("outage-refused", "fluent-bit-n8n-plain-restart", ("down", "stopped")),
                                      ("outage-dropped", "fluent-bit-n8n-plain", ("down",))],
    "Fluent Bit `http`, `Retry_Limit": [("outage-refused", "fluent-bit-n8n-retry-only", ("down",)),
                                        ("outage-refused", "fluent-bit-n8n-retry-only-restart", ("down", "stopped")),
                                        ("outage-dropped", "fluent-bit-n8n-retry-only", ("down",))],
    "Fluent Bit, **committed configs**": [
        (run, f"fluent-bit-{c}{r}", ("down", "stopped", "down after restart"))
        for run, names in (("outage-refused", ("n8n", "docker", "journald", "dnsmasq")),
                           ("outage-dropped", ("n8n", "docker", "journald")))
        for c in names for r in ("", "-restart")] + [("outage-dropped", "fluent-bit-dnsmasq", ("down",))],
    "Vector `socket` sink": [(run, f"vector-{c}", DOWN) for run in ("outage-refused", "outage-dropped")
                             for c in ("dnsmasq", "docker", "journald")]
    + [("outage-refused-vector-0.61.0", "vector-dnsmasq", ("down",)), ("outage-refused", "vector-dnsmasq-restart", ("down",))],
    "Vector `http` sink (n8n": [("outage-refused", "vector-n8n", ("down",)), ("outage-dropped", "vector-n8n", ("down",)),
                                ("outage-refused", "vector-n8n-restart", ("down",))],
    "Vector `http` sink with": [(run, f"vector-n8n-disk{r}", ("down", "stopped", "down after restart"))
                                for run in ("outage-refused", "outage-dropped") for r in ("", "-restart")],
    "Vector `journald`": [("outage-refused", "vector-journald-restart", ("stopped",)),
                          ("outage-refused", "vector-journald-restart", ("down",))],
    "rsyslog `omfwd`": [("outage-refused", "rsyslog-forward", ("down",)), ("outage-dropped", "rsyslog-forward", ("down",))],
    "rsyslog with": [("outage-refused", "rsyslog-forward-queue", ("down",)),
                     ("outage-refused", "rsyslog-forward-queue-restart", ("down", "down after restart")),
                     ("outage-dropped", "rsyslog-forward-queue", ("down",))],
    "syslog-ng `network()`": [("outage-refused", "syslog-ng-forward", ("down",)),
                              ("outage-refused", "syslog-ng-forward-restart", ("down",)),
                              ("outage-dropped", "syslog-ng-forward", ("down",))],
    "syslog-ng with": [("outage-refused", "syslog-ng-forward-disk", ("down",)),
                       ("outage-refused", "syslog-ng-forward-disk-restart", ("down", "down after restart")),
                       ("outage-dropped", "syslog-ng-forward-disk", ("down",))],
}

FAILS: list[str] = []


def check(ok: bool, label: str) -> None:
    if not ok:
        FAILS.append(label)


def load(name: str) -> dict:
    return json.loads((sp.OUT / f"{name}.json").read_text(encoding="utf-8"))


def support_at_run(run: dict, r: dict) -> dict[str, str]:
    """The hashes of the files the case's config loads, when it ran. The runs of commit b41f432b do not state them; they
    were taken from that commit afterwards (support-files.json) and the runs themselves were left as they are."""
    if "support_sha256" in r:
        return r["support_sha256"]
    later = json.loads((sp.OUT / "support-files.json").read_text(encoding="utf-8"))
    return {n: later["files"][n]["settings_sha256"] for n in later["loaded_by"].get(r["config"], [])} if (
        run["code"] == later["code"]) else {"no hash recorded": ""}


def stale(run: dict) -> list[str]:
    old = set()
    for r in run["results"]:
        if r["settings_sha256"] != sp.settings_hash(r["config"]):
            old.add(r["config"])
        now, then = sp.support_hashes(r["config"]), support_at_run(run, r)
        old |= {f"{r['config']} ({n})" for n in now.keys() | then.keys() if now.get(n) != then.get(n)}
    return sorted(old)


def test_runs_belong_to_the_committed_configs() -> None:
    for name in ("recipes", "relay", "docker-streams", *sp.RUNS):
        run = load(name)
        old = stale(run)
        check(not old, f"{name}.json: settings changed since the run, repeat `{run['command']}`: {old}")
        check("-dirty" not in run["code"], f"{name}.json: made with uncommitted code")
        for r in run["results"]:
            check("@sha256:" in r["image"] or "0.61.0" in name, f"{name}.json: image without digest: {r['image']}")
            for label, ok in r.get("checks", {}).items():
                check(ok, f"{name}.json: {r.get('recipe') or r.get('relay')}: {label}")
    changed = load("relay")
    changed["results"] = [dict(changed["results"][0], settings_sha256="0" * 64)]
    check(stale(changed) == [changed["results"][0]["config"]], "self-test: a config changed after its run is not noticed")


def configs_run_here() -> list[str]:
    return [p.name for p in sorted(sp.CONFIGS.iterdir()) if p.name not in WINDOWS_ONLY]


def test_a_file_only_windows_loads_is_held_to_its_own_run() -> None:
    """No run here can load it; test_shipping_recipes.py holds it, like its config, to the text that ran on Windows."""
    for config in sorted(WINDOWS_ONLY):
        for name in (config, *sp.support_hashes(config)):
            check(name in RAN_ON_WINDOWS, f"{name}: no run is recorded for it, neither here nor in test_shipping_recipes.py")


def test_a_changed_script_or_parsers_file_is_noticed() -> None:
    support = {p.name for p in sp.CONFIGS.iterdir() if p.suffix == ".lua" or "-parsers" in p.name}
    loaded = {n for name in configs_run_here() for n in sp.support_hashes(name)}
    support -= {n for name in WINDOWS_ONLY for n in sp.support_hashes(name)} - loaded
    check(support == loaded, f"files that no config loads, or that are not mounted in a run: {sorted(support ^ loaded)}")
    committed, runs = sp.committed, ("recipes", "outage-refused", "outage-dropped")
    before = {run: stale(load(run)) for run in runs}
    for name in sorted(support):
        for text, noticed in ((committed(name) + "\nx y", True), ("\n  " + committed(name), False)):
            sp.committed = lambda n, name=name, text=text: text if n == name else committed(n)
            try:
                for run in runs:
                    got = stale(load(run))
                    check(any(f"({name})" in s for s in got) if noticed else got == before[run],
                          f"self-test: {name} {'changed' if noticed else 'only indented'}, {run}.json: {got}")
            finally:
                sp.committed = committed


def test_later_hashes_are_those_of_the_commit_that_ran() -> None:
    """support-files.json was written after the runs, from the commit they name. Where that commit is at hand (not in a
    shallow clone), the files are hashed from it again."""
    later = json.loads((sp.OUT / "support-files.json").read_text(encoding="utf-8"))
    check(later["loaded_by"] == {name: list(h) for name in configs_run_here() if (h := sp.support_hashes(name))},
          "support-files.json: loaded_by is not what the configs load")
    for name, stated in later["files"].items():
        ref = f"{later['code']}:docs/guides/shipping/configs/{name}"
        blob, text = (subprocess.run(["git", *a, ref], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
                      for a in (("rev-parse", "--verify", "-q"), ("show",)))
        if text.returncode:
            print(f"[SKIP] {name}: commit {later['code'][:8]} is not in this clone, its hash was not taken again")
            continue
        got = {"git_blob": blob.stdout.strip(), "settings_sha256": hashlib.sha256(sp.settings(text.stdout).encode()).hexdigest()}
        check(got == stated, f"support-files.json: {name} was not that in {later['code'][:8]}: {got}")


def test_every_linux_config_ran() -> None:
    ran = {r["config"] for r in load("recipes")["results"] if r["changed"] == "nothing" and r["records"]}
    shipped = {p.name for p in sp.CONFIGS.iterdir() if "-parsers" not in p.name and p.suffix != ".lua"} - WINDOWS_ONLY
    check(ran == shipped, f"recipes.json: configs without a run {sorted(shipped - ran)}, unknown {sorted(ran - shipped)}")


def test_records_reach_the_same_parser_today() -> None:
    expect = {r.name: r.expect for r in sp.RECIPES}
    for r in load("recipes")["results"]:
        meta = {"shipper": r["arrived"][0]["shipper"]} if r["arrived"][0]["shipper"] else {}
        rows = [{**x, "text": sp.text_of(x["raw"]),
                 **sp.ws2({"source_type": x["declared"], "raw": x["raw"], "meta": {"received_at": 1766640000, **meta}})}
                for x in r["arrived"]]
        now = dict(Counter(f"{x['parser']}/{x['class_uid']}" for x in rows))
        check(now == r["parsers"], f"{r['recipe']}: recorded {r['parsers']}, today {now}")
        for label, ok in expect[r["recipe"]](rows, r["journal"]).items():
            check(ok, f"{r['recipe']}, today's code: {label}")


def test_relay_counts() -> None:
    results = {r["relay"]: r for r in load("relay")["results"]}
    for name, _, _, _, want, kept in sp.RELAYS:
        lines = results[name]["lines"]
        for side in ("lan", "loopback"):
            check(sum(f"for {side} from" in ln for ln in lines) == 3 * (side in want), f"relay {name}: {side} datagrams")
        check(all((" FWHOST " in ln) is kept for ln in lines), f"relay {name}: host field")


def outage_errors(readme: str) -> list[str]:
    table = next(t for t in md_tables.tables(readme) if t.header[:1] == ["Shipper and config"])
    errs = []
    for start, facts in OUTAGE_ROWS.items():
        row = next((r for r in table.rows if r[0].startswith(start)), None)
        if row is None:
            errs.append(f"README outage table: no row starts with {start!r}")
            continue
        for run, case, phases in facts:
            got = sp.count(next(r for r in load(run)["results"] if r["case"] == case), *phases)
            if not re.search(rf"(?<!\d){got}(?!\d)", row[1]):
                errs.append(f"README outage table, {start!r}: does not state {got} ({run}, {case}, {'+'.join(phases)})")
    return errs


def summary_errors(run: dict) -> list[str]:
    """What a case line states next to the times (counts, missing and doubled ids, delays) must follow from the times."""
    errs = []
    for r in run["results"]:
        rows = sp.records(r)
        packed = sp.pack(rows)
        if packed != {k: r[k] for k in ("sent_and_arrived", "missing", "twice", "phases") if k in r}:
            errs.append(f"{r['case']}: counts or lists differ from the times")
        if len({x[1] for x in rows}) != len(rows) or sum(r["parsers"].values()) != sum(len(x[3]) for x in rows):
            errs.append(f"{r['case']}: ids or parser counts differ from the times")
        late = [x[3][0] - x[2] for x in rows if x[3] and x[0] not in ("before", "after", "later")]
        back = [t - sp.OUTAGE_S for x in rows for t in x[3] if t >= sp.OUTAGE_S]  # rounded: 60.0 is just after
        for stated, times in ((r["delay_of_outage_records_s"], [min(late), max(late)] if late else None),
                              (r["first_after_restore_s"], min(back) if back else None)):
            a, b = (v if isinstance(v, list) else [v] for v in (stated, times))
            if len(a) != len(b) or any((x is None) != (y is None) or (x is not None and abs(x - y) > 0.21) for x, y in zip(a, b)):
                errs.append(f"{r['case']}: states {stated}, the times give {times}")
    return errs


def test_summaries_follow_from_the_times() -> None:
    for name in sp.RUNS:
        for e in summary_errors(load(name)):
            check(False, f"{name}.json: {e}")
    for change in (lambda r: r["missing"].pop(), lambda r: r["phases"]["down"]["arrived_s"].__setitem__(0, 1.5),
                   lambda r: r["phases"]["before"]["arrived_s"].__setitem__(0, [-18.0, -17.0])):
        run = load("outage-dropped")
        case = next(r for r in run["results"] if r["case"] == "rsyslog-forward")
        change(case)
        check(bool(summary_errors(run)), "self-test: a changed list or time is not noticed")


def test_files_have_the_form_of_the_driver() -> None:
    for name in ("recipes", "relay", "docker-streams", *sp.RUNS):
        text = (sp.OUT / f"{name}.json").read_text(encoding="utf-8")
        check(text == sp.dump(json.loads(text)), f"{name}.json: not written by the driver")


def test_docker_streams() -> None:
    """docker.md states what Vector's Docker source lost of 400 lines, with one and with two output streams of a container."""
    results = load("docker-streams")["results"]
    lost = {n: [len(r["missing"]) for r in results if r["streams"] == n] for n in (1, 2)}
    check(all(r["in_docker_logs"] == 400 == r["arrived"] + len(r["missing"]) for r in results), "docker-streams.json: counts")
    page = " ".join((ROOT / "docs/guides/shipping/docker.md").read_text(encoding="utf-8").split())
    two = lost[2]
    check(f"{', '.join(map(str, two[:-1]))} and {two[-1]} of 400 lines never arrived in six runs" in page and len(two) == 6,
          f"docker.md: two streams lost {two}")
    check(lost[1] == [0] * 6 and "both lines of a pair on stdout: 0 of 400 in six runs" in page,
          f"docker.md: one stream lost {lost[1]}")
    check(f"{min(two)} to {max(two)} of 400 in six runs" in README.read_text(encoding="utf-8"), f"README: two streams lost {two}")


def test_pages_state_the_counts() -> None:
    check(sp.tables().strip() in REPORT.read_text(encoding="utf-8"),
          f"{REPORT.name}: tables differ from the output; paste `python tools/shipping_proof.py tables`")
    readme = README.read_text(encoding="utf-8")
    for e in outage_errors(readme):
        check(False, e)
    check(bool(outage_errors(readme.replace("30 of 30", "29 of 30"))), "self-test: a wrong count in the README is not noticed")


def test_docker_sample_is_the_recorded_record() -> None:
    sample = json.loads(SAMPLE.read_text(encoding="utf-8"))
    raws = [x["raw"] for r in load("recipes")["results"] if r["recipe"] == "fluent-bit-docker" for x in r["arrived"]]
    check(sample in raws, f"{SAMPLE.name}: not a record of recipes.json")
    check(set(docker_json.FIXTURE) <= set(sample), f"{SAMPLE.name}: lacks a field of the adapter fixture")


def main() -> int:
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    for f in FAILS:
        print(f"[FAIL] {f}")
    if not FAILS:
        print("[OK] recorded shipping runs match the committed configs, today's WS-2 code and the pages")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
