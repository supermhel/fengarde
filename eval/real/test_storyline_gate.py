"""The storyline split and the network_flow truth (eval/real/storyline_gate.py, network_truth.py) can say no.

EVERY CAPTURE HERE IS SIMULATED. No sensor, packet or attack is involved: the network half is made-up Zeek and Suricata
rows for a made-up plan (documentation addresses, ``.example`` names), the process half is the simulated kit capture of
``lab/windows/test_capture_kit.py``. A ``pass`` below shows that the tool can reach one; it proves nothing about real
traffic. The result says so itself (``network_truth_simulated``).

Simulated plan per network marker: 16 refused ports (the second tactic ws8 needs before it opens an incident), then a DNS
tunnel in bursts of 41 new names, one burst every two minutes, on several connections in turn. ``PLAN_NET`` is the plan of
docs/design/proposals/2026-12-real-network-capture.md. The checks:

  * both bases together clear the gate, every planned link is found, ``key_shuffle`` collapses, and the three network
    variants count as ONE storyline (without that rule a capture above the 40 % share would pass);
  * bursts that cross a clock minute (network recall 0.4) fail the gate's recall floor;
  * forged flow keys grade wrong: swapped between connections, one key for everything, a new key for every record;
  * a shuffle that cannot collapse (one connection per storyline) fails the gate;
  * the truth is independent of the key: forging it changes no truth link; a truth file that names a sensor id is refused;
  * a reused port: two conversations on one address pair stay two, and a sensor id that joins them is a wrong link;
  * fail closed: no truth file, a refused one, an unlisted marker, an ambiguous conversation, two sensors in one step;
  * process split: unknown, repeated and nested markers are not gradable, and no Sysmon record is read;
  * CLI: a changed byte, one capture given twice and a private string in the output are refused.

``--seeds N`` adds the long run behind the numbers in the note: ``key_shuffle`` on the planned capture at seeds 0..N-1. The
gate itself uses seed 7 only. ws2 and ws4 are deterministic, so one simulated capture goes through them once per run.
"""
from __future__ import annotations

import argparse
import contextlib
import functools
import hashlib
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "lab" / "windows"))

import network_truth as nt  # noqa: E402
import storyline_gate as sg  # noqa: E402
import test_capture_kit as kit  # noqa: E402

cl, g = sg.cl, sg.g
FAILS: list = []
T0 = 1_768_471_200_000   # 2026-01-15 10:00:00 UTC, a full minute, in the past (ws4 drops future times)
MIN = 60_000
RESOLVER, RESOLVER_2, TARGET = "198.51.100.53", "198.51.100.54", "198.51.100.80"
#: The planned network half: 3 variants x 6 connections x (3 bursts - 1) = 36 links.
PLAN_NET = dict(sg.NETWORK_PLAN)
if hashlib.sha256(json.dumps(sg.NETWORK_PLAN, sort_keys=True).encode()).hexdigest() != sg.NETWORK_PLAN_SHA256:
    raise AssertionError("the network plan changed: it must not change after recording")
NET_LINKS = sg.planned_links()["network_flow"]


# One capture goes through ws2 and ws4 once: many checks below change only the truth file or the shuffle.
_RUN_NETWORK, _PROCESS_CASE = sg.run_network, sg.process_case
_DONE: dict = {}


def _run_network(cap):
    key = (cap["index"], tuple(sorted(x for x in cap["files"].items() if x[0] != sg.TRUTH_FILE)))
    if key not in _DONE:
        _DONE[key] = _RUN_NETWORK(cap)
    return _DONE[key]


def _process_case(cap, known):
    key = (cap["index"], cap["files"]["records.ndjson"]["sha256"], known)
    if key not in _DONE:
        _DONE[key] = _PROCESS_CASE(cap, known)
    return _DONE[key]


sg.run_network, sg.process_case = _run_network, _process_case
# ws8 takes most of the time, and most grades correlate the same alerts again (deterministic, so one run each is enough).
_CORRELATE = sg.rl.correlate


def _correlate(alerts):
    key = _digest(json.dumps(alerts, sort_keys=True))
    if key not in _DONE:
        _DONE[key] = _CORRELATE(alerts)
    return _DONE[key]


sg.rl.correlate = _correlate
# The order controls run ws8 again for every storyline and have their own test (test_storyline_order_controls.py, which
# puts them back); here they are given no case, so the result keeps its shape.
ORDER_CONTROLS = sg.order_controls
sg.order_controls = lambda _cases, attacks: ORDER_CONTROLS([], attacks)
# The simulated captures are dated in the past (ws4 drops future events), before the plan was fixed.
PLAN_SINCE, sg.PLAN_SINCE_MS = sg.PLAN_SINCE_MS, 0
# Each capture gets a new Detector (new state); only the parsed rule files are shared.
_WS4 = sg.rl.ws4_module()
_load_rules = functools.lru_cache(maxsize=None)(_WS4.load_rules)
_WS4.load_rules = lambda *a, **k: list(_load_rules(*a, **k))


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


# ---------------------------------------------------------------------------
# The simulated network capture
# ---------------------------------------------------------------------------
def conversations(stories: int, conns: int, rounds: int, *, udp: tuple = (), late_ms: int = 0) -> list:
    """The made-up plan: conversations with the times of their DNS queries. The connections take turns, one burst each per
    round. Variant 1: another client asks for names at the same time. Variant 2: two DNS servers. Variant 3: the second
    half of the connections starts on the source ports of the first half, after those are closed. ``udp``: variants that
    use UDP. ``late_ms``: how far the bursts start behind the full minute (+4 s). Between its first and last burst every
    connection sends one fixed name per 2-minute slot, 75 s after the slot's burst start (the note's idle rule)."""
    end = T0 + (1 + 2 * conns * rounds) * MIN
    background = {"key": "background", "s": None, "proto": "udp", "a": ["192.0.2.99", 50_000], "b": [RESOLVER, 53],
                  "first": T0, "last": end, "queries": [(0, t) for t in range(T0, end + 1, 20_000)]}
    out = []
    for s in range(1, stories + 1):
        client = f"192.0.2.{10 + s}"
        for i in range(16):
            t = T0 + 5_000 + i * 500
            out.append({"key": f"{s}-scan{i}", "s": s, "proto": "tcp", "a": [client, 39_000 + i], "b": [TARGET, 8_001 + i],
                        "first": t, "last": t, "queries": []})
        turn = max(1, conns // 2) if s == 3 else conns
        for c in range(conns):
            slots = [(r, (c // turn) * turn * rounds + r * turn + c % turn) for r in range(rounds)]
            qs = [(r, T0 + (1 + 2 * slot) * MIN + 4_000 + late_ms + i * 1_200) for r, slot in slots for i in range(41)]
            keep = [(r, T0 + (1 + 2 * k) * MIN + 4_000 + late_ms + 75_000 + c * 200)
                    for r, slot in slots for k in range(slot, slots[r + 1][1] if r + 1 < rounds else slot + 1)]
            qs = sorted(qs + keep, key=lambda q: q[1])
            out.append({"key": f"{s}-dns{c}", "s": s, "conn": c, "keep": [t for _r, t in keep],
                        "proto": "udp" if s in udp else "tcp",
                        "a": [client, 40_000 + c % turn],
                        "b": [RESOLVER_2 if s == 2 and c % 2 else RESOLVER, 53],
                        "first": qs[0][1], "last": qs[-1][1] + 40, "queries": qs})
    return [*out, background]


def _name(conv: dict, t: int) -> str:
    if t in conv.get("keep", ()):
        return f"keepalive.fblab-n{conv['s']}.example"
    return f"{_digest(conv['key'] + str(t))[:12]}.fblab-n{conv['s']}.example"


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def zeek_logs(convs: list, key_of=lambda conv, turn, t: conv["key"]) -> dict:
    """conn.log and dns.log rows. ``key_of`` names what a tunnel connection's ``uid`` is minted from: the forging hook."""
    def ids(c, uid):
        return {"uid": "C" + _digest(uid)[:17], "id.orig_h": c["a"][0], "id.orig_p": c["a"][1], "id.resp_h": c["b"][0],
                "id.resp_p": c["b"][1], "proto": c["proto"]}
    conn, dns = [], []
    for c in convs:
        mint = key_of if "conn" in c else (lambda conv, turn, t: conv["key"])
        uid = mint(c, 0, c["first"])
        conn.append({"ts": c["first"] / 1000, **ids(c, uid), "duration": (c["last"] - c["first"]) / 1000,
                     "conn_state": "SF" if c["queries"] else "REJ", "history": "ShADadFf" if c["queries"] else "Sr"})
        dns += [{"ts": t / 1000, **ids(c, mint(c, m, t)), "trans_id": 7, "query": _name(c, t), "qtype_name": "TXT"}
                for m, t in c["queries"]]
    return {"conn.log": conn, "dns.log": dns}


def eve_log(convs: list, signature: bool = True) -> list:
    """Suricata: the DNS requests, and with ``signature`` one severity-1 alert on each connection's first query."""
    def iso(t):
        return nt.datetime.fromtimestamp(t / 1000, tz=kit.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
    out = []
    for c in convs:
        base = {"flow_id": int(_digest(c["key"])[:12], 16), "src_ip": c["a"][0], "src_port": c["a"][1], "dest_ip": c["b"][0],
                "dest_port": c["b"][1], "proto": c["proto"].upper(), "host": "lab-ids"}
        for n, (_m, t) in enumerate(c["queries"]):
            if n == 0 and signature and "conn" in c:
                out.append({"timestamp": iso(t), "event_type": "alert", **base,
                            "alert": {"signature": "SIMULATED tunnel", "signature_id": 1, "severity": 1}})
            out.append({"timestamp": iso(t), "event_type": "dns", **base, "dns": {
                "version": 3, "type": "request", "queries": [{"rrname": _name(c, t), "rrtype": "TXT"}]}})
    return out


def truth_doc(convs: list, reader: str = "simulated") -> dict:
    return {"schema": nt.SCHEMA, "simulated": True, "source": {"sha256": _digest(str(convs)), "reader": reader},
            "storylines": sorted({f"FBLAB-N{c['s']}" for c in convs if c["s"]}),
            "conversations": [{"id": c["key"], "storyline": f"FBLAB-N{c['s']}" if c["s"] else None,
                               "proto": c["proto"], "a": c["a"], "b": c["b"], "first_ms": c["first"],
                               "last_ms": c["last"]} for c in convs]}


def write(folder: Path, logs: dict, truth) -> Path:
    folder.mkdir(parents=True)
    for name, rows in logs.items():
        (folder / name).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    if truth is not None:
        (folder / sg.TRUTH_FILE).write_text(json.dumps(truth), encoding="utf-8")
    (folder / "SHA256SUMS.txt").write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in sorted(folder.iterdir())), encoding="ascii")
    return folder


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def windows(folder: Path) -> dict:
    return sg.load_process(folder, 0, "machine-1")


def refused(fn) -> str:
    try:
        fn()
    except ValueError as exc:
        return str(exc)
    return ""


def alone(net: dict) -> tuple:
    """One network capture on its own: (result, does its key_shuffle collapse, the case)."""
    case = sg.network_case(net)
    base = sg._grade([case], [sg.rl.correlate(case["alerts"])[0]])[0]
    shuf = sg._grade([case], [sg.rl.correlate(sg._shuffled(case, sg.SHUFFLE_SEED))[0]])[0]
    return sg.grade_set([], [net]), cl.shuffle_collapsed(cl.combine(base), cl.combine(shuf))["ok"], case


def windows_capture(tmp: Path) -> Path:
    return kit.build_capture(tmp / "windows", "KITHOST-A", churn_units=0, deep_chains=0, swap_shapes=False)[0]


def test_labels(tmp: Path, win: dict, real: dict, folder: Path):
    """The label is the recording's own: two values allowed, anything else refused, two machines keep two labels."""
    convs = conversations(**PLAN_NET)

    def loaded(name, **more):
        return sg.load_network(write(tmp / name, zeek_logs(convs), {**truth_doc(convs), "simulated": False, **more}), 0)

    def refused(call) -> str:
        try:
            call()
        except ValueError as exc:
            return str(exc)
        return ""

    for i, label in enumerate((sg.REAL_LABEL, sg.CLOUD_LABEL)):
        got = loaded(f"label-{i}", label=label)
        check(got["label"] == label and sg.grade([], [got])["label"] == label, f"a network recording says {label!r}")
    cloud = {**real, "label": sg.CLOUD_LABEL}
    both = sg.grade([win], [cloud])["label"]
    check(both == f"process_tree: {sg.REAL_LABEL}; network_flow: {sg.CLOUD_LABEL}", f"each half keeps its label ({both})")
    for i, more in enumerate(({}, {"label": "real recording, independent"}, {"label": ["x"]})):
        why = refused(lambda: loaded(f"bad-label-{i}", **more))
        check(sg.REAL_LABEL in why and sg.CLOUD_LABEL in why and "real recording, independent" not in why,
              f"NEGATIVE: a real network recording with label {more} is refused ({why})")
    check(refused(lambda: sg.load_network(write(tmp / "bad-sim", zeek_logs(convs),
                                                {**truth_doc(convs), "label": "independent"}), 0)) != "",
          "NEGATIVE: a wrong label is refused on made-up data too")

    def windows_saying(name, label):
        out = tmp / name
        shutil.copytree(folder, out)
        env = json.loads((out / "environment.json").read_text(encoding="utf-8-sig"))
        (out / "environment.json").write_text(json.dumps({**env, "label": label}), encoding="utf-8")
        sums = out / "SHA256SUMS.txt"
        sums.write_text("".join(
            f"{hashlib.sha256((out / line.split(maxsplit=1)[1].strip().lstrip('*')).read_bytes()).hexdigest()}  "
            f"{line.split(maxsplit=1)[1].strip().lstrip('*')}\n"
            for line in sums.read_text(encoding="utf-8-sig").splitlines() if line.strip()), encoding="ascii")
        return windows(out)

    check(windows(folder)["meta"]["label"] == sg.REAL_LABEL, "a Windows capture without a label is own lab")
    check(windows_saying("win-cloud", sg.CLOUD_LABEL)["meta"]["label"] == sg.CLOUD_LABEL, "a Windows capture's own label")
    why = refused(lambda: windows_saying("win-bad", "independent"))
    check(sg.CLOUD_LABEL in why, f"NEGATIVE: a wrong Windows label is refused ({why})")


def test_gate(tmp: Path, folder: Path):
    win = windows(folder)

    def load(name, convs):
        return sg.load_network(write(tmp / name, zeek_logs(convs), truth_doc(convs)), 0)

    net = load("zeek", conversations(**PLAN_NET))
    check(net["checksums_ok"] and net["truth"] is not None, f"the simulated capture loads ({net['truth_error']})")
    res = sg.grade([win], [net])
    attacks = kit.links_per_attack()
    want = {**{f"FBLAB-S{i}": kit.links_of(kit.template_of(i)) for i in range(1, len(kit.RUNS) + 1)},
            **{f"FBLAB-N{i}": NET_LINKS // 3 for i in range(1, 4)}}
    per = {m: r["n_gradable"] for m, r in res["storylines"].items()}
    check(per == want, f"links per marker are the planned ones ({per} vs {want})")
    total = sum(attacks.values()) + NET_LINKS
    check(res["counted_storylines"] == {**{f"FBLAB-S: {a}": n for a, n in attacks.items()}, sg.NETWORK_ATTACK: NET_LINKS}
          and res["gate"]["max_storyline_share"] == round(NET_LINKS / total, 4),
          f"the runs of one attack and the network variants each count as ONE storyline ({res['counted_storylines']})")
    p = res["pooled"]
    check(p["precision"]["value"] == 1.0 and p["recall"]["value"] == 1.0, f"every link found, none wrong ({p})")
    check(res["gate"]["verdict"] == "pass" and res["gate"]["claimable_bases"] == ["network_flow", "process_tree"],
          f"SIMULATED data on both bases clears the gate ({res['gate']})")
    check(res["network_truth_simulated"] is True and res["label"] == "simulated"
          and res["kit_plan_sha256"] == hashlib.sha256(sg.PLAN.read_bytes()).hexdigest(),
          f"the result says it is simulated and names the plan ({res['label']})")
    check(res["planned_links"] == {"process_tree": {"planned": total - NET_LINKS, "gradable": total - NET_LINKS},
                                   "network_flow": {"planned": NET_LINKS, "gradable": NET_LINKS}},
          f"planned links beside gradable ones ({res['planned_links']})")
    truth = net["truth"]
    real = {**net, "label": sg.REAL_LABEL, "truth": sg.nt.FlowTruth(
        truth.source_sha256, truth.reader, False, truth.storylines, truth.conversations)}
    unflagged = {**win, "meta": {**win["meta"], "simulated": False}}
    check(sg.grade([unflagged], [real])["label"] == sg.REAL_LABEL and sg.grade([win], [real])["label"] == "simulated",
          "real captures are labelled own lab, not independent; one simulated half makes it simulated")
    test_labels(tmp, unflagged, real, folder)
    print("simulated, both bases:", json.dumps({k: res["gate"][k] for k in ("verdict", "max_storyline_share", "key_shuffle")}))

    only, collapsed, case = alone(net)
    check(collapsed, "key_shuffle collapses on the network half alone")
    check(only["gate"]["verdict"] == "insufficient_n" and "storylines contributing 1 < 4" in only["gate"]["reasons"],
          f"the network half alone is one basis and ONE storyline ({only['gate']['reasons']})")

    # 63 network links in 7 variants: 9 each looks fine, one attack holds 43 % (the per-marker count would pass the share)
    wide = sg.grade([win], [load("wide", conversations(7, 3, 4))])
    check(max(r["n_gradable"] for r in wide["storylines"].values()) / wide["pooled"]["n_gradable"] < cl.MAX_STORYLINE_SHARE
          and wide["gate"]["verdict"] == "insufficient_n"
          and wide["gate"]["max_storyline_share"] == round(63 / (total - NET_LINKS + 63), 4),
          f"NEGATIVE: variants cannot get round the 40 % share ({wide['gate']['reasons']})")

    # bursts across a clock minute: two alerts per burst, ws8 links only the first ones of neighbouring bursts
    # the process links would dilute this above the pooled floor: the basis's own floor catches it
    late = sg.grade([win], [load("late", conversations(3, 2, 3, late_ms=8_000))])
    check(late["pooled"]["per_basis"]["network_flow"]["recall"]["value"] == 0.4 and late["gate"]["verdict"] == "fail"
          and "basis network_flow: recall 0.4 < 0.8" in late["gate"]["failures"] and late["pooled"]["precision"]["value"] == 1.0,
          f"NEGATIVE: bursts across a minute miss the recall floor ({late['gate']['failures']}, {late['pooled']['recall']})")

    # one connection per variant: every slot holds the same key, so shuffling changes nothing and the gate says fail
    res1 = sg.grade([win], [load("single", conversations(3, 1, 12))])
    check(res1["gate"]["verdict"] == "fail" and not res1["gate"]["key_shuffle"]["ok"],
          f"NEGATIVE: one connection per variant cannot show a collapse ({res1['gate']})")

    # every network link wrong, and none drawn, beside a perfect process half
    for name, key_of in (("all-wrong", lambda c, r, t: f"{c['s']}-dns{(c['conn'] + r) % PLAN_NET['conns']}"),
                         ("none-drawn", lambda c, r, t: f"{c['key']}{t}")):
        convs = conversations(**PLAN_NET)
        bad = sg.grade([win], [sg.load_network(write(tmp / name, zeek_logs(convs, key_of), truth_doc(convs)), 0)])
        check(bad["gate"]["verdict"] == "fail" and bad["gate"]["claimable_bases"] == ["process_tree"]
              and any(f.startswith("basis network_flow: recall 0.0") for f in bad["gate"]["failures"]),
              f"NEGATIVE: {name} network links fail the network basis ({bad['gate']['failures']})")

    test_cli(tmp, folder, tmp / "zeek")


def test_shuffle_margin(tmp: Path, folder: Path, seeds: int = 12, floor: int = 11):
    """The gate judges ``key_shuffle`` at one fixed seed and real key values differ from simulated ones, so the PLANNED
    trees must collapse at nearly every seed: a tree where many children share one parent keeps its links through a
    permutation. Each marker is correlated on its own (keys are permuted inside a marker, so no link can cross), which
    is the whole-capture result at a fraction of the time."""
    process = sg.process_case(windows(folder), sg.plan_markers())
    convs = conversations(**PLAN_NET)
    net = sg.network_case(sg.load_network(write(tmp / "margin", zeek_logs(convs), truth_doc(convs)), 0))
    marker = {it["alert"]["alert_id"]: process["marker"][it["step"]][0] for it in process["items"]}

    def graded(alerts, net_alerts):
        links = [lk for m in sorted(sg.plan_markers())
                 for lk in sg.rl.correlate([a for a in alerts if marker.get(a["alert_id"]) == m])[0]]
        return cl.combine(sg._grade([process, net], [links, sg.rl.correlate(net_alerts)[0]])[0])

    base = graded(process["alerts"], net["alerts"])
    check(base["matched"] == base["n_gradable"] == base["n_predicted"], "correlated per marker, every link is found")
    failed: dict = {"pool": [], "process_tree": [], "network_flow": []}
    for s in range(seeds):
        shuffled = graded(sg._shuffled(process, s), sg._shuffled(net, s))
        if not cl.shuffle_collapsed(base, shuffled)["ok"]:
            failed["pool"].append(s)
        for b in ("process_tree", "network_flow"):
            if any("key_shuffle" in m for m in cl.basis_below(base["per_basis"][b], shuffled["per_basis"].get(b))):
                failed[b].append(s)
    check(all(seeds - len(x) >= floor for x in failed.values()),
          f"key_shuffle collapses at >= {floor} of {seeds} seeds, pooled and per basis (not at {failed})")


def seed_sweep(tmp: Path, folder: Path, seeds: int):
    """The long run (``--seeds``): how often key_shuffle collapses at the planned size, per sensor, alone and pooled."""
    process = sg.process_case(windows(folder), sg.plan_markers())
    convs = conversations(**PLAN_NET)
    zeek = zeek_logs(convs)
    for name, logs in (("zeek", zeek), ("suricata", {"eve.json": eve_log(convs, signature=False), "conn.log": zeek["conn.log"]})):
        case = sg.network_case(sg.load_network(write(tmp / f"plan-{name}", logs, truth_doc(convs)), 0))
        for label, cases in (("network alone", [case]), ("process alone", [process]), ("both bases", [process, case])):
            links = [sg.rl.correlate(c["alerts"])[0] for c in cases]
            base = cl.combine(sg._grade(cases, links)[0])
            rates = []
            attacks = sg.plan_attacks()
            without: dict = {a: 0 for a in sorted(set(attacks.values()))}   # one Windows attack's capture lost
            for s in range(seeds):
                results = sg._grade(cases, [sg.rl.correlate(sg._shuffled(c, s))[0] for c in cases])[0]
                metrics = cl.shuffle_collapsed(base, cl.combine(results))["metrics"].values()
                rates.append((all(m["ok"] for m in metrics), max(m["shuffled"] or 0 for m in metrics)))
                if label != "network alone":
                    for a in without:
                        left = [cl.combine([r for r in rs if attacks.get(r["storyline"]) != a])
                                for rs in (sg._grade(cases, links)[0], results)]
                        without[a] += cl.shuffle_collapsed(*left)["ok"]
            print(f"SIMULATED {name}, {label}: {base['matched']} of {base['n_gradable']} links, {base['n_predicted']} drawn; "
                  f"key_shuffle collapses at {sum(ok for ok, _ in rates)} of {seeds} seeds, worst rate "
                  f"{max(r for _, r in rates)}"
                  f"{f'; with one Windows attack missing {without}' if label != 'network alone' else ''}", flush=True)


def test_forged_keys(tmp: Path):
    convs = conversations(2, 4, 3, udp=(2,))
    good, _ok, case = alone(sg.load_network(write(tmp / "good", zeek_logs(convs), truth_doc(convs)), 0))
    n = good["pooled"]["n_gradable"]
    check((n, good["pooled"]["matched"], good["pooled"]["n_predicted"]) == (16, 16, 16), f"baseline ({good['pooled']})")
    forged = {
        # the key moves to the next connection in every round: every joined pair is from two conversations
        "moving": (lambda c, r, t: f"{c['s']}-dns{(c['conn'] + r) % 4}", 0, 16),
        # two connections swap keys in the last round only: 2 of the 8 links of each storyline go wrong
        "late_swap": (lambda c, r, t: f"{c['s']}-dns{c['conn'] ^ 1 if r == 2 and c['conn'] < 2 else c['conn']}", 12, 16),
        # one key for a whole client: 12 bursts give 11 joined neighbours, each from two connections
        "one_key": (lambda c, r, t: f"{c['s']}", 0, 22),
        # a new key for every record: nothing to join
        "all_new": (lambda c, r, t: f"{c['key']}{t}", 0, 0),
    }
    for name, (key_of, matched, predicted) in forged.items():
        r, _ok, c2 = alone(sg.load_network(write(tmp / name, zeek_logs(convs, key_of), truth_doc(convs)), 0))
        p = r["pooled"]
        check((p["n_gradable"], p["matched"], p["n_predicted"]) == (n, matched, predicted),
              f"NEGATIVE: forged keys ({name}) grade wrong ({p})")
        check(p["per_basis"]["network_flow"]["predicted"] == predicted, f"the basis counts every wrong link ({name})")
        check(c2["truth"] == case["truth"], f"forging the key ({name}) changes no truth link")


def test_port_reuse(tmp: Path):
    """Storyline 3 uses each source port for two connections; a sensor id that spans both joins two conversations."""
    convs = [c for c in conversations(3, 4, 2) if c["s"] == 3]
    ports = {(c["a"][1]) for c in convs if c["queries"]}
    check(len(ports) == 2, "4 connections over 2 source ports")
    r, _ok, _c = alone(sg.load_network(write(tmp / "reuse", zeek_logs(convs), truth_doc(convs)), 0))
    check((r["pooled"]["n_gradable"], r["pooled"]["matched"], r["pooled"]["n_predicted"]) == (4, 4, 4),
          f"a reused port stays two conversations ({r['pooled']})")
    r, _ok, _c = alone(sg.load_network(write(tmp / "reuse_id", zeek_logs(
        convs, lambda c, r, t: f"port-{c['a'][1]}"), truth_doc(convs)), 0))
    check((r["pooled"]["n_gradable"], r["pooled"]["matched"], r["pooled"]["n_predicted"]) == (4, 4, 6),
          f"NEGATIVE: an id reused with the port gives 2 wrong links ({r['pooled']})")


def test_two_sensors(tmp: Path):
    """Suricata's records keyed by flow_id, with Zeek's conn.log for the refused ports: a second sensor on the same plan.
    Both sensors' DNS records in ONE run share the rule's window, so a step names two sensors and is not gradable."""
    convs = conversations(2, 4, 3)
    logs = {"eve.json": eve_log(convs), "conn.log": zeek_logs(convs)["conn.log"]}
    r, ok, _c = alone(sg.load_network(write(tmp / "suricata", logs, truth_doc(convs)), 0))
    check((r["pooled"]["n_gradable"], r["pooled"]["matched"], r["pooled"]["n_predicted"]) == (24, 24, 24) and ok,
          f"Suricata: one more link per connection, from the signature to the first burst ({r['pooled']})")
    both, _ok, _c = alone(sg.load_network(write(tmp / "mixed", {**logs, **zeek_logs(convs)}, truth_doc(convs)), 0))
    check(both["not_gradable_steps"].get("several_sensors", 0) > 0 and both["pooled"]["n_gradable"] < 24,
          f"two sensors on one tenant spoil each other's steps ({both['not_gradable_steps']}, {both['pooled']})")


def test_fail_closed(tmp: Path):
    convs = conversations(2, 2, 3)
    logs, doc = zeek_logs(convs), truth_doc(convs)

    def run(name, truth):
        return sg.grade_set([], [sg.load_network(write(tmp / name, logs, truth), 0)])

    base = run("base", doc)["pooled"]
    check((base["n_gradable"], base["matched"]) == (8, 8), f"baseline ({base})")
    for name, truth in (("missing", None), ("refused", {**doc, "flow_id": 1})):
        r = run(name, truth)
        check(r["pooled"]["n_gradable"] == 0 and r["pooled"]["matched"] == 0 and r["pooled"]["n_predicted"] == 8
              and r["storylines"] == {} and set(r["not_gradable_steps"]) == {"no_truth_file"},
              f"NEGATIVE: {name} truth grades nothing and credits nothing ({r['pooled']}, {r['not_gradable_steps']})")
        check(r["network_captures"][0]["truth"]["status"].startswith(name), f"the result says the truth is {name}")
    r = run("unlisted", {**doc, "storylines": ["FBLAB-N1"]})
    check(set(r["storylines"]) == {"FBLAB-N1"} and r["pooled"]["n_gradable"] == 4 and r["pooled"]["matched"] == 4
          and r["outside"] == {"wrong_links": 0, "correct_not_counted": 4} and r["not_gradable_steps"]["unknown_storyline"] > 0,
          f"NEGATIVE: a marker the file does not list gives no credit ({r['outside']}, {r['pooled']})")
    twin = next(c for c in doc["conversations"] if c["id"] == "1-dns0")
    r = run("ambiguous", {**doc, "conversations": doc["conversations"] + [{**twin, "id": "again"}]})
    check(r["pooled"]["n_gradable"] == 6 and r["pooled"]["matched"] == 6 and r["outside"]["wrong_links"] == 2
          and r["not_gradable_steps"]["ambiguous_conversation"] == 3,
          f"NEGATIVE: a record that fits two conversations is not gradable, and links onto it are wrong ({r})")
    r = run("gone", {**doc, "conversations": [c for c in doc["conversations"] if c is not twin]})
    check(r["pooled"]["n_gradable"] == 6 and r["outside"]["wrong_links"] == 2
          and r["not_gradable_steps"]["no_conversation"] == 3, f"NEGATIVE: a conversation the truth lacks ({r['outside']})")


def test_truth_file():
    good = truth_doc(conversations(1, 1, 1))
    conv = good["conversations"][0]

    def refused(doc) -> bool:
        try:
            nt.parse_truth(doc if isinstance(doc, str) else json.dumps(doc))
        except nt.TruthError:
            return True
        return False

    check(not refused(good), "the documented format is accepted")
    for name, doc in {
        "not JSON": "{", "not an object": "[]", "other schema": {**good, "schema": "x"},
        "missing field": {k: v for k, v in good.items() if k != "simulated"},
        "sensor id": {**good, "conversations": [{**conv, "uid": "Cabc"}]},
        "repeated id": {**good, "conversations": [conv, conv]},
        "bad port": {**good, "conversations": [{**conv, "a": ["192.0.2.1", True]}]},
        "bad address": {**good, "conversations": [{**conv, "a": ["host", 1]}]},
        "same endpoint twice": {**good, "conversations": [{**conv, "a": conv["b"]}]},
        "time backwards": {**good, "conversations": [{**conv, "last_ms": conv["first_ms"] - 1}]},
        "bad marker": {**good, "storylines": ["attack"]}, "a Windows marker": {**good, "storylines": ["FBLAB-S1"]},
        "no reader": {**good, "source": {"sha256": "0" * 64, "reader": ""}},
        "repeated JSON key": json.dumps(good)[:-1] + ', "simulated": false}',
    }.items():
        check(refused(doc), f"NEGATIVE: a truth file with {name} is refused")
    truth = nt.parse_truth(json.dumps(good))
    row = {"ts": conv["first_ms"] / 1000, "id.orig_h": conv["b"][0], "id.orig_p": conv["b"][1], "id.resp_h": conv["a"][0],
           "id.resp_p": conv["a"][1], "proto": "TCP"}
    check(truth.label(nt.seen("zeek_json", row))[0].id == conv["id"], "direction and case do not matter")
    late = {**row, "ts": (conv["last_ms"] + nt.TIME_SLACK_MS + 1) / 1000}
    check(truth.label(nt.seen("zeek_json", late)) == (None, "no_conversation"), "a time outside the slack does not match")
    check(truth.label(nt.seen("zeek_json", {**row, "id.orig_p": None}))[0] is None, "a record without a port has no label")


def test_one_template_is_one_storyline(tmp: Path):
    """Five runs of one template are one storyline, and a run the plan gives no attack is no storyline at all."""
    doc = json.loads(sg.PLAN.read_text(encoding="utf-8"))
    five = kit.RUNS[0]
    nodes = kit.storyline_nodes   # FBLAB-S1's tree under five markers
    folder = kit.build_capture(tmp / "five", "KITHOST-A", churn_units=0, deep_chains=0, swap_shapes=False, storylines=5,
                               nodes=lambda n: [{**x, "args": x["args"].replace("FBLAB-S1", f"FBLAB-S{n}")
                                                 .replace("fblabs1", f"fblabs{n}")} for x in nodes(1)])[0]
    cap = windows(folder)
    real, plan = sg.PLAN, tmp / "plan.json"

    def graded(runs):
        doc["storylines"].update(count=len(runs), runs=runs)
        plan.write_text(json.dumps(doc), encoding="utf-8")
        cap["meta"].update(plan_sha256=g._sha256(plan),
                           attacks={f"FBLAB-S{i}": a for i, a in enumerate(runs, 1)})   # recorded with that plan
        return sg.grade([cap], [])

    try:
        sg.PLAN = plan
        res, lost = graded([five] * 5), graded([five] * 4 + ["no-such-attack"])
    finally:
        sg.PLAN = real
    check(len(res["counted_storylines"]) == 1 and "storylines contributing 1 < 4" in res["gate"]["reasons"],
          f"five runs of one template are ONE storyline ({res['counted_storylines']})")
    check(len(lost["counted_storylines"]) == 1 and set(lost["storylines"]) == {f"FBLAB-S{i}" for i in range(1, 5)}
          and lost["not_gradable_steps"].get("unknown_storyline", 0) > 0,
          f"NEGATIVE: a run without a mapped attack is not a storyline ({lost['counted_storylines']})")


def test_process_split(folder: Path):
    records = windows(folder)["records"]
    known = sg.plan_markers()

    def split(recs, names=known):
        return sg.process_storylines(recs, g.audit_truth(recs), names)

    base = split(records)
    check({m for m, _ in base.values() if m} == set(known) and len(known) == len(kit.RUNS), f"every run is found ({known})")
    check({k: m for k, (m, _) in base.items() if m} == kit.storyline_of(records, g.audit_truth(records)),
          "the split agrees with the one the capture kit's test makes on its own")
    check(base == split([r for r in records if r["rec"].get("Channel") == g.SECURITY]), "the split reads no Sysmon record")
    r = split(records, known - {"FBLAB-S2"})
    check(not any(m == "FBLAB-S2" for m, _ in r.values()) and any(w == "unknown_storyline" for _, w in r.values()),
          "NEGATIVE: a marker the plan does not name is not gradable")
    recs = json.loads(json.dumps(records).replace("FBLAB-S2 storyline root", "FBLAB-S1 storyline root"))
    r = split(recs)
    check(not any(m == "FBLAB-S1" for m, _ in r.values()) and any(w == "storyline_marker_used_twice" for _, w in r.values()),
          "NEGATIVE: one marker on two roots is not gradable")
    recs = json.loads(json.dumps(records))
    inner = next(r for r in recs if g._is(r, g.SECURITY, 4688) and "schtasks" in g._ed(r)["NewProcessName"])
    g._ed(inner)["CommandLine"] = "cmd.exe /d /c echo FBLAB-S4 storyline root>nul"
    check(split(recs)[g._key(inner)] == (None, "several_storyline_roots"), "NEGATIVE: a root under a root is not gradable")


def test_which_counts(tmp: Path, folder: Path):
    """One capture of each basis counts, the first complete one; the plan is the one it was recorded with."""
    small = dict(churn_units=0, deep_chains=0, swap_shapes=False)
    later = windows(kit.build_capture(tmp / "later", "KITHOST-B", started_min=60, **small)[0])
    broken = kit.build_capture(tmp / "broken", "KITHOST-C", started_min=-60, storylines=2, **small)[0]
    (broken / "DONE.txt").unlink()
    (tmp / "empty").mkdir()
    convs = conversations(**PLAN_NET)
    zeek = zeek_logs(convs)
    nets = [sg.load_network(write(tmp / name, logs, truth_doc(convs)), 0) for name, logs in (
        ("zeek-run", zeek), ("suricata-run", {"eve.json": eve_log(convs, signature=False), "conn.log": zeek["conn.log"]}))]
    win = windows(folder)
    res = sg.grade([later, win, windows(broken), windows(tmp / "empty")], nets)
    rows = {r["capture"]: (r["state"].split(":")[0], r["counted"]) for r in res["captures"]}
    check(rows == {folder.name: ("complete", True), "later": ("complete", False), "broken": ("incomplete", False),
                   "empty": ("incomplete", False), "zeek-run": ("complete", True), "suricata-run": ("Suricata run", False)},
          f"the first complete capture of each basis counts, every attempt is listed ({rows})")
    others = [o["capture"] for o in res["other_captures"]]
    check(res["pooled"]["n_gradable"] == sum(sg.planned_links().values()) and len(res["process_captures"]) == 1
          and others == ["broken", "later", "suricata-run"] and res["captures"][0]["capture"] == "broken"
          and res["captures"][0]["started_utc"], f"nothing is pooled with them ({res['pooled']['n_gradable']}, {others})")

    for name, meta in (("another plan", {"plan_sha256": "0" * 64}), ("no plan hash", {"plan_sha256": ""}),
                       ("a renamed run", {"attacks": {**win["meta"]["attacks"], "FBLAB-S1": "persistence"}})):
        why = refused(lambda: sg.grade([{**win, "meta": {**win["meta"], **meta}}, later], []))
        check("must not change" in why, f"NEGATIVE: {name} on the first complete capture is refused ({why})")
    real, plan = sg.PLAN, tmp / "renamed.json"
    plan.write_text(real.read_text(encoding="utf-8").replace('"takeover"', '"takeover-2"'), encoding="utf-8")
    try:
        sg.PLAN = plan
        why = refused(lambda: sg.grade([win], []))
    finally:
        sg.PLAN = real
    check("must not change" in why, f"NEGATIVE: a plan edited after recording is refused ({why})")

    rotated = write(tmp / "rotated", {**zeek, "dns.2.log": zeek["dns.log"][:1]}, truth_doc(convs))
    why = refused(lambda: sg.load_network(rotated, 0))
    check("dns.2.log" in why, f"NEGATIVE: a summed file of an unknown name is refused ({why})")


def test_refusals(tmp: Path, folder: Path):
    """Ties, captures from before the plan or without workload.json, and damaged ones."""
    small = dict(churn_units=0, deep_chains=0, swap_shapes=False)
    win = windows(folder)
    later = windows(kit.build_capture(tmp / "later", "KITHOST-B", started_min=60, **small)[0])
    convs = conversations(**PLAN_NET)
    zeek, doc = zeek_logs(convs), truth_doc(convs)
    net = sg.load_network(write(tmp / "a-run", zeek, doc), 0)

    def reread(name, sha=None, later_ms=0):   # another reading: one row fewer, so the sensor files differ
        got = sg.load_network(write(tmp / name, {**zeek, "dns.log": zeek["dns.log"][:-1]},
                                    {**doc, "source": {**doc["source"], "sha256": sha or doc["source"]["sha256"]}}), 0)
        t = got["truth"]
        moved = tuple(sg.nt.Conversation(c.id, c.storyline, c.proto, c.ends, c.first_ms + later_ms, c.last_ms + later_ms)
                      for c in t.conversations)
        return {**got, "truth": sg.nt.FlowTruth(t.source_sha256, t.reader, True, t.storylines, moved)}

    for name, other, needle in (("one packet file", reread("b-run", later_ms=60_000), "same packet file"),
                                ("one start time", reread("c-run", sha="1" * 64), "same start time")):
        why = refused(lambda: sg.grade([], [net, other]))
        check(needle in why, f"NEGATIVE: two Zeek captures with {name} are refused ({why})")
    twin = {**later, "meta": {**later["meta"], "started_ms": win["meta"]["started_ms"]}}
    why = refused(lambda: sg.grade([win, twin], []))
    check("same start time" in why, f"NEGATIVE: two Windows captures with one start time are refused ({why})")

    check(PLAN_SINCE == sg._utc_ms("2026-12-23T00:00:00Z"), "the plans date from 2026-12-23")
    old = {**win, "meta": {**win["meta"], "started_ms": PLAN_SINCE - 1, "plan_sha256": "0" * 64}}
    new = {**later, "meta": {**later["meta"], "started_ms": PLAN_SINCE}}
    bare = {**new, "name": "bare", "files": {}, "meta": {**new["meta"], "workload": False, "old_kit": True, "started_ms": None}}
    try:
        sg.PLAN_SINCE_MS = PLAN_SINCE
        res = sg.grade([old, new, bare], [net])
    finally:
        sg.PLAN_SINCE_MS = 0
    rows = [(r["state"], r["counted"]) for r in res["captures"]]
    check(rows == [(sg.BEFORE_PLAN, False), ("complete", True), ("no workload.json, not graded", False),
                   (sg.BEFORE_PLAN, False)] and res["other_captures"] == [],
          f"NEGATIVE: captures from before the plan or without workload.json are listed, never counted ({rows})")

    for name, edit in (("unreadable", lambda line: hashlib.sha256(b"{").hexdigest() + line[64:]), ("unlisted", None)):
        cut = kit.build_capture(tmp / name, "KITHOST-D", started_min=-60, **small)[0]
        if edit:
            (cut / "workload.json").write_bytes(b"{")
        lines = (cut / "SHA256SUMS.txt").read_text(encoding="utf-8-sig").splitlines()
        lines = [edit(x) if edit else "" for x in lines if x.endswith("workload.json")] + [
            x for x in lines if not x.endswith("workload.json")]
        (cut / "SHA256SUMS.txt").write_text("\n".join(x for x in lines if x) + "\n", encoding="utf-8")
        cap = windows(cut)
        why = refused(lambda: sg.grade([cap, later], []))
        check(cap["checksums_ok"] and "damaged" in why,
              f"NEGATIVE: a complete new-kit capture with workload.json {name} stops the run ({why})")

    broken = kit.build_capture(tmp / "broken", "KITHOST-C", started_min=120, **small)[0]
    with (broken / "records.ndjson").open("a", encoding="utf-8") as f:
        f.write("\n")
    bad = windows(broken)
    res = sg.grade([win, bad], [])
    check([(r["state"], r["counted"]) for r in res["captures"]] == [("complete", True), (sg.DAMAGED, False)]
          and res["other_captures"] == [], f"a damaged later capture is listed and not graded ({res['captures']})")
    earlier = {**bad, "meta": {**bad["meta"], "started_ms": 0}}
    for name, given in (("alone", [bad]), ("the earlier one", [later, earlier])):
        why = refused(lambda: sg.grade(given, []))
        check("damaged" in why, f"NEGATIVE: a damaged capture that would count ({name}) stops the run ({why})")


def test_cli(tmp: Path, windows: Path, network: Path):
    out = tmp / "out.json"

    def run(*args) -> tuple:
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = sg.main([str(a) for a in args])
        return code, err.getvalue()

    check(run("--network", network, "--out", out)[0] == 0 and json.loads(out.read_text())["schema"] == sg.SCHEMA,
          "the CLI writes the aggregate")
    text = out.read_text().lower()
    check(not any(s in text for s in ("192.0.2.", "198.51.100.", ".example")), "no address or name in the output")
    copy = write(tmp / "copy", {}, None)
    for p in network.iterdir():
        (copy / p.name).write_bytes(p.read_bytes())
    code, err = run("--network", network, "--network", copy)
    check(code == 2 and "twice" in err, f"NEGATIVE: one capture given twice is refused ({code}, {err})")
    doc = json.loads((copy / sg.TRUTH_FILE).read_text())
    leaky = write(tmp / "leaky", {n: [json.loads(x) for x in (copy / n).read_text().splitlines()] for n in
                                  ("conn.log", "dns.log")}, {**doc, "source": {**doc["source"], "reader": f"on {RESOLVER}"}})
    check(run("--network", leaky, "--out", tmp / "leak.json")[0] == 3 and not (tmp / "leak.json").exists(),
          "NEGATIVE: an address in the output is refused")
    with (copy / "dns.log").open("a", encoding="utf-8") as f:
        f.write("\n")
    check(run("--network", copy)[0] == 2, "NEGATIVE: a changed byte is refused")
    (copy / sg.TRUTH_FILE).unlink()
    check(not sg.load_network(copy, 0)["checksums_ok"], "NEGATIVE: a listed file that is gone is refused")
    check(run("--capture", tmp / "nothing")[0] == 2, "a folder without records is refused")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=0, help="also sweep key_shuffle over this many seeds (minutes)")
    n_seeds = ap.parse_args().seeds
    test_truth_file()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        win = windows_capture(root)
        test_one_template_is_one_storyline(root)
        test_process_split(win)
        test_gate(root, win)
        test_shuffle_margin(root, win)
        (root / "counts").mkdir()
        test_which_counts(root / "counts", win)
        (root / "refusals").mkdir()
        test_refusals(root / "refusals", win)
        for i, test in enumerate((test_forged_keys, test_port_reuse, test_two_sensors, test_fail_closed)):
            (root / str(i)).mkdir()
            test(root / str(i))
        if n_seeds:
            seed_sweep(root, win, n_seeds)
    if FAILS:
        for f in FAILS:
            print("FAIL:", f.encode("ascii", "replace").decode())
        sys.exit(1)
    print("[OK] storyline gate, SIMULATED captures only: both bases clear the gate, forged flow keys grade wrong, "
          "shuffled keys collapse, and a missing, refused, ambiguous or unlisted truth is never counted as correct")
