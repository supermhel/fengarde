"""The storyline split and the network_flow truth (eval/real/storyline_gate.py, network_truth.py) can say no.

EVERY CAPTURE HERE IS SIMULATED. No sensor, packet or attack is involved: the network half is made-up Zeek and Suricata
rows for a made-up plan (documentation addresses, ``.example`` names), the process half is the simulated kit capture of
``lab/windows/test_capture_kit.py``. A ``pass`` below shows that the tool can reach one; it proves nothing about real
traffic. The result says so itself (``network_truth_simulated``).

Simulated plan per network storyline: 16 refused ports (the second tactic ws8 needs before it opens an incident), then a
DNS tunnel in bursts of 41 new names, one burst every two minutes, on several connections in turn. The checks:

  * both bases together clear the unchanged gate, every planned link is found, ``key_shuffle`` collapses, and a pooled
    result keeps one marker as ONE storyline over two captures;
  * forged flow keys grade wrong: swapped between connections, one key for everything, a new key for every record;
  * a shuffle that cannot collapse (one connection per storyline) fails the gate;
  * the truth is independent of the key: forging it changes no truth link; a truth file that names a sensor id is refused;
  * a reused port: two conversations on one address pair stay two, and a sensor id that joins them is a wrong link;
  * fail closed: no truth file, a refused one, an unlisted marker, an ambiguous conversation, two sensors in one step;
  * process split: unknown, repeated and nested markers are not gradable, and no Sysmon record is read;
  * CLI: a changed byte, one capture given twice and a private string in the output are refused.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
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
RESOLVER, TARGET = "198.51.100.53", "198.51.100.80"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


# ---------------------------------------------------------------------------
# The simulated network capture
# ---------------------------------------------------------------------------
def conversations(stories: int, conns: int, rounds: int) -> list:
    """The made-up plan: conversations with the times of their DNS queries. The connections take turns, one burst each per
    round. Storyline 2 uses UDP; in storyline 3 a second half of the connections starts on the source ports of the first
    half, after those are closed."""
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
            qs = [(r, T0 + (1 + 2 * slot) * MIN + 4_000 + i * 1_200) for r, slot in slots for i in range(41)]
            out.append({"key": f"{s}-dns{c}", "s": s, "conn": c, "proto": "udp" if s == 2 else "tcp",
                        "a": [client, 40_000 + c % turn],
                        "b": [RESOLVER, 53], "first": qs[0][1], "last": qs[-1][1] + 40, "queries": qs})
    return out


def _name(conv: dict, t: int) -> str:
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
        uid = key_of(c, 0, c["first"]) if c["queries"] else c["key"]
        conn.append({"ts": c["first"] / 1000, **ids(c, uid), "duration": (c["last"] - c["first"]) / 1000,
                     "conn_state": "SF" if c["queries"] else "REJ", "history": "ShADadFf" if c["queries"] else "Sr"})
        dns += [{"ts": t / 1000, **ids(c, key_of(c, m, t)), "trans_id": 7, "query": _name(c, t), "qtype_name": "TXT"}
                for m, t in c["queries"]]
    return {"conn.log": conn, "dns.log": dns}


def eve_log(convs: list) -> list:
    """Suricata: one severity-1 alert on each connection's first query, then the DNS requests."""
    def iso(t):
        return nt.datetime.fromtimestamp(t / 1000, tz=kit.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
    out = []
    for c in convs:
        base = {"flow_id": int(_digest(c["key"])[:12], 16), "src_ip": c["a"][0], "src_port": c["a"][1], "dest_ip": c["b"][0],
                "dest_port": c["b"][1], "proto": c["proto"].upper(), "host": "lab-ids"}
        for n, (_m, t) in enumerate(c["queries"]):
            if n == 0:
                out.append({"timestamp": iso(t), "event_type": "alert", **base,
                            "alert": {"signature": "SIMULATED tunnel", "signature_id": 1, "severity": 1}})
            out.append({"timestamp": iso(t), "event_type": "dns", **base, "dns": {
                "version": 3, "type": "request", "queries": [{"rrname": _name(c, t), "rrtype": "TXT"}]}})
    return out


def truth_doc(convs: list, reader: str = "simulated") -> dict:
    return {"schema": nt.SCHEMA, "simulated": True, "source": {"sha256": _digest(str(convs)), "reader": reader},
            "storylines": sorted({f"FBLAB-N{c['s']}" for c in convs}),
            "conversations": [{"id": c["key"], "storyline": f"FBLAB-N{c['s']}", "proto": c["proto"], "a": c["a"],
                               "b": c["b"], "first_ms": c["first"], "last_ms": c["last"]} for c in convs]}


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
def alone(net: dict) -> tuple:
    """One network capture on its own: (result, does its key_shuffle collapse, the case)."""
    case = sg.network_case(net)
    base = sg._grade([case], [sg.rl.correlate(case["alerts"])[0]])[0]
    shuf = sg._grade([case], [sg.rl.correlate(sg._shuffled(case, sg.SHUFFLE_SEED))[0]])[0]
    return sg.grade([], [net]), cl.shuffle_collapsed(cl.combine(base), cl.combine(shuf))["ok"], case


def test_gate(tmp: Path):
    folder, _wl = kit.build_capture(tmp / "windows", "KITHOST-A", churn_units=0, deep_chains=0, swap_shapes=False)
    windows = g.load_capture(folder, 0, "machine-1")
    convs = conversations(4, 4, 3)
    net_folder = write(tmp / "zeek", zeek_logs(convs), truth_doc(convs))
    net = sg.load_network(net_folder, 0)
    check(net["checksums_ok"] and net["truth"] is not None, f"the simulated capture loads ({net['truth_error']})")

    res = sg.grade([windows], [net])
    per = {m: r["n_gradable"] for m, r in res["storylines"].items()}
    pairs = kit.both_alerted_pairs()
    want = {**{f"FBLAB-S{i}": pairs for i in range(1, 6)}, **{f"FBLAB-N{i}": 4 * (3 - 1) for i in range(1, 5)}}
    check(per == want, f"links per storyline are the planned ones ({per} vs {want})")
    p = res["pooled"]
    check(p["precision"]["value"] == 1.0 and p["recall"]["value"] == 1.0, f"every link found, none wrong ({p})")
    check(res["gate"]["verdict"] == "pass" and res["gate"]["claimable_bases"] == ["network_flow", "process_tree"],
          f"SIMULATED data on both bases clears the unchanged gate ({res['gate']})")
    check(res["network_truth_simulated"] is True, "the result says its network truth is simulated")
    print("simulated, both bases:", json.dumps({k: res["gate"][k] for k in ("verdict", "max_storyline_share", "key_shuffle")}))

    only, collapsed, _case = alone(net)
    check(collapsed, "key_shuffle collapses on the network half alone")
    check(only["gate"]["verdict"] == "insufficient_n", "one basis alone is never enough")

    # one connection per storyline: every slot holds the same key, so shuffling changes nothing and the gate says fail
    single = conversations(4, 1, 12)
    one = sg.load_network(write(tmp / "single", zeek_logs(single), truth_doc(single)), 0)
    res1 = sg.grade([windows], [one])
    check(res1["gate"]["verdict"] == "fail" and not res1["gate"]["key_shuffle"]["ok"],
          f"NEGATIVE: one connection per storyline cannot show a collapse ({res1['gate']})")

    test_cli(tmp, folder, net_folder)


def test_forged_keys(tmp: Path):
    convs = conversations(2, 4, 3)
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
        return sg.grade([], [sg.load_network(write(tmp / name, logs, truth), 0)])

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
        "bad marker": {**good, "storylines": ["attack"]}, "no reader": {**good, "source": {"sha256": "0" * 64, "reader": ""}},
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


def test_process_split(tmp: Path):
    folder, _wl = kit.build_capture(tmp / "split", "KITHOST-A", churn_units=0, deep_chains=0, swap_shapes=False)
    records = g.load_capture(folder, 0, "machine-1")["records"]
    known = sg.plan_markers()

    def split(recs, names=known):
        return sg.process_storylines(recs, g.audit_truth(recs), names)

    base = split(records)
    check({m for m, _ in base.values() if m} == set(known) and len(known) == 5, f"the plan's storylines are found ({known})")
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
    test_truth_file()
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for i, test in enumerate((test_gate, test_forged_keys, test_port_reuse, test_two_sensors, test_fail_closed,
                                  test_process_split)):
            (root / str(i)).mkdir()
            test(root / str(i))
    if FAILS:
        for f in FAILS:
            print("FAIL:", f.encode("ascii", "replace").decode())
        sys.exit(1)
    print("[OK] storyline gate, SIMULATED captures only: both bases clear the unchanged gate, forged flow keys grade wrong, "
          "shuffled keys collapse, and a missing, refused, ambiguous or unlisted truth is never counted as correct")
