"""The network lab (lab/network) without Docker. EVERY PACKET AND SENSOR ROW HERE IS MADE UP.

  * the packet reader reads a good file and refuses a cut, damaged, swapped, foreign or unfinished one;
  * a simulated run of the whole plan passes ``check.py`` and the grader accepts what it wrote;
  * a trial can never count; unpinned images are refused; ``compose.yml`` has no way out of the lab.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile

from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
for p in (HERE, HERE / "traffic", HERE.parents[1] / "eval" / "real"):
    sys.path.insert(0, str(p))

import check  # noqa: E402
import client  # noqa: E402
import network_truth as nt  # noqa: E402
import pcap_truth as pt  # noqa: E402
import plan  # noqa: E402
import start  # noqa: E402
import storyline_gate as sg  # noqa: E402

FAILS: list = []
T0 = 1_768_471_200          # 2026-01-15 10:00:00 UTC, a full minute, in the past (ws4 drops future times)
SYN, FIN, RST, PSH, ACK = 0x02, 0x01, 0x04, 0x08, 0x10


def ok(cond, msg):
    if not cond:
        FAILS.append(msg)


def frame(proto, src, sport, dst, dport, flags=0, seq=0, payload=b""):
    if proto == "tcp":
        body = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 8192, 0, 0) + payload
    else:
        body = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    head = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0x4000, 64, 6 if proto == "tcp" else 17, 0,
                                 bytes(map(int, src.split("."))), bytes(map(int, dst.split(".")))))
    total = sum(struct.unpack("!10H", head))
    total = (total & 0xFFFF) + (total >> 16)
    head[10:12] = struct.pack("!H", ~((total & 0xFFFF) + (total >> 16)) & 0xFFFF)
    return b"\x00" * 12 + b"\x08\x00" + bytes(head) + body


def pcap(rows) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
    for t_ms, f in sorted(rows, key=lambda r: r[0]):
        out += struct.pack("<IIII", t_ms // 1000, t_ms % 1000 * 1000, len(f), len(f)) + f
    return out


def tcp(client_end, server_end, t_ms, queries=(), close_ms=None):
    """One connection: handshake, the queries (``(ms, name)``), FIN from both sides."""
    c, s, isn = client_end, server_end, t_ms & 0xFFFF_FFFF   # a fresh initial number per connection
    rows = [(t_ms, frame("tcp", *c, *s, SYN, isn)), (t_ms, frame("tcp", *s, *c, SYN | ACK, 900))]
    seq = isn + 1
    for n, (t, name) in enumerate(queries):
        data = client.message(n, name, True)
        rows.append((t, frame("tcp", *c, *s, PSH | ACK, seq, data)))
        seq += len(data)
    end = close_ms or t_ms + 5
    return rows + [(end, frame("tcp", *c, *s, FIN | ACK, seq)), (end, frame("tcp", *s, *c, FIN | ACK, 901))]


def simulate(mode: str) -> tuple:
    """The whole plan as packets, and the Zeek rows a sensor would write for them."""
    rows, conn, dns, base, n = [], [], [], T0 * 1000, 0
    for i, p in enumerate(plan.conversations(mode)):
        c, s = (plan.CLIENTS[p["role"]], p["sport"]), (p["server"], p["dport"])
        queries = []
        for ms, kind, _slot in p["events"]:
            n += 1
            turn = len(queries) if kind == "background" else n
            queries.append((base + ms, plan.query_name(p["role"], kind, turn,
                                                       hashlib.sha256(str(n).encode()).hexdigest()[:12])))
        if "at" in p:
            first = last = base + p["at"]
            rows += [(first, frame("tcp", *c, *s, SYN, 7)), (first, frame("tcp", *s, *c, RST | ACK, 0))]
        elif p["proto"] == "udp":
            first, last = queries[0][0], queries[-1][0]
            rows += [(t, frame("udp", *c, *s, payload=client.message(k, q, False))) for k, (t, q) in enumerate(queries)]
        else:
            first, last = queries[0][0] - 2000, queries[-1][0] + 1000
            rows += tcp(c, s, first, queries, last)
        ids = {"uid": f"C{i:05d}", "id.orig_h": c[0], "id.orig_p": c[1], "id.resp_h": s[0], "id.resp_p": s[1],
               "proto": p["proto"]}
        conn.append({"ts": first / 1000, **ids, "duration": (last - first) / 1000,
                     "conn_state": "REJ" if "at" in p else "SF"})
        dns += [{"ts": t / 1000, **ids, "trans_id": 7, "query": q, "qtype_name": "TXT"} for t, q in queries]
    return pcap(rows), conn, dns


def run_folder(root: Path, name: str, mode: str, data: bytes, conn: list, dns: list, dropped: int = 0) -> Path:
    run = root / name
    for sub in ("raw", "zeek-out", "suricata-out"):
        (run / sub).mkdir(parents=True)
    (run / "raw" / "capture.pcap").write_bytes(data)
    (run / "raw" / "metadata.json").write_text(json.dumps({"mode": mode, "t0": T0}), encoding="utf-8")
    (run / "raw" / "clients.log").write_text("".join(f"x | DONE {r}\n" for r in plan.CLIENTS), encoding="utf-8")
    (run / "raw" / "tcpdump.log").write_text(f"9 packets captured\n{dropped} packets dropped by kernel\n",
                                             encoding="utf-8")
    for log, rows in (("conn.log", conn), ("dns.log", dns)):
        (run / "zeek-out" / log).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (run / "suricata-out" / "eve.json").write_text("", encoding="utf-8")
    return run


def test_reader():
    n1, srv = (plan.CLIENTS["n1"], 40_000), (plan.SERVER_1, 53)
    base = T0 * 1000
    one = tcp(n1, srv, base, [(base + 1, "a.fblab-n1.example")])
    good = pcap(one + tcp(n1, srv, base + 9000) + tcp((n1[0], 40_001), srv, base + 100))
    convs = pt.conversations(good)
    ok(len(convs) == 3 and [c["key"][2] for c in convs] == [40_000, 40_001, 40_000],
       "two connections with one address pair, and a reused port, are separate conversations")
    ok(convs[0]["queries"] == [(base + 1, "a.fblab-n1.example")], "the query is read from the packets")
    doc = pt.truth_document(good, convs)
    ok(nt.parse_truth(json.dumps(doc)).storylines == {"FBLAB-N1"} and doc["simulated"] is False,
       "network_truth accepts the document")
    again = one[:3] + [(base + 2, one[2][1])] + one[3:]
    ok(len(pt.conversations(pcap(again))[0]["queries"]) == 1, "a retransmission is not read twice")

    flipped = bytearray(pcap(one))
    flipped[24 + 16 + 14 + 8] ^= 1   # the TTL of the first packet
    bad = {
        "cut record header": good[:24 + 7],
        "cut packet": good[:-3],
        "pcapng": b"\x0a\x0d\x0d\x0a" + good[4:],
        "damaged header": bytes(flipped),
        "swapped direction": pcap([(base, frame("tcp", *srv, *n1, SYN, 1)), (base, frame("tcp", *n1, *srv, RST))]),
        "foreign address": pcap(one + [(base, frame("udp", "10.213.53.77", 1234, *srv, payload=b"x"))]),
        "foreign port": pcap(one + tcp(n1, (plan.SERVER_1, 80), base)),
        "no SYN": pcap(one[2:]),
        "never closed": pcap(one[:-2]),
        "lost packet": pcap(tcp(n1, srv, base, [(base + 1, "a.example"), (base + 2, "b.example")])[:2]
                            + tcp(n1, srv, base, [(base + 1, "a.example"), (base + 2, "b.example")])[3:]),
        "not IPv4": pcap([(base, b"\x00" * 12 + b"\x08\x06" + b"\x00" * 46)]),
        "empty": pcap([]),
    }
    for name, data in bad.items():
        try:
            pt.conversations(data)
            FAILS.append(f"NEGATIVE: the reader accepted: {name}")
        except pt.PcapError:
            pass


def test_planned_capture(tmp: Path):
    ok((len([r for r in plan.CLIENTS if plan.MARKERS[r]]), plan.CONNS, plan.ROUNDS)
       == (sg.NETWORK_PLAN["stories"], sg.NETWORK_PLAN["conns"], sg.NETWORK_PLAN["rounds"])
       and {m for m in plan.MARKERS.values() if m} == set(sg.NETWORK_MARKERS), "the lab plan is the grader's plan")
    data, conn, dns = simulate("capture")
    run = run_folder(tmp, "sim", "capture", data, conn, dns)
    problems = check.check(run, simulated=True)
    ok(problems == [], f"the simulated plan is complete ({problems[:3]})")
    since, sg.PLAN_SINCE_MS = sg.PLAN_SINCE_MS, 0
    try:
        net = sg.load_network(run / "sim-zeek", 0)
        res = sg.grade([], [net])
    finally:
        sg.PLAN_SINCE_MS = since
    links = res["planned_links"]["network_flow"]
    basis = res["pooled"]["per_basis"]["network_flow"]
    ok(res["captures"][0]["state"] == "complete" and res["captures"][0]["counted"], "the grader counts it")
    ok(links["gradable"] == links["planned"] == 36 and basis["recall"]["value"] == 1.0
       and res["pooled"]["precision"]["value"] == 1.0, f"all planned links are gradable and found ({links}, {basis})")

    lost = run_folder(tmp, "lost", "capture", data, conn, dns, dropped=2)
    ok(any("dropped" in p for p in check.check(lost, simulated=True))
       and not (lost / "lost-zeek" / "SHA256SUMS.txt").exists(), "NEGATIVE: a dropped packet leaves no checksums")
    short = [c for c in pt.conversations(data)][1:]
    ok(check.plan_problems(short, "capture", T0 * 1000) != [], "NEGATIVE: a missing conversation is reported")
    ok(check.plan_problems(pt.conversations(data), "capture", T0 * 1000 - 5000) != [], "NEGATIVE: off the clock")


def test_trial(tmp: Path):
    data, conn, dns = simulate("trial")
    run = run_folder(tmp, "trial", "trial", data, conn, dns)
    ok(check.check(run) == [] and "TRIAL" in (run / "TRIAL.txt").read_text(encoding="utf-8"), "a good trial passes")
    ok(not list(run.rglob("network-truth.json")) and not list(run.rglob("SHA256SUMS.txt")),
       "a trial has no truth file and no grader checksums")
    net = sg.load_network(run / "zeek-out", 0)
    ok(sg._network_state(net)[0] != "complete", "the grader never counts a trial")
    split = run_folder(tmp, "split", "trial", data, conn, [dict(r, uid="Cother") for r in dns])
    ok(any("uids" in p for p in check.check(split)), "NEGATIVE: two uids fail the trial")
    bursts = [t for t, kind, _s in plan.conversations("trial")[0]["events"] if kind == "burst"]
    ok(bursts[plan.NAMES_PER_BURST] - bursts[0] == 12 * 60_000, "the two trial bursts are 12 minutes apart")


def test_recipe(tmp: Path):
    try:
        start.images()
        pinned = True
    except ValueError:
        pinned = False
    text = (HERE / "images.env").read_text(encoding="utf-8")
    ok(pinned == ("=nicolaka/netshoot:FILL_IN" not in text and "bind9:FILL_IN" not in text),
       "start refuses while a placeholder is left")
    filled = tmp / "images.env"
    filled.write_text("".join(f"{k}=a/b:1@sha256:{'0' * 64}\n" for k in start.IMAGE_KEYS), encoding="utf-8")
    ok(set(start.images(filled)) == set(start.IMAGE_KEYS), "pinned images are accepted")
    filled.write_text("".join(f"{k}=a/b:latest\n" for k in start.IMAGE_KEYS), encoding="utf-8")
    try:
        start.images(filled)
        FAILS.append("NEGATIVE: an image without a digest was accepted")
    except ValueError:
        pass

    doc = yaml.safe_load((HERE / "compose.yml").read_text(encoding="utf-8"))
    ok(list(doc["networks"]) == ["lab"] and doc["networks"]["lab"]["internal"] is True, "one network, no internet")
    for name, s in doc["services"].items():
        ok(not {"ports", "expose", "privileged", "container_name", "extra_hosts", "devices", "pid"} & set(s),
           f"{name}: no published port, no special access, no fixed container name")
        ok(s.get("network_mode") in (None, "none", "service:recorder"), f"{name}: no host network")
        ok(s["image"].startswith("${") and s["pull_policy"] == "never", f"{name}: pinned image, never pulled")
        ok(all(v.startswith("./") and ".." not in v for v in s.get("volumes", [])), f"{name}: mounts stay in the lab")
        ok(s["labels"] == {"org.fengarde.lab": "network-capture"}, f"{name}: labelled")
    remove = (HERE / "remove.py").read_text(encoding="utf-8")
    ok('"down", "--remove-orphans"' in remove and "--rmi" not in remove, "remove is compose down for this project")


def main() -> int:
    test_reader()
    with tempfile.TemporaryDirectory() as d:
        test_planned_capture(Path(d))
        test_trial(Path(d))
        test_recipe(Path(d))
    for f in FAILS:
        print(f"FAIL: {f}")
    print(f"network lab: {'FAILED' if FAILS else 'ok'} (simulated packets)")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
