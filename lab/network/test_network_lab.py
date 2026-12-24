"""The network lab (lab/network) without Docker. EVERY PACKET AND SENSOR ROW HERE IS MADE UP.

  * the packet reader reads a good file and refuses a cut, damaged, swapped, foreign or unfinished one;
  * a simulated run of the whole plan passes ``check.py`` and the grader accepts what it wrote;
  * a trial can never count; unpinned images are refused; ``compose.yml`` has no way out of the lab.
"""
from __future__ import annotations

import contextlib
import functools
import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
for p in (HERE, HERE / "traffic", HERE.parents[1] / "eval" / "real"):
    sys.path.insert(0, str(p))

import baselines  # noqa: E402
import check  # noqa: E402
import client  # noqa: E402
import clockwatch  # noqa: E402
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


def frame(proto, src, sport, dst, dport, flags=0, seq=0, payload=b"", frag=0x4000):
    if proto == "tcp":
        body = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 8192, 0, 0) + payload
    else:
        body = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    head = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, frag, 64, 6 if proto == "tcp" else 17, 0,
                                 bytes(map(int, src.split("."))), bytes(map(int, dst.split(".")))))
    total = sum(struct.unpack("!10H", head))
    total = (total & 0xFFFF) + (total >> 16)
    head[10:12] = struct.pack("!H", ~((total & 0xFFFF) + (total >> 16)) & 0xFFFF)
    return b"\x00" * 12 + b"\x08\x00" + bytes(head) + body


def pcap(rows, magic=0xA1B2C3D4, per_ms=1000, snap=0) -> bytes:
    out = struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 262144, 1)
    for t_ms, f in sorted(rows, key=lambda r: r[0]):
        out += struct.pack("<IIII", t_ms // 1000, t_ms % 1000 * per_ms, len(f), len(f) + snap) + f
    return out


def tcp(client_end, server_end, t_ms, queries=(), close_ms=None):
    """One connection: handshake, the queries (``(ms, name)``), FIN from both sides."""
    c, s, isn = client_end, server_end, t_ms & 0xFFFF_FFFF   # a fresh initial number per connection
    sisn = (isn * 7 + 900) & 0xFFFF_FFFF
    rows = [(t_ms, frame("tcp", *c, *s, SYN, isn)), (t_ms, frame("tcp", *s, *c, SYN | ACK, sisn))]
    seq = isn + 1
    for n, (t, name) in enumerate(queries):
        data = client.message(n, name, True)
        rows.append((t, frame("tcp", *c, *s, PSH | ACK, seq, data)))
        seq += len(data)
    end = close_ms or t_ms + 5
    return rows + [(end, frame("tcp", *c, *s, FIN | ACK, seq)), (end, frame("tcp", *s, *c, FIN | ACK, sisn + 1))]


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


IMAGES = {k: f"a/b:1@sha256:{n * 64}" for n, k in zip("12", check.IMAGE_KEY.values())}


def run_folder(root: Path, name: str, mode: str, data: bytes, conn: list, dns: list, *, dropped: int = 0,
               iface: int = 0, clients: str = "", codes: tuple = (0, 0), sensors: bool = True) -> Path:
    """A run as ``start.py`` leaves it, sealed."""
    run = root / name
    (run / "raw").mkdir(parents=True)
    (run / "raw" / "capture.pcap").write_bytes(data)
    (run / "raw" / "metadata.json").write_text(
        json.dumps({"mode": mode, "t0": T0, "plan_sha256": check.plan_sha256(), "images": IMAGES}), encoding="utf-8")
    (run / "raw" / "clients.log").write_text(
        clients or "".join(f"x | DONE {r}\n" for r in plan.CLIENTS), encoding="utf-8")
    (run / "raw" / "tcpdump.log").write_text(
        f"9 packets captured\n{dropped} packets dropped by kernel\n{iface} packets dropped by interface\n",
        encoding="utf-8")
    check.seal_raw(run)
    if sensors:
        logs = {"zeek": {"conn.log": conn, "dns.log": dns}, "suricata": {"eve.json": [flow_end(data)]}}
        add_pass(run, 1, logs, dict(zip(logs, codes)))
    return run


def flow_end(data: bytes, early_s: int = 0) -> dict:
    end = max(t for t, _f in pt.packets(data)) / 1e6 - early_s
    return {"event_type": "flow", "flow": {
        "end": datetime.fromtimestamp(end, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")}}


def add_pass(run: Path, n: int, logs: dict, codes: dict, image: str = "") -> Path:
    pas = run / "sensors" / str(n)
    for sensor, files in logs.items():
        (pas / sensor).mkdir(parents=True)
        for log, rows in files.items():
            (pas / sensor / log).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        if codes[sensor] is not None:
            (pas / f"{sensor}.exit").write_text(f"{codes[sensor]}\n", encoding="ascii")
        key = check.IMAGE_KEY[sensor]
        (pas / f"{sensor}.image").write_text(f"{image or IMAGES[key]}\n", encoding="utf-8")
    check.seal_pass(pas)
    return pas


def refused(name: str, data: bytes):
    try:
        pt.conversations(data)
        FAILS.append(f"NEGATIVE: the reader accepted: {name}")
    except pt.PcapError:
        pass


def test_reader_edges():
    c, s = (plan.CLIENTS["n1"], 40_000), (plan.SERVER_1, 53)
    base = T0 * 1000
    one = tcp(c, s, base, [(base + 1, "a.example")], base + 5)
    ns = pt.conversations(pcap(one, magic=0xA1B23C4D, per_ms=1_000_000))[0]
    ok((ns["first_us"], ns["last_us"]) == (base * 1000, (base + 5) * 1000), "a nanosecond file has the same times")

    a, b = client.message(1, "a.example", True), client.message(2, "b.example", True)
    hello = tcp(c, s, base, [], base + 9)
    isn, sisn = base & 0xFFFF_FFFF, (base * 7 + 900) & 0xFFFF_FFFF

    def data(t, seq, payload):
        return (t, frame("tcp", *c, *s, PSH | ACK, seq, payload))

    def stream(*segments, length):
        fin = [(base + 9, frame("tcp", *c, *s, FIN | ACK, isn + 1 + length)),
               (base + 9, frame("tcp", *s, *c, FIN | ACK, sisn + 1))]
        return pcap(hello[:2] + list(segments) + fin)

    def names(packets):
        return [q for _t, q in pt.conversations(packets)[0]["queries"]]

    ok(names(stream(data(base + 1, isn + 1, a + b), length=len(a + b))) == ["a.example", "b.example"],
       "several DNS messages in one segment")
    ok(names(stream(data(base + 1, isn + 1, a), data(base + 2, isn + 1 + len(a) - 4, a[-4:] + b),
                    length=len(a + b))) == ["a.example", "b.example"], "a partly repeated segment is read once")

    again = tcp(c, s, base + 100, [(base + 101, "c.example")])
    syn, synack = one[0], one[1]
    refused("fragment", pcap([(base, frame("udp", plan.CLIENTS["background"], 50_000, *s,
                                           payload=client.message(1, "www.example", False), frag=0x2000))]))
    refused("snapped record", pcap(one, snap=1))
    refused("second SYN", pcap([*one[:2], (base, frame("tcp", *c, *s, SYN, isn + 5)), *one[2:]]))
    refused("reopened port without its SYN", pcap(one + again[1:]))
    refused("reopened port without SYN and SYN-ACK", pcap(one + again[2:]))
    refused("a repeated initial number", pcap(one + [(base + 100, syn[1]), (base + 100, synack[1]), *one[3:]]))
    refused("a second SYN-ACK with another number",
            pcap([*one[:2], (base, frame("tcp", *s, *c, SYN | ACK, sisn - 7)), *one[2:]]))
    refused("no SYN-ACK", pcap([one[0], *one[2:]]))
    refused("an old initial number after data", pcap([*one[:3], (base + 2, syn[1]), *one[3:]]))
    igmp = bytearray(frame("udp", "10.213.53.1", 0, "224.0.0.22", 0))   # what the host's bridge sends when it comes up
    igmp[14 + 9], igmp[14 + 10:14 + 12] = 2, struct.pack("!H", struct.unpack_from("!H", igmp, 24)[0] + 15)
    refused("IGMP", pcap([(base, bytes(igmp)), *one]))
    refused("other multicast of the host, here mDNS: the recorder keeps it, so it costs the run",
            pcap([(base, frame("udp", "10.213.53.1", 5353, "224.0.0.251", 5353, payload=b"x" * 12)), *one]))
    refused("before the first number", pcap([*one[:2], data(base + 1, isn - 20, b"x" * 10), *one[2:]]))


def test_design_numbers():
    """plan.py and the servers against the numbers of the design note, section 4."""
    convs = plan.conversations("capture")
    for role in ("n1", "n2", "n3"):
        mine = [p for p in convs if p["role"] == role]
        scans, tunnels = [p for p in mine if "at" in p], [p for p in mine if "at" not in p]
        ok(len({p["dport"] for p in scans}) == 16 and max(p["at"] for p in scans) < 60_000, "16 closed ports, one minute")
        ok(len(tunnels) == 6, "six connections")
        starts = []
        for p in tunnels:
            bursts: dict = {}
            for ms, kind, k in p["events"]:
                if kind == "burst":
                    bursts.setdefault(k, []).append(ms)
            ok(len(bursts) == 3 and all(41 <= len(v) <= 45 and min(v) // 60_000 == max(v) // 60_000
                                        for v in bursts.values()), "3 bursts of 41 to 45 names inside one minute")
            starts += [min(v) for v in bursts.values()]
            keeps = [(ms, k) for ms, kind, k in p["events"] if kind == "keep"]
            ok([k for _m, k in keeps] == list(range(min(bursts), max(bursts) + 1))
               and all((ms - plan.slot_ms(k)) > 65_000 for ms, k in keeps), "a fixed name per open slot, after 65 s")
        starts.sort()
        ok({b - a for a, b in zip(starts, starts[1:])} == {120_000}, "one burst per client every 2 minutes")
        queries = sorted((ms, i) for i, p in enumerate(tunnels) for ms, _k, _s in p["events"])
        owner = dict(queries)
        ok(not [1 for t in starts for ms, i in queries if t <= ms < t + 65_000 and i != owner[t]],
           "no other connection asks within 65 s of a burst")
    servers = [p["server"] for p in convs if p["role"] == "n2" and "at" not in p]
    ok(sorted(servers.count(x) for x in set(servers)) == [3, 3], "N2: two DNS servers, three connections each")
    n3 = [p for p in convs if p["role"] == "n3" and "at" not in p]
    by_port = {port: [p for p in n3 if p["sport"] == port] for port in {p["sport"] for p in n3}}
    ok(len(by_port) == 3 and all(len(v) == 2 and v[0]["events"][-1][0] + 60_000 < v[1]["events"][0][0]
                                 for v in by_port.values()), "N3: three source ports, each closed and opened again")
    for mode in plan.MODES:
        asks = [ms for p in plan.conversations(mode) if p["role"] == "background" for ms, _k, _s in p["events"]]
        ok(asks == list(range(0, plan.end_ms(mode), 20_000)) and len(asks) > 40,
           "the background client asks every 20 s for the whole run")
    names = {plan.query_name("background", "background", n, "") for n in range(9)}
    ok(0 < len(names) < 40, "the background client stays under the name threshold")

    ok(b"\x00\x00\x29" in client.message(1, "a.example", True)
       and client.message(1, "a.example", True).endswith(struct.pack("!HHH", 4, 11, 0)),
       "a TCP query asks for EDNS keep-alive")
    for n in (1, 2):
        conf = (HERE / "dns" / f"named{n}.conf").read_text(encoding="utf-8")
        limit = {k: int(v) for k, v in re.findall(r"(tcp-[a-z-]+) (\d+);", conf)}
        ok(limit.get("tcp-keepalive-timeout", 0) >= 3000 and limit.get("tcp-idle-timeout", 0) == 1200,
           "server idle limit at least 300 s through keep-alive (units of 100 ms)")
    short = plan.conversations("trial")
    ok(sum("at" in p for p in short) == 16 and {p["server"] for p in short} == {plan.SERVER_1, plan.SERVER_2}
       and [p["sport"] for p in short].count(40_001) == 2 and any(p["role"] == "background" for p in short),
       "the trial covers closed ports, the second server, port reuse and the background client")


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
    ok(problems == ([], []), f"the simulated plan is complete ({problems[:3]})")
    since, sg.PLAN_SINCE_MS = sg.PLAN_SINCE_MS, 0
    try:
        net = sg.load_network(run / "sim-zeek", 0)
        res = sg.grade([], [net])
    finally:
        sg.PLAN_SINCE_MS = since
    guess = {k: v[:3] for k, v in baselines.baselines(net).items()}
    ok(guess == {"uid": (36, 36, 36), "address and port, without time": (36, 39, 36),
                 "client address only": (0, 51, 36), "time only": (0, 53, 36)}, f"the simple guesses ({guess})")
    links = res["planned_links"]["network_flow"]
    basis = res["pooled"]["per_basis"]["network_flow"]
    ok(res["captures"][0]["state"] == "complete" and res["captures"][0]["counted"], "the grader counts it")
    ok(links["gradable"] == links["planned"] == 36 and basis["recall"]["value"] == 1.0
       and res["pooled"]["precision"]["value"] == 1.0, f"all planned links are gradable and found ({links}, {basis})")

    ok((run / "sim-suricata" / "SHA256SUMS.txt").is_file(), "the Suricata folder is sealed too")
    bad = run_folder(tmp, "nosuri", "capture", data, conn, dns, codes=(0, 1))
    problems, suricata = check.check(bad, simulated=True)
    ok(problems == [] and suricata != [] and (bad / "nosuri-zeek" / "SHA256SUMS.txt").is_file()
       and not (bad / "nosuri-suricata" / "SHA256SUMS.txt").exists(),
       "a Suricata failure stays visible and leaves the Zeek capture complete")
    stopped = run_folder(tmp, "stopped", "capture", data, conn[:9], dns[:9], codes=(137, 0))
    ok(check.check(stopped, simulated=True)[0] != [] and not list((stopped / "stopped-zeek").iterdir()),
       "NEGATIVE: a Zeek that was stopped leaves an empty grader folder")
    add_pass(stopped, 2, {"zeek": {"conn.log": conn, "dns.log": dns}}, {"zeek": 0})
    ok(check.check(stopped, simulated=True)[0] == [] and (stopped / "sensors" / "1" / "PROBLEMS-zeek.txt").is_file()
       and (stopped / "stopped-zeek" / "SHA256SUMS.txt").is_file(), "a second pass reads the recording again")
    folder = run / "sim-zeek" / "dns.log"
    folder.write_bytes(b"edited\n")
    ok(check.check(run, simulated=True)[0] != [] and folder.read_bytes() == b"edited\n",
       "NEGATIVE: a grader folder is never written again")
    convs = pt.conversations(data)
    ok(check.plan_problems(convs[1:], "capture", T0 * 1000) != [], "NEGATIVE: a missing conversation is reported")
    ok(check.plan_problems(convs, "capture", T0 * 1000 - 5000) != [], "NEGATIVE: off the clock")
    long = next(i for i, c in enumerate(convs) if len(c["queries"]) > 100 and c["key"][0] == "tcp")
    for name in ("abc.fblab-n9.example", convs[long]["queries"][1][1]):
        renamed = list(convs)
        renamed[long] = dict(convs[long], queries=[(convs[long]["queries"][0][0], name), *convs[long]["queries"][1:]])
        ok(check.plan_problems(renamed, "capture", T0 * 1000) != [], "NEGATIVE: a wrong or repeated name")


def test_later_capture(tmp: Path):
    """No way makes a run complete once a later capture was started."""
    data, conn, dns = simulate("capture")
    later = "20260116T110000Z-capture"
    order = run_folder(tmp / "a", "20260115T100000Z-capture", "capture", data, conn[:9], dns[:9], codes=(137, 1))
    both = (("zeek", "suricata"), "")
    ok(start.sensors_again(dict(IMAGES), order) == both, "no later capture: both sensors may be read again")
    (order.parent / "20260116T100000Z-trial").mkdir()
    ok(start.sensors_again(dict(IMAGES), order) == both, "a later trial does not matter")
    (order.parent / later).mkdir()   # stopped before T0: its name holds the start
    ok(start.sensors_again(dict(IMAGES), order) == (("suricata",), ""), "NEGATIVE: Zeek after a later capture")
    add_pass(order, 2, {"suricata": {"eve.json": [flow_end(data)]}}, {"suricata": 0})
    which, why = start.sensors_again(dict(IMAGES), order)
    ok(which == () and "later capture" in why, f"NEGATIVE: the refusal says why ({why})")

    def not_complete(run: Path, way: str):
        found = check.check(run, simulated=True)[0]
        ok(any("later capture" in p for p in found) and not list(run.glob("*-zeek/SHA256SUMS.txt")),
           f"NEGATIVE: complete after a later capture by {way} ({found[:2]})")

    cut = run_folder(tmp / "b", "20260115T100000Z-capture", "capture", data, conn, dns)
    (cut.parent / "second").mkdir()   # renamed: no metadata, no t0, no stamp
    not_complete(cut, "check.py after start.py was cut off before the check")
    copy = run_folder(tmp / "c", cut.name, "capture", data, conn, dns)
    (check.RUNS / later).mkdir(parents=True)
    not_complete(copy, "check.py on a copy of the run elsewhere")
    alias = run_folder(tmp / "g", later, "capture", data, conn, dns)
    not_complete(alias, "check.py on a copy that has the name of the later capture")
    (check.RUNS / later).rmdir()
    removed = run_folder(tmp / "d", cut.name, "capture", data, conn, dns)
    (removed / "INCOMPLETE.txt").write_text("an old reason\n", encoding="utf-8")
    (removed / "INCOMPLETE.txt").unlink()
    (removed.parent / later).mkdir()
    not_complete(removed, "check.py on a run whose INCOMPLETE.txt is gone")

    early = run_folder(tmp / "f", cut.name, "capture", data, conn, dns)
    (early / "RAW-SHA256SUMS.txt").unlink()   # cut off while still recording
    (early.parent / later).mkdir()
    not_complete(early, "check.py on a recording that was interrupted")

    sealed = run_folder(tmp / "e", cut.name, "capture", data, conn, dns)
    ok(check.check(sealed, simulated=True) == ([], []), "without a later capture it is complete")
    (sealed.parent / later).mkdir()
    before = {p: p.read_bytes() for p in sealed.rglob("*") if p.is_file()}
    ok(check.check(sealed, simulated=True) == ([], [])
       and before == {p: p.read_bytes() for p in sealed.rglob("*") if p.is_file()},
       "a run sealed before the later capture stays complete and unchanged")

    # through start.py itself, with Docker and the sensors replaced
    real = (start.HERE, start.images, start.record, start.compose, start.output, start.subprocess.run, check.RUNS)
    home = tmp / "home"
    home.mkdir()
    start.HERE, check.RUNS = home, home / "runs"
    start.images = lambda *a: dict(IMAGES, NETSHOOT_IMAGE="x", BIND9_IMAGE="x")
    start.output = lambda *a: ""
    start.subprocess.run = lambda cmd, **k: subprocess.CompletedProcess(cmd, 0)
    codes = {"zeek": 0, "suricata": 1}

    def record(env, run, mode):
        source = tmp / "a" / order.name / "raw"
        for f in source.iterdir():
            (run / "raw" / f.name).write_bytes(f.read_bytes())
        (check.RUNS / later).mkdir(exist_ok=True)   # another capture started in the meantime

    def compose(env, *args, **k):
        out = check.RUNS / env["RUN_ID"] / "sensors" / env["PASS"] / args[-1]
        rows = {"zeek": {"conn.log": conn, "dns.log": dns}, "suricata": {"eve.json": [flow_end(data)]}}
        for log, lines in rows[args[-1]].items():
            (out / log).write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="utf-8")
        return subprocess.CompletedProcess(args, codes[args[-1]])

    start.record, start.compose = record, compose
    try:
        said = io.StringIO()
        with contextlib.redirect_stdout(said):
            ok(start.main(["capture"]) == 1, "NEGATIVE: start.py completes a run after a later capture")
        run = next(p for p in check.RUNS.iterdir() if p.is_dir() and p.name != later)   # not attempts.log
        ok("later capture" in said.getvalue() and not list(run.glob("*-zeek/SHA256SUMS.txt")),
           "NEGATIVE: start.py sealed it, or did not say why not")
        codes["suricata"], said = 0, io.StringIO()
        with contextlib.redirect_stdout(said):   # Zeek's reading is sound, only Suricata is read again
            ok(start.main(["sensors", run.name]) == 1, "NEGATIVE: start.py sensors completes it")
        ok("later capture" in said.getvalue() and not list(run.glob("*-zeek/SHA256SUMS.txt")),
           "NEGATIVE: start.py sensors sealed it, or did not say why not")
        logs = [p.read_text(encoding="utf-8") if p.is_file() else "" for p in (home / "runs" / "attempts.log",
                                                                               HERE / "runs" / "attempts.log")]
        ok(f"{run.name} started" in logs[0] and run.name not in logs[1],
           "NEGATIVE: this test wrote its made-up capture into the operator's real attempts.log")
    finally:
        start.HERE, start.images, start.record, start.compose, start.output, start.subprocess.run, check.RUNS = real


def test_trial(tmp: Path):
    data, conn, dns = simulate("trial")
    run = run_folder(tmp, "trial", "trial", data, conn, dns)
    ok(check.check(run) == ([], []) and "passed" in (run / "TRIAL.txt").read_text(encoding="utf-8"), "a good trial passes")
    ok(not list(run.rglob("network-truth.json")) and not (run / "trial-zeek").exists(),
       "a trial has no truth file and no grader folder")
    net = sg.load_network(run / "sensors" / "1" / "zeek", 0)
    ok(sg._network_state(net)[0] != "complete", "the grader never counts a trial")

    def fails(name, word, *, rows=None, after=None, **kw):
        r = run_folder(tmp, name, "trial", data, conn, dns if rows is None else rows, **kw)
        if after:
            after(r)
        found = check.check(r)[0]
        ok(any(word in p for p in found), f"NEGATIVE: {name} ({found[:2]})")
        return r

    fails("two-uids", "uids", rows=[dict(r, uid="Cother") for r in dns])
    fails("no-done", "did not report DONE", clients="x | DONE n1\n")
    fails("failed", "reported FAILED", clients="DONE n1\nDONE background\nFAILED n1: late\n")
    fails("kernel", "(kernel)", dropped=2)
    fails("interface", "(interface)", iface=1)
    fails("no-counter", "no drop counter", after=lambda r: (r / "raw" / "tcpdump.log").write_text("", encoding="utf-8"))
    fails("exit-code", "ended with code 1", codes=(1, 0))
    fails("no-exit", "no exit code", codes=(None, 0))
    fails("never-run", "never run", sensors=False)
    fails("no-log", "no sensor log", after=lambda r: (r / "sensors" / "1" / "zeek" / "dns.log").unlink())
    fails("cut", "last line is cut", after=lambda r: (r / "sensors" / "1" / "zeek" / "conn.log").write_bytes(b'{"ts":1}'))
    for name, rel, sums in (("edited-log", "sensors/1/zeek/dns.log", "sensors/1/SHA256SUMS.txt"),
                            ("edited-pcap", "raw/capture.pcap", "RAW-SHA256SUMS.txt")):
        r = run_folder(tmp, name, "trial", data, conn, dns)
        before = (r / sums).read_bytes()
        with (r / rel).open("ab") as f:
            f.write(b"\n")
        for _ in range(2):
            found = check.check(r)[0]
        ok(any("not the file that was produced" in p for p in found) and (r / sums).read_bytes() == before,
           f"NEGATIVE: {name} is seen and the checksums stay")
    stopped = fails("interrupted", "the run stopped", after=lambda r: (r / "INCOMPLETE.txt").write_text(
        "the run stopped\n", encoding="utf-8"))
    ok(check.check(stopped)[0] != [] and "the run stopped" in (stopped / "INCOMPLETE.txt").read_text(encoding="utf-8"),
       "a second check keeps the earlier reason")
    bursts = [t for p in plan.conversations("trial") for t, kind, _s in p["events"] if kind == "burst"]
    ok(bursts[plan.NAMES_PER_BURST] - bursts[0] == 12 * 60_000, "the two trial bursts are 12 minutes apart")


def test_second_reading(tmp: Path):
    data, conn, dns = simulate("trial")
    last = max(t for t, _f in pt.packets(data)) / 1e6
    early = [r for r in conn if r["ts"] + r["duration"] < last - 60]

    run = run_folder(tmp, "early", "trial", data, early, dns)
    ok(any("zeek did not read to the end" in p for p in check.check(run)[0]),
       "NEGATIVE: a Zeek stopped with exit 0 and whole logs")
    ok(start.sensors_again(dict(IMAGES), run) == (("zeek",), ""), "it may be read again, the sound sensor may not")
    moved = dict(IMAGES, ZEEK_IMAGE="a/b:2@sha256:" + "3" * 64)
    ok(start.sensors_again(moved, run)[0] == (), "NEGATIVE: another image than the recording's")
    pas = add_pass(run, 2, {"zeek": {"conn.log": conn, "dns.log": dns}}, {"zeek": 0})
    ok(check.check(run)[0] == [] and start.sensors_again(dict(IMAGES), run)[0] == (), "a sound reading is not repeated")
    add_pass(run, 3, {"zeek": {"conn.log": conn, "dns.log": dns}}, {"zeek": 0})
    ok(check.reading(run, "zeek")[0] == pas, "the first sound reading stays, not the newest")

    other = run_folder(tmp, "image", "trial", data, conn, dns, sensors=False)
    swapped = add_pass(other, 1, {"zeek": {"conn.log": conn, "dns.log": dns}}, {"zeek": 0}, image="a/b:2")
    found = check.pass_problems(swapped, "zeek")
    ok(len(found) == 1 and "image" in found[0], f"NEGATIVE: a reading by another image ({found})")

    short = run_folder(tmp, "suri", "trial", data, conn, dns, sensors=False)
    pas = add_pass(short, 1, {"suricata": {"eve.json": [flow_end(data, early_s=60)]}}, {"suricata": 0})
    ok(any("to the end" in p for p in check.pass_problems(pas, "suricata")), "NEGATIVE: a Suricata stopped early")

    sealed = run_folder(tmp, "sealed", "trial", data, conn, dns)
    sums = [sealed / "RAW-SHA256SUMS.txt", sealed / "sensors" / "1" / "SHA256SUMS.txt"]
    before = [p.read_bytes() for p in sums]
    for f in (sealed / "raw" / "clients.log", sealed / "sensors" / "1" / "zeek" / "dns.log"):
        f.write_bytes(f.read_bytes() + b"\n")
    check.seal_raw(sealed)
    check.seal_pass(sealed / "sensors" / "1")
    ok([p.read_bytes() for p in sums] == before, "NEGATIVE: checksums are never written again")

    plan_run = run_folder(tmp, "plan", "trial", data, conn, dns)
    meta = plan_run / "raw" / "metadata.json"
    meta.write_text(meta.read_text(encoding="utf-8").replace(check.plan_sha256(), "0" * 64), encoding="utf-8")
    ok(any("plan.py" in p for p in check.check(plan_run)[0]), "NEGATIVE: a changed plan")


def test_sensor_pass(tmp: Path):
    real, start.compose = start.compose, lambda env, *a, **k: subprocess.CompletedProcess(a, 139)
    try:
        pas = start.read_sensors(dict(IMAGES), tmp / "r", check.SENSORS)
    finally:
        start.compose = real
    ok((pas / "zeek.image").read_text(encoding="utf-8").strip() == IMAGES["ZEEK_IMAGE"]
       and IMAGES["ZEEK_IMAGE"] in (tmp / "attempts.log").read_text(encoding="utf-8"),
       "the image of each reading is in its folder and in attempts.log")
    ok((pas / "zeek.exit").read_text(encoding="ascii") == "139\n" and (pas / "SHA256SUMS.txt").is_file(),
       "start.py stores each sensor's exit code and seals the pass")
    start.log_attempt("a", tmp / "runs")
    start.log_attempt("b", tmp / "runs")
    ok(len((tmp / "runs" / "attempts.log").read_text(encoding="utf-8").splitlines()) == 2, "attempts are appended")


def test_recipe(tmp: Path):
    ok(set(start.images()) == set(start.IMAGE_KEYS), "the four shipped images are pinned by version and digest")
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
    design = (HERE.parents[1] / "docs/design/proposals/2026-12-real-network-capture.md").read_text(encoding="utf-8")
    ok(f'"{check.LABEL}"' in design and "check.LABEL" in (HERE / "start.py").read_text(encoding="utf-8"),
       "the recipe stamps the label that the plan names")
    dump = doc["services"]["recorder"]["command"][0]
    ok(re.search(r"-w /raw/capture\.pcap ip and not igmp 2>/raw/tcpdump\.log$", dump),
       "the recorder leaves out the IGMP report of the host's bridge, and nothing else of IPv4")
    ok("volumes" not in doc, "no named volume, so down -v removes only this project's unnamed ones")
    remove = (HERE / "remove.py").read_text(encoding="utf-8")
    ok('"down", "-v", "--remove-orphans"' in remove and "--rmi" not in remove, "remove is compose down for this project")


def test_clock_watch(tmp: Path):
    """A pause or a jump of the clock ends the attempt, and a real capture without the watch never counts."""
    data, conn, dns = simulate("trial")
    times = [t / 1e6 for t, _f in pt.packets(data)]
    first, last = min(times), max(times)

    def rows(pause=0.0, wall=0.0, mono=0.0, boot=0.0, lead=60, tail=30, ask=True):
        """Readings every second; half way, each clock moves by its own amount and ``pause`` seconds really pass."""
        out = []
        for n in range(-lead, int(last - first) + tail):
            half = n > (last - first) / 2
            at = first + n + half * wall
            out.append({"wall": at, "MONOTONIC": 5000.0 + n + half * mono, "BOOTTIME": 5000.0 + n + half * boot})
            if ask and n % 30 == 0:
                out.append({"before": at + 0.01, "after": at + 0.05, "date": float(int(first + n + half * pause + 0.03))})
        return out

    def judged(name, lines):
        path = tmp / f"{name}.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="ascii")
        return clockwatch.problems(path, first, last)

    ok(judged("steady", rows()) == [], "steady clocks vouch for the recording")
    ok(judged("short", rows(pause=1.5, wall=1.5, mono=1.5, boot=1.5)) == [], "a pause under the limit is not an alarm")
    for name, word, lines in (
            ("all-count-it", "between two readings", rows(pause=4, wall=4, mono=4, boot=4)),
            ("only-wall", "against the monotonic", rows(pause=4, wall=4)),
            ("small-jump", "clock wall moved", rows(wall=0.8)),
            ("suspended", "clock BOOTTIME moved", rows(pause=4, wall=4, boot=4)),
            ("nobody-counts-it", "outside clock", rows(pause=4)),
            ("back", "clock wall went back", rows(wall=-3)),
            ("late", "whole recording", rows(lead=-5)),
            ("early-end", "whole recording", rows(tail=-5)),
            ("no-outside", "no usable outside", rows(ask=False)),
            ("slow-outside", "no usable outside", [dict(r, after=r["before"] + 3) if "date" in r else r for r in rows()]),
            ("empty", "whole recording", [])):
        found = judged(name, lines)
        ok(any(word in p for p in found), f"NEGATIVE: clock watch, {name} ({found})")
    (tmp / "cut.jsonl").write_text('{"wall": 1', encoding="ascii")
    ok("cannot be read" in clockwatch.problems(tmp / "cut.jsonl", first, last)[0], "NEGATIVE: a cut clock file")
    ok("cannot be read" in clockwatch.problems(tmp / "none.jsonl", first, last)[0], "NEGATIVE: no clock file")

    def run_with(name, lines):
        run = run_folder(tmp, name, "trial", data, conn, dns)
        meta = run / "raw" / "metadata.json"
        meta.write_text(json.dumps(dict(json.loads(meta.read_text(encoding="utf-8")), clock=clockwatch.FILE)), encoding="utf-8")
        (run / "raw" / clockwatch.FILE).write_text("".join(json.dumps(r) + "\n" for r in lines), encoding="ascii")
        (run / check.RAW_SUMS).unlink()
        check.seal_raw(run)
        return run

    ok(check.check(run_with("clock-good", rows()))[0] == [], "a run with steady clocks passes")
    paused = run_with("clock-paused", rows(pause=4))
    ok(any("outside clock" in p for p in check.check(paused)[0])
       and "outside clock" in (paused / "INCOMPLETE.txt").read_text(encoding="utf-8"), "NEGATIVE: check.py ends a paused run")
    data, conn, dns = simulate("capture")
    ok(any("without it" in p for p in check.check(run_folder(tmp, "unwatched", "capture", data, conn, dns))[0]),
       "NEGATIVE: a real capture without the clock watch")

    # the watch itself, with a made-up outside clock that fails at first
    answers = iter([{}] * 3)
    live = tmp / "live.jsonl"
    with clockwatch.watching(live, 0.02, lambda: next(answers, {"before": 1.0, "after": 1.1, "date": 1.0}), 0.02):
        time.sleep(0.3)
    own, out = clockwatch.read(live)
    ok(len(own) > 5 and own[-1]["wall"] >= own[0]["wall"] + 0.25 and out, "the watch reads all clocks until the block ends")
    source = (HERE / "start.py").read_text(encoding="utf-8")
    ok("with clockwatch.watching(run" in source and '"clock": clockwatch.FILE' in source, "start.py runs the watch")


def main() -> int:
    check.RUNS = Path(tempfile.gettempdir()) / "fblab-no-runs"   # never the operator's own captures
    test_reader()
    test_reader_edges()
    test_design_numbers()
    with tempfile.TemporaryDirectory() as d:
        # several checks of one capture: parse its packets once
        real, pt.conversations = pt.conversations, functools.lru_cache(maxsize=2)(pt.conversations)
        test_planned_capture(Path(d))
        pt.conversations = real
        with tempfile.TemporaryDirectory() as other:
            check.RUNS = Path(other) / "runs"
            test_later_capture(Path(other))
        test_trial(Path(d))
        test_second_reading(Path(d))
        test_sensor_pass(Path(d))
        test_recipe(Path(d))
        test_clock_watch(Path(d))
    for f in FAILS:
        print(f"FAIL: {f}")
    print(f"network lab: {'FAILED' if FAILS else 'ok'} (simulated packets)")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
