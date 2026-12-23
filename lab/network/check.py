#!/usr/bin/env python3
"""Is one run of the network lab complete? Writes the truth file, the folders the grader reads and the checksums.

    python lab/network/check.py lab/network/runs/<run>

Completeness is judged from the packets, the clients' own report and tcpdump's drop counter, never from what a sensor
found. An incomplete run gets ``INCOMPLETE.txt`` and no ``SHA256SUMS.txt``: the grader lists it and never counts it.
A trial gets no truth file and no ``SHA256SUMS.txt`` either way, so it can never be graded as the capture.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "traffic"))

import pcap_truth as pt  # noqa: E402
import plan  # noqa: E402

TOLERANCE_MS = 2_000
ZEEK_LOGS = ("conn.log", "dns.log", "notice.log")


def plan_problems(convs: list, mode: str, t0_ms: int) -> list:
    """Every way the recorded conversations differ from ``plan.py``."""
    want: dict = {}
    for p in plan.conversations(mode):
        key = (p["proto"], plan.CLIENTS[p["role"]], p["sport"], p["server"], p["dport"])
        want.setdefault(key, []).append(p)
    got: dict = {}
    for c in convs:
        got.setdefault(c["key"], []).append(c)
    out = [f"a conversation the plan does not hold: {k}" for k in got if k not in want]
    fresh: list = []
    for key, planned in want.items():
        planned = sorted(planned, key=lambda p: p.get("at", p["events"][0][0] if p["events"] else 0))
        seen = got.get(key, [])
        if len(seen) != len(planned):
            out.append(f"{key}: {len(seen)} conversation(s), planned {len(planned)}")
            continue
        for p, c in zip(planned, seen):
            if "at" in p:
                if abs(c["first_us"] // 1000 - t0_ms - p["at"]) > TOLERANCE_MS or c["queries"]:
                    out.append(f"{key}: the scan is not as planned")
                continue
            if len(c["queries"]) != len(p["events"]):
                out.append(f"{key}: {len(c['queries'])} queries, planned {len(p['events'])}")
                continue
            for (t, name), (ms, kind, _slot) in zip(c["queries"], p["events"]):
                if abs(t - t0_ms - ms) > TOLERANCE_MS:
                    out.append(f"{key}: a query is more than {TOLERANCE_MS} ms off the plan")
                    break
                token = name.split(".")[0]
                if name != plan.query_name(p["role"], kind, _background_turn(name), token):
                    out.append(f"{key}: an unexpected name")
                    break
                if kind == "burst":
                    fresh.append(name)
    if len(set(fresh)) != len(fresh):
        out.append("a burst repeats a name")
    return out


def _background_turn(name: str) -> int:
    return {"www": 0, "mail": 1, "time": 2}.get(name.split(".")[0], 0)


def client_problems(raw: Path, mode: str) -> list:
    roles = sorted({p["role"] for p in plan.conversations(mode)})
    log = (raw / "clients.log").read_text(encoding="utf-8", errors="replace") if (raw / "clients.log").is_file() else ""
    return [f"client {r} did not report DONE" for r in roles if not re.search(rf"\bDONE {r}\b", log)] + (
        ["a client reported FAILED"] if "FAILED" in log else [])


def drop_problems(raw: Path) -> list:
    p = raw / "tcpdump.log"
    text = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
    found = re.search(r"^(\d+) packets? dropped by kernel", text, re.M)
    if not found:
        return ["tcpdump.log has no drop counter: the recorder did not stop cleanly"]
    return [] if found.group(1) == "0" else [f"tcpdump dropped {found.group(1)} packet(s): record again"]


def _sums(folder: Path, name: str, files: list) -> None:
    (folder / name).write_text("".join(
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(folder).as_posix()}\n" for p in files),
        encoding="ascii", newline="\n")


def trial_uids(zeek_out: Path) -> set:
    """Zeek's uids for the one trial connection (conn.log and dns.log)."""
    uids = set()
    for name in ("conn.log", "dns.log"):
        if (zeek_out / name).is_file():
            for line in (zeek_out / name).read_text(encoding="utf-8", errors="replace").splitlines():
                rec = json.loads(line) if line.startswith("{") else {}
                if rec.get("id.orig_p") == plan.CONN_SOURCE:
                    uids.add(rec.get("uid"))
    return uids


def check(run: Path, simulated: bool = False) -> list:
    """The problems of one run; an empty list means complete."""
    raw = run / "raw"
    meta = json.loads((raw / "metadata.json").read_text(encoding="utf-8"))
    mode, t0_ms = meta["mode"], int(meta["t0"]) * 1000
    problems = client_problems(raw, mode) + drop_problems(raw)
    data, convs = b"", []
    try:
        data = (raw / "capture.pcap").read_bytes()
        convs = pt.conversations(data)
        problems += plan_problems(convs, mode, t0_ms)
    except (OSError, pt.PcapError) as exc:
        problems.append(f"packet file refused: {exc}")
    zeek_out, suricata_out = run / "zeek-out", run / "suricata-out"
    problems += [f"no {p.parent.name}/{p.name}" for p in
                 (zeek_out / "conn.log", zeek_out / "dns.log", suricata_out / "eve.json") if not p.is_file()]

    if mode == "trial":
        uids = trial_uids(zeek_out)
        if len(uids) != 1:
            problems.append(f"Zeek gave the connection {len(uids)} uids, it must be 1")
        (run / "TRIAL.txt").write_text(
            "TRIAL, not the capture. Never hand this to the grader as a capture.\n"
            + ("passed\n" if not problems else "failed:\n" + "".join(f"- {p}\n" for p in problems)), encoding="utf-8")
    else:
        for sensor, logs in (("zeek", [zeek_out / n for n in ZEEK_LOGS]),
                             ("suricata", [suricata_out / "eve.json", zeek_out / "conn.log"])):
            folder = run / f"{run.name}-{sensor}"
            folder.mkdir(exist_ok=True)
            for stale in folder.iterdir():
                stale.unlink()
            for log in logs:
                if log.is_file():
                    shutil.copyfile(log, folder / log.name)
            if convs:
                (folder / "network-truth.json").write_text(
                    json.dumps(pt.truth_document(data, convs, simulated), indent=1) + "\n", encoding="utf-8")
            if not problems:
                _sums(folder, "SHA256SUMS.txt", sorted(folder.iterdir()))
    marker = run / "INCOMPLETE.txt"
    marker.unlink(missing_ok=True)
    if problems:
        marker.write_text("".join(f"{p}\n" for p in problems), encoding="utf-8")
    _sums(run, "RAW-SHA256SUMS.txt", sorted(p for p in raw.iterdir() if p.is_file()))
    return problems


def main(argv: list) -> int:
    if len(argv) != 1 or not (Path(argv[0]) / "raw" / "metadata.json").is_file():
        print("usage: check.py <run folder>", file=sys.stderr)
        return 2
    run = Path(argv[0]).resolve()
    problems = check(run)
    for p in problems:
        print(f"- {p}")
    print("INCOMPLETE" if problems else "complete", "(real recording, own lab, not independent)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
