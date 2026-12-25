#!/usr/bin/env python3
"""Is one run of the network lab complete? Writes the truth file, the folders the grader reads and the checksums.

    python lab/network/check.py lab/network/runs/<run>

Checksums are written once, when the files are produced (``seal_raw``, ``seal_pass``, called by ``start.py``); a check
only compares them and never overwrites one. A recorded reason for an incomplete run or sensor pass stays.

Completeness is judged from the packets, the clients' own report, tcpdump's drop counter and the clocks
(``clockwatch.py``), never from what a sensor found. An incomplete recording or Zeek reading gets no ``SHA256SUMS.txt``
in its grader folder: the grader lists the folder and never counts it. A failed Suricata reading is reported and does
not make the Zeek capture incomplete.
A trial gets no truth file and no ``SHA256SUMS.txt`` either way, so it can never be graded as the capture.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "traffic"))

import clockwatch  # noqa: E402
import pcap_truth as pt  # noqa: E402
import plan  # noqa: E402

TOLERANCE_MS = 2_000
END_SLACK_S = 5
RUNS = HERE / "runs"   # where start.py records; a copy of a run elsewhere is still measured against these
IMAGE_KEY = {"zeek": "ZEEK_IMAGE", "suricata": "SURICATA_IMAGE"}
SENSORS = ("zeek", "suricata")
REQUIRED = {"zeek": ("conn.log", "dns.log"), "suricata": ("eve.json",)}
GRADER_LOGS = {"zeek": ("conn.log", "dns.log", "notice.log"), "suricata": ("eve.json",)}
RAW_SUMS, SUMS = "RAW-SHA256SUMS.txt", "SHA256SUMS.txt"
LABEL = "real recording, own cloud lab, not independent"   # the plan, section 9; start.py stamps it into every run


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
    kernel = re.search(r"^(\d+) packets? dropped by kernel", text, re.M)
    if not kernel:
        return ["tcpdump.log has no drop counter: the recorder did not stop cleanly"]
    iface = re.search(r"^(\d+) packets? dropped by interface", text, re.M)
    return [f"tcpdump dropped {m.group(1)} packet(s) ({where}): record again"
            for where, m in (("kernel", kernel), ("interface", iface)) if m and m.group(1) != "0"]


def plan_sha256() -> str:
    return hashlib.sha256((HERE / "traffic" / "plan.py").read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _seal(folder: Path, name: str, files: list) -> None:
    """Write a checksum file once; an existing one is never touched."""
    if not (folder / name).exists():
        with (folder / name).open("x", encoding="ascii", newline="\n") as f:
            f.write("".join(f"{_digest(p)}  {p.relative_to(folder).as_posix()}\n" for p in sorted(files)))


def seal_raw(run: Path) -> None:
    _seal(run, RAW_SUMS, [p for p in (run / "raw").iterdir() if p.is_file()])


def seal_pass(pas: Path) -> None:
    _seal(pas, SUMS, [p for p in pas.rglob("*") if p.is_file() and not p.name.startswith("PROBLEMS-")])


def altered(folder: Path, name: str) -> list:
    """Every file the checksum file lists that is gone or changed; a missing checksum file is a problem too."""
    if not (folder / name).is_file():
        return [f"no {name} in {folder.name}: it was not finished"]
    out = []
    for line in (folder / name).read_text(encoding="ascii", errors="replace").splitlines():
        digest, _, rel = line.partition("  ")
        if not (folder / rel).is_file() or _digest(folder / rel) != digest:
            out.append(f"{folder.name}/{rel} is not the file that was produced")
    return out


def _keep(marker: Path, found: list) -> list:
    """Add to the recorded reasons and return all of them; a reason is never removed."""
    old = marker.read_text(encoding="utf-8").splitlines() if marker.is_file() else []
    new = [p for p in found if p not in old]
    if new:
        with marker.open("a", encoding="utf-8", newline="\n") as f:
            f.write("".join(f"{p}\n" for p in new))
    return old + new


def log_problems(path: Path) -> list:
    """A sensor log must be there, hold records, and end with a whole line."""
    where = f"{path.parent.parent.name}/{path.parent.name}/{path.name}"
    if not path.is_file():
        return [f"no sensor log {where}"]
    data = path.read_bytes()
    if not data.endswith(b"\n"):
        return [f"{where}: empty, or the last line is cut"]
    for line in data.splitlines():
        if line.startswith(b"{"):
            try:
                json.loads(line)
            except ValueError:
                return [f"{where}: a line that is not whole JSON"]
    return []


def passes(run: Path, sensor: str) -> list:
    """The sensor passes of one run that started this sensor, oldest first."""
    found = [p for p in (run / "sensors").glob("*") if p.name.isdigit() and (p / sensor).is_dir()]
    return sorted(found, key=lambda p: int(p.name))


@functools.lru_cache(maxsize=8)
def _last_packet(path: Path, _size: int, _mtime_ns: int) -> float:
    return max(t for t, _frame in pt.packets(path.read_bytes())) / 1e6


def end_problems(pas: Path, sensor: str) -> list:
    """A sensor that was stopped early can still exit 0 with whole logs: what it read must reach the last packet."""
    where = f"sensors/{pas.name}: {sensor}"
    try:
        pcap = pas.parents[1] / "raw" / "capture.pcap"
        stat = pcap.stat()
        last = _last_packet(pcap, stat.st_size, stat.st_mtime_ns)
    except (OSError, ValueError):   # no packets or a refused file: the recording is already incomplete
        return []
    log = pas / sensor / ("conn.log" if sensor == "zeek" else "eve.json")
    ends = []
    for line in log.read_bytes().splitlines() if log.is_file() else []:
        try:
            rec = json.loads(line)
            if sensor == "zeek":
                ends.append(float(rec["ts"]) + float(rec.get("duration", 0)))
            elif rec["event_type"] == "flow":
                ends.append(datetime.strptime(rec["flow"]["end"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp())
        except (ValueError, KeyError, TypeError):
            continue
    if not ends or max(ends) < last - END_SLACK_S:
        return [f"{where} did not read to the end of the recording"]
    return []


def pass_problems(pas: Path, sensor: str) -> list:
    code = pas / f"{sensor}.exit"
    out = [] if code.is_file() and code.read_text(encoding="ascii").strip() == "0" else [
        f"sensors/{pas.name}: {sensor} " + (f"ended with code {code.read_text(encoding='ascii').strip()}"
                                            if code.is_file() else "has no exit code")]
    logs = [n for n in GRADER_LOGS[sensor] if n in REQUIRED[sensor] or (pas / sensor / n).is_file()]
    for n in logs:
        out += log_problems(pas / sensor / n)
    out += end_problems(pas, sensor)
    used = pas / f"{sensor}.image"
    meta = json.loads((pas.parents[1] / "raw" / "metadata.json").read_text(encoding="utf-8"))
    if not used.is_file() or used.read_text(encoding="utf-8").strip() != meta.get("images", {}).get(IMAGE_KEY[sensor]):
        out.append(f"sensors/{pas.name}: {sensor} was not read with the image metadata.json names")
    return _keep(pas / f"PROBLEMS-{sensor}.txt", out + altered(pas, SUMS))


def reading(run: Path, sensor: str) -> tuple:
    """``(first sound pass, [])`` or ``(None, problems of the latest pass)``."""
    last = [f"{sensor} was never run"]
    for pas in passes(run, sensor):
        last = pass_problems(pas, sensor)
        if not last:
            return pas, []
    return None, last


def recording_problems(run: Path) -> tuple:
    """``(problems, packet file bytes, conversations)`` of the recording itself."""
    raw = run / "raw"
    meta = json.loads((raw / "metadata.json").read_text(encoding="utf-8"))
    mode, t0_ms = meta["mode"], int(meta["t0"]) * 1000
    problems = altered(run, RAW_SUMS) + client_problems(raw, mode) + drop_problems(raw)
    if meta.get("plan_sha256") != plan_sha256():
        problems.append("plan.py is not the plan this run recorded")
    data, convs = b"", []
    try:
        data = (raw / "capture.pcap").read_bytes()
        convs = pt.conversations(data)
        problems += plan_problems(convs, mode, t0_ms)
        if "clock" in meta:   # check() refuses a real capture without it
            times = [t / 1e6 for t, _frame in pt.packets(data)]
            problems += clockwatch.problems(raw / clockwatch.FILE, min(times), max(times))
    except (OSError, pt.PcapError) as exc:
        problems.append(f"packet file refused: {exc}")
    return _keep(run / "INCOMPLETE.txt", problems), data, convs


def trial_uids(zeek_out: Path) -> set:
    """Zeek's uids for the one long trial connection (conn.log and dns.log)."""
    uids = set()
    for name in ("conn.log", "dns.log"):
        if (zeek_out / name).is_file():
            for line in (zeek_out / name).read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    rec = json.loads(line) if line.startswith("{") else {}
                except ValueError:
                    continue
                if rec.get("id.orig_p") == plan.CONN_SOURCE and rec.get("id.resp_h") == plan.SERVER_1:
                    uids.add(rec.get("uid"))
    return uids


def _started(folder: Path) -> tuple:
    """``(is a trial, start in epoch seconds)``: what the folder recorded, else its name; unknown is the latest."""
    stamp, _, kind = folder.name.partition("-")
    trial, at = kind == "trial", float("inf")
    try:
        at = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        pass
    try:
        meta = json.loads((folder / "raw" / "metadata.json").read_text(encoding="utf-8"))
        trial = meta["mode"] == "trial"
        at = float(meta["t0"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return trial, at


def later_captures(run: Path) -> list:
    """Every folder beside ``run`` or in ``RUNS`` that is not a known trial and may have started after it."""
    mine = _started(run)[1]
    return sorted({other.name for root in (run.parent, RUNS) if root.is_dir() for other in root.iterdir()
                   if other.is_dir()
                   and not (found := _started(other))[0] and found[1] > mine})


def too_late(later: list) -> str:
    return (f"a later capture was started ({', '.join(later)}): this run can no longer become complete, "
            "or somebody could choose which run counts with the results in view. If a named folder is not a capture, "
            "move it out of `runs/` and run `check.py` again.")


def check(run: Path, simulated: bool = False) -> tuple:
    """``(problems, suricata_problems)``; no problem in the first list means complete."""
    meta = json.loads((run / "raw" / "metadata.json").read_text(encoding="utf-8"))
    mode = meta["mode"]
    problems, data, convs = recording_problems(run)
    if mode == "capture" and not simulated and "clock" not in meta:
        problems.append("clock watch: the run was recorded without it")
    zeek, zeek_bad = reading(run, "zeek")
    suricata, suricata_bad = reading(run, "suricata")

    if mode == "trial":
        problems = problems + zeek_bad + suricata_bad
        if zeek is not None and len(uids := trial_uids(zeek / "zeek")) != 1:
            problems.append(f"Zeek gave the long connection {len(uids)} uids, it must be 1")
        (run / "TRIAL.txt").write_text(
            "TRIAL, not the capture. Never hand this to the grader as a capture.\n"
            + ("passed\n" if not problems else "failed:\n" + "".join(f"- {p}\n" for p in problems)), encoding="utf-8")
        return problems, []

    recorded = not problems
    problems = problems + zeek_bad
    # the one gate every way to a complete capture passes: an unsealed run stays unsealed after a later capture
    if not (run / f"{run.name}-zeek" / SUMS).is_file() and (later := later_captures(run)):
        problems.append(too_late(later))
        recorded = False
    for sensor, pas, bad in (("zeek", zeek, zeek_bad), ("suricata", suricata, suricata_bad)):
        folder = run / f"{run.name}-{sensor}"
        folder.mkdir(exist_ok=True)
        if (folder / SUMS).is_file():   # written once: compared, never rewritten
            (problems if sensor == "zeek" else suricata_bad).extend(altered(folder, SUMS))
            continue
        if not recorded or pas is None or zeek is None:
            continue   # the folder stays empty: the grader lists it as incomplete
        logs = [pas / sensor / n for n in GRADER_LOGS[sensor]]
        if sensor == "suricata":
            logs.append(zeek / "zeek" / "conn.log")
        for log in logs:
            if log.is_file():
                shutil.copyfile(log, folder / log.name)
        doc = pt.truth_document(data, convs, simulated)
        if "label" in meta:   # the run's own description; the grader refuses a real recording without it
            doc["label"] = meta["label"]
        (folder / "network-truth.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        _seal(folder, SUMS, list(folder.iterdir()))
    if recorded and zeek is None:
        suricata_bad.append("no Suricata folder for the grader: it needs Zeek's conn.log")
    return problems, suricata_bad


def report(run: Path, problems: list, suricata: list) -> int:
    for sensor in SENSORS:
        for pas in passes(run, sensor):
            print(f"sensors/{pas.name} {sensor}: {'failed' if pass_problems(pas, sensor) else 'sound'}")
    for p in problems:
        print(f"- {p}")
    for p in suricata:
        print(f"- Suricata (reported, never pooled): {p}")
    print("INCOMPLETE" if problems else "complete", run, f"({LABEL})")
    return 1 if problems else 0


def main(argv: list) -> int:
    if len(argv) != 1 or not (Path(argv[0]) / "raw" / "metadata.json").is_file():
        print("usage: check.py <run folder>", file=sys.stderr)
        return 2
    run = Path(argv[0]).resolve()
    return report(run, *check(run))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
