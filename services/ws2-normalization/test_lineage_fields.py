"""S13 / WP-R2 (ADR-012 reconstructed process-link tier): Windows 4688 / 4689 lineage fields.

What WS-2 must do, and must never do:
  * 4688: creator ``ProcessId`` -> ``actor.process.parent_process.pid`` (+ ``ParentProcessName`` -> ``.name``), and
    ``siem.lineage`` {family win_security, op start, host, pid, ts_ms, image, ppid, parent_image};
  * 4689: parsed (class 1002, activity 3 Terminate, type_uid derived), ``siem.lineage`` op exit;
  * NEVER a producer key: no ``actor.process.uid`` / ``parent_process.uid``, and ws4's ``build_causal_keys`` returns
    nothing for these events (a PID with no start time is not a key, ADR-012 Alternative D);
  * fail closed: no record time of its own, no host or no usable pid -> no ``siem.lineage`` (the event itself stays);
  * hex PIDs canonicalised to integers, ``0x0`` / ``-`` / 0 dropped;
  * DST: two records whose own offsets straddle a DST change keep their true UTC order.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"

import main as ws2  # noqa: E402

sys.path.insert(0, str(SERVICES / "ws4-detection"))
from causal_alert import build_causal_keys  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def norm(rec: dict, iid: str) -> dict:
    ev, errors = ws2.normalize_one({"source_type": "windows_eventlog", "raw": rec,
                                    "meta": {"received_at": 1781000000, "ingest_id": iid}})
    check(ev is not None, f"{iid}: event produced")
    check(not errors, f"{iid}: event validates against Contract A: {errors}")
    return ev or {}


def has_uid(d) -> bool:
    """Any ``uid`` key anywhere below ``d``."""
    return isinstance(d, dict) and any(k == "uid" or has_uid(v) for k, v in d.items())


def main() -> int:
    start = {"EventID": 4688, "TimeCreated": "2026-12-01T10:00:00.250Z", "Computer": "WKS-07",
             "SubjectUserName": "jdoe", "SubjectDomainName": "CORP",
             "NewProcessName": r"C:\Windows\System32\cmd.exe", "NewProcessId": "0x1f4",
             "ProcessId": "0xa0c", "ParentProcessName": r"C:\Program Files\Microsoft Office\WINWORD.EXE",
             "CommandLine": "cmd.exe /c whoami"}
    ev = norm(start, "l1")
    proc = (ev.get("actor") or {}).get("process") or {}
    check(proc.get("pid") == 0x1F4, f"4688 pid from hex NewProcessId, got {proc.get('pid')}")
    check(proc.get("parent_process") == {"pid": 0xA0C, "name": start["ParentProcessName"]},
          f"4688 creator pid + name on parent_process, got {proc.get('parent_process')}")
    check(not has_uid(proc), f"4688 must never carry a process uid (not a producer key): {proc}")
    lin = (ev.get("siem") or {}).get("lineage")
    check(lin == {"family": "win_security", "op": "start", "host": "WKS-07", "pid": 500,
                  "ts_ms": 1796119200250, "image": r"c:\windows\system32\cmd.exe", "ppid": 2572,
                  "parent_image": r"c:\program files\microsoft office\winword.exe"},
          f"4688 siem.lineage, got {lin}")
    check(ev.get("class_uid") == 1002 and ev.get("activity_id") == 1, "4688 stays class 1002 activity 1")
    check(build_causal_keys(ev) == [], f"4688 yields NO causal key (pid without start time), got {build_causal_keys(ev)}")

    exit_ = {"EventID": 4689, "TimeCreated": "2026-12-01T10:00:09Z", "Computer": "WKS-07",
             "SubjectUserName": "jdoe", "ProcessName": r"C:\Windows\System32\cmd.exe", "ProcessId": "0x1f4",
             "Status": "0x0"}
    ev = norm(exit_, "l2")
    check(ev.get("class_uid") == 1002 and ev.get("activity_id") == 3 and ev.get("type_uid") == 100203,
          f"4689 -> 1002 / 3 / 100203 (derived), got {ev.get('class_uid')} {ev.get('activity_id')} {ev.get('type_uid')}")
    check((ev.get("actor") or {}).get("process") == {"name": exit_["ProcessName"], "pid": 500},
          f"4689 actor.process, got {(ev.get('actor') or {}).get('process')}")
    check((ev.get("siem") or {}).get("lineage") == {
        "family": "win_security", "op": "exit", "host": "WKS-07", "pid": 500, "ts_ms": 1796119209000,
        "image": r"c:\windows\system32\cmd.exe"}, f"4689 lineage, got {(ev.get('siem') or {}).get('lineage')}")
    check("unmapped" not in ev or "service" not in ev["unmapped"],
          "4689 carries no unmapped.service (the activity-3 service-install rule must not fire on it)")
    check(build_causal_keys(ev) == [], "4689 yields no causal key")

    # fail closed
    no_time = dict(start)
    del no_time["TimeCreated"]
    ev = norm(no_time, "l3")
    check("lineage" not in (ev.get("siem") or {}), "no TimeCreated -> no lineage (receipt time is not a start time)")
    check(((ev.get("actor") or {}).get("process") or {}).get("pid") == 500, "the event itself is still parsed")
    no_host = dict(start)
    del no_host["Computer"]
    ev = norm(no_host, "l4")
    check("lineage" not in (ev.get("siem") or {}), "no Computer -> no lineage")
    for bad in ("0x0", "-", 0, "", "zz", True):
        rec = dict(start, NewProcessId=bad)
        ev = norm(rec, f"l5-{bad!r}")
        check("lineage" not in (ev.get("siem") or {}), f"NewProcessId {bad!r} -> no lineage")
        rec = dict(start, ProcessId=bad)
        ev = norm(rec, f"l6-{bad!r}")
        lin = (ev.get("siem") or {}).get("lineage") or {}
        check("ppid" not in lin and lin.get("pid") == 500, f"ProcessId {bad!r} -> no ppid, lineage kept: {lin}")
        check("pid" not in (((ev.get("actor") or {}).get("process") or {}).get("parent_process") or {}),
              f"ProcessId {bad!r} -> no parent pid")
    ev = norm(dict(start, NewProcessId=4294967296), "l7")
    check("lineage" not in (ev.get("siem") or {}), "pid >= 2**32 -> no lineage")
    ev = norm(dict(start, NewProcessId=7712, ProcessId="3012"), "l8")
    lin = (ev.get("siem") or {}).get("lineage") or {}
    check(lin.get("pid") == 7712 and lin.get("ppid") == 3012, f"decimal int / string pids accepted, got {lin}")

    # DST: Europe/Berlin falls back 2026-10-25 03:00 CEST -> 02:00 CET. The later record carries the smaller wall time.
    a = norm(dict(start, TimeCreated="2026-10-25T02:59:00+02:00"), "d1")["siem"]["lineage"]["ts_ms"]
    b = norm(dict(start, TimeCreated="2026-10-25T02:01:00+01:00"), "d2")["siem"]["lineage"]["ts_ms"]
    check(b - a == 2 * 60 * 1000, f"DST boundary: UTC order kept from each record's own offset ({a}, {b})")
    # FILETIME (the native TimeCreated shape) and epoch ms agree
    ft = norm(dict(start, TimeCreated=1796119200250 * 10000 + 116444736000000000), "d3")["siem"]["lineage"]["ts_ms"]
    check(ft == 1796119200250, f"FILETIME TimeCreated canonicalised to epoch ms, got {ft}")

    if FAILS:
        for f in FAILS:
            print("FAIL:", f)
        print(f"{len(FAILS)} failure(s)")
        return 1
    print("PASS: ws2 4688/4689 lineage fields (S13 WP-R2)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
