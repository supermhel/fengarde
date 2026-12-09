"""ADR-012 S13 / WP-R3: ws4 lineage tracker (lineage.py) and the alert ``lineage`` field.

Every rule of proposal 3.3 / 3.4 / 3.6 / 4.x has a case here, and every hard reject has a NEGATIVE case: a PID reused
after 4689 never links to the old process, a missing parent start never yields a bare-PID guess, eviction never turns
a reuse into a false link, a clock step is never straddled, two senders never share a tree, and an ``rproc`` identity
never appears in ``causal_keys``.
"""
from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
os.environ.setdefault("BUS_BACKEND", "memory")
os.environ.pop("FENGARDE_WS4_REPLICAS", None)
os.environ.pop("FENGARDE_LINEAGE", None)

import lineage as L  # noqa: E402
from shared import causal_keys as ck  # noqa: E402

FAILS: list[str] = []
T0 = 1_796_119_200_000  # 2026-12-01T10:00:00Z
S = 1000


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def ev(op, pid, ts, *, host="WKS-1", ppid=None, image=r"c:\x\a.exe", parent_image=None, tenant="t1", auth=None,
       iid=None):
    lin = {"family": "win_security", "op": op, "host": host, "pid": pid, "ts_ms": ts, "image": image}
    if ppid is not None:
        lin["ppid"] = ppid
    if parent_image is not None:
        lin["parent_image"] = parent_image
    siem = {"tenant": tenant, "lineage": lin, "ingest_id": iid or f"{host}-{op}-{pid}-{ts}"}
    if auth:
        siem["sender"] = {"auth": {"method": "token", "id": auth}}
    return {"time": ts, "siem": siem}


def h_of(tracker, e):
    return tracker.alert_lineage(e)["self"]


def chain(tracker, e):
    lin = tracker.alert_lineage(e)
    return [(a["h"], a["hops"], a["grade"]) for a in (lin or {}).get("ancestors", [])]


def warm(tr, host="WKS-1", tenant="t1", auth=None):
    """A host is cold for LAG_GUARD after first sight: feed one unrelated record 2 minutes before T0."""
    tr.observe(ev("start", 9999, T0 - 120 * S, host=host, tenant=tenant, auth=auth, image=r"c:\w\idle.exe"))


def main() -> int:
    # --- rproc identity -------------------------------------------------------------------------------------------
    check("rproc" not in ck.CANONICALISERS, "rproc must not be a causal_keys namespace")
    check(ck.key_hash("t", "rproc", "", "h", "100@1") is None, "key_hash refuses the rproc namespace")
    a = ck.rproc_hash("t", "", "WKS-1", "win_security", 100, T0)
    check(isinstance(a, str) and len(a) == 16, "rproc_hash is 16 hex")
    check(a != ck.rproc_hash("t", "", "WKS-1", "win_security", 100, T0 + 1), "start time is part of the identity")
    check(a != ck.rproc_hash("t", "", "WKS-2", "win_security", 100, T0), "host is part of the identity")
    check(a != ck.rproc_hash("t", '["token","s"]', "WKS-1", "win_security", 100, T0), "sender is part of the identity")
    check(ck.rproc_hash("t", "", 'a","b', "win_security", 1, T0) != ck.rproc_hash("t", "", "a", "win_security", 1, T0),
          "canonical-JSON scope: a quote in the host cannot forge another scope")
    for bad in [("t", "", "", "win_security", 1, T0), ("t", "", "h", "etw_kernel", 1, T0),
                ("t", "", "h", "win_security", 0, T0), ("t", "", "h", "win_security", True, T0),
                ("t", "", "h", "win_security", 2 ** 32, T0), ("t", "", "h", "win_security", 1, 0)]:
        check(ck.rproc_hash(*bad) is None, f"rproc_hash fails closed on {bad}")

    # --- basic parent link, grades ----------------------------------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr)
    p = ev("start", 100, T0, image=r"c:\office\winword.exe", ppid=50)
    c = ev("start", 200, T0 + 5 * S, ppid=100, parent_image=r"c:\office\winword.exe", image=r"c:\w\cmd.exe")
    tr.observe(p)
    tr.observe(c)
    check(chain(tr, c) == [(h_of(tr, p), 1, "lifetime_untracked")],
          f"child links to its parent, untracked without exit telemetry: {chain(tr, c)}")
    check(tr.alert_lineage(p)["ancestors"] == [], "parent whose own parent start was never seen: no ancestors (no guess)")
    check(tr.alert_lineage(c)["trust"] == "asserted", "no authenticated sender: asserted")
    check(tr.alert_lineage(ev("exit", 200, T0 + 6 * S)) is None, "an exit record yields no alert lineage")
    tr.observe(ev("exit", 777, T0 + 6 * S, image=r"c:\x\other.exe"))   # the host now sends 4689
    check(chain(tr, c) == [(h_of(tr, p), 1, "lifetime_tracked")], f"exit telemetry -> lifetime_tracked: {chain(tr, c)}")
    first = tr.alert_lineage(c)
    tr.observe(copy.deepcopy(c))  # redelivery of the child start
    check(tr.alert_lineage(c) == first and tr.stats["missed_exit_total"] == 0,
          "redelivered start: same lineage, no missed exit counted")

    # --- PID reuse after 4689 never links to the dead process -------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr)
    old = ev("start", 300, T0, image=r"c:\w\old.exe")
    tr.observe(old)
    tr.observe(ev("exit", 300, T0 + 10 * S, image=r"c:\w\old.exe"))
    late = ev("start", 400, T0 + 20 * S, ppid=300)  # names pid 300 AFTER its exit, before any reuse
    tr.observe(late)
    got = chain(tr, late)
    check(got == [], f"PID reused/named after 4689: no link to the exited process: {got}")
    check(tr.reject_counts.get("parent_exited") == 1, f"rejected as parent_exited: {tr.reject_counts}")
    new = ev("start", 300, T0 + 30 * S, image=r"c:\w\new.exe")
    tr.observe(new)
    kid = ev("start", 500, T0 + 40 * S, ppid=300, parent_image=r"c:\w\new.exe")
    tr.observe(kid)
    check(chain(tr, kid) == [(h_of(tr, new), 1, "lifetime_tracked")], f"child of the NEW holder links to it: {chain(tr, kid)}")
    check(h_of(tr, new) != h_of(tr, old), "the two holders of one pid have different identities")
    liar = ev("start", 501, T0 + 41 * S, ppid=300, parent_image=r"c:\w\old.exe")
    tr.observe(liar)
    check(chain(tr, liar) == [], "ParentProcessName disagrees with the pid's current holder: no link")
    # exit within EPS: links, graded down; exit beyond EPS: rejected (covered above)
    tr.observe(ev("start", 600, T0 + 50 * S, image=r"c:\w\p.exe"))
    tr.observe(ev("exit", 600, T0 + 60 * S, image=r"c:\w\p.exe"))
    near = ev("start", 601, T0 + 60 * S + 500, ppid=600)
    tr.observe(near)
    got = chain(tr, near)
    check(len(got) == 1 and got[0][2] == "lifetime_untracked", f"exit within EPS: linked, lifetime_untracked: {got}")

    # --- missed exit (reuse with no 4689) -----------------------------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr)
    a1 = ev("start", 700, T0, image=r"c:\w\a.exe")
    tr.observe(a1)
    tr.observe(ev("start", 700, T0 + 30 * S, image=r"c:\w\b.exe"))
    check(tr.stats["missed_exit_total"] == 1, "a new start of an open pid counts one missed exit")
    mid = ev("start", 701, T0 + 10 * S, ppid=700)
    tr.observe(mid)  # late child record (event time between the two holders); clock step? 10 s back > EPS
    check(tr.stats["clock_step_total"] == 1, "a record 20 s earlier than the host's latest is a clock step")
    check(chain(tr, mid) == [], f"the stepped record never links across the step: {chain(tr, mid)}")
    tr2 = L.LineageTracker()
    warm(tr2)
    tr2.observe(a1)
    kid2 = ev("start", 702, T0 + 10 * S, ppid=700)
    tr2.observe(kid2)
    tr2.observe(ev("start", 700, T0 + 30 * S, image=r"c:\w\b.exe"))
    got = chain(tr2, kid2)
    check(len(got) == 1 and got[0][2] == "lifetime_untracked",
          f"parent whose exit was later found missed: still linked (it was alive), untracked: {got}")

    # --- parent start never seen / cold host ------------------------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr)
    orphan = ev("start", 800, T0, ppid=4)
    tr.observe(orphan)
    check(chain(tr, orphan) == [] and tr.reject_counts.get("parent_start_unseen") == 1,
          "parent start never seen: no link, never a bare-PID guess")
    tr = L.LineageTracker()  # NOT warmed: first record at T0
    tr.observe(ev("start", 100, T0))
    cold = ev("start", 200, T0 + 30 * S, ppid=100)
    tr.observe(cold)
    check(chain(tr, cold) == [] and tr.reject_counts.get("host_cold") == 1,
          "child inside warm_since + LAG_GUARD: no link (tracker restart guard)")
    after = ev("start", 201, T0 + 61 * S, ppid=100)
    tr.observe(after)
    check(len(chain(tr, after)) == 1, "after the lag guard the same parent links")

    # --- ancestor walk ------------------------------------------------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr)
    procs = []
    for i in range(10):  # a 10-level chain: pid 1000+4i, each started 1 s after its parent
        e = ev("start", 1000 + 4 * i, T0 + i * S, ppid=(1000 + 4 * (i - 1)) if i else 900,
               image=rf"c:\w\p{i}.exe", parent_image=(rf"c:\w\p{i - 1}.exe" if i else None))
        tr.observe(e)
        procs.append(e)
    deep = chain(tr, procs[9])
    check([x[1] for x in deep] == list(range(1, 9)), f"walk stops at MAX_HOPS 8: {[x[1] for x in deep]}")
    check([x[0] for x in deep] == [h_of(tr, procs[9 - k]) for k in range(1, 9)], "ancestors in order, nearest first")
    check(chain(tr, procs[3]) == [(h_of(tr, procs[3 - k]), k, "lifetime_untracked") for k in (1, 2, 3)],
          "a 3-deep process carries exactly its 3 ancestors")
    # a broken middle hop (start missing) stops the walk there: no skipping
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(procs[0])
    tr.observe(procs[2])   # procs[1] (pid 1004) never seen
    tr.observe(procs[3])
    check(chain(tr, procs[3]) == [(h_of(tr, procs[2]), 1, "lifetime_untracked")],
          f"walk never skips a failed hop: {chain(tr, procs[3])}")
    # weakest grade so far: hop 1 tracked, hop 2 untracked (exit within EPS) -> entry 2 untracked
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("exit", 31337, T0 - 60 * S, image=r"c:\w\z.exe"))
    g1 = ev("start", 10, T0, image=r"c:\w\g.exe")
    p1 = ev("start", 20, T0 + 10 * S, ppid=10, image=r"c:\w\p.exe")
    tr.observe(g1)
    tr.observe(ev("exit", 10, T0 + 10 * S - 300, image=r"c:\w\g.exe"))
    tr.observe(p1)
    c1 = ev("start", 30, T0 + 20 * S, ppid=20)
    tr.observe(c1)
    check([x[2] for x in chain(tr, c1)] == ["lifetime_tracked", "lifetime_untracked"],
          f"grade of entry k is the weakest of hops 1..k: {chain(tr, c1)}")

    # --- senders never share a tree -----------------------------------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr, auth="wks-1")
    warm(tr, auth="evil")
    gp = ev("start", 100, T0, auth="wks-1")
    tr.observe(gp)
    forged = ev("start", 200, T0 + 5 * S, ppid=100, auth="evil")   # same host name, another sender
    tr.observe(forged)
    check(chain(tr, forged) == [], "a second sender naming host A's pid finds nothing (sender is in the state key)")
    genuine = ev("start", 201, T0 + 6 * S, ppid=100, auth="wks-1")
    tr.observe(genuine)
    lin = tr.alert_lineage(genuine)
    check(len(lin["ancestors"]) == 1 and lin["trust"] == "observed", f"same sender links, observed: {lin}")
    check(h_of(tr, ev("start", 100, T0, auth="evil")) != h_of(tr, gp), "same host/pid/time, other sender: other hash")

    # --- eviction never turns a reuse into a false link ---------------------------------------------------------------
    tr = L.LineageTracker(host_cap=3)
    warm(tr)            # occupies 1 slot (pid 9999)
    tr.observe(ev("start", 8, T0, image=r"c:\w\old.exe"))
    tr.observe(ev("start", 8, T0 + 20 * S, image=r"c:\w\new.exe"))   # old holder now end_unknown
    tr.observe(ev("start", 12, T0 + 21 * S))                          # cap 3 -> evict the oldest unit
    check(8 not in tr._hosts[next(iter(tr._hosts))].procs or 9999 not in tr._hosts[next(iter(tr._hosts))].procs,
          "a whole (host, pid) unit was evicted")
    hk = next(iter(tr._hosts))
    host = tr._hosts[hk]
    if 8 in host.procs:
        check(len(host.procs[8]) == 2, "pid 8's two lifetimes stay together (never the newer alone)")
    tr2 = L.LineageTracker(host_cap=2)
    tr2.observe(ev("start", 8, T0 - 200 * S, image=r"c:\w\old.exe"))
    tr2.observe(ev("start", 8, T0 - 100 * S, image=r"c:\w\new.exe"))
    tr2.observe(ev("start", 12, T0 - 99 * S))   # 3 lifetimes > cap 2: unit pid 8 evicted as a unit
    late = ev("start", 40, T0 - 150 * S + 0, ppid=8)
    # late record between the two holders: also a clock step; use a fresh epoch-free check through _hop directly
    h2 = tr2._hosts[next(iter(tr2._hosts))]
    check(8 not in h2.procs and h2.tomb.get(8, 0) >= T0 - 100 * S,
          f"evicted unit leaves a tombstone at its latest known time: {h2.tomb}")
    check(tr2._hop(h2, 8, T0 - 150 * S, 40, None, 0) is None, "lookup behind the tombstone: no link")
    del late

    # --- clock step ---------------------------------------------------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr)
    par = ev("start", 100, T0)
    tr.observe(par)
    tr.observe(ev("start", 104, T0 + 200 * S))
    tr.observe(ev("start", 108, T0 + 150 * S))        # host clock steps back 50 s
    kid = ev("start", 112, T0 + 160 * S, ppid=100)
    tr.observe(kid)
    got = chain(tr, kid)
    check(tr.stats["clock_step_total"] == 1 and got == [],
          f"no link straddles a clock step: steps={tr.stats['clock_step_total']} chain={got}")
    check(tr.reject_counts.get("clock_step") == 1, "rejected as clock_step")

    # --- horizon pruning keeps a tombstone ----------------------------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("start", 100, T0, image=r"c:\w\a.exe"))
    tr.observe(ev("exit", 100, T0 + S, image=r"c:\w\a.exe"))
    tr.observe(ev("start", 104, T0 + 20 * 60 * S))  # 20 min later: pid 100's exited lifetime is past the horizon
    hst = tr._hosts[next(iter(tr._hosts))]
    check(100 not in hst.procs and tr.stats["pruned_lifetimes_total"] >= 1, "exited lifetime pruned after the horizon")

    # --- a 4689 whose image disagrees tombstones the pid --------------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("start", 100, T0, image=r"c:\w\a.exe"))
    tr.observe(ev("exit", 100, T0 + 5 * S, image=r"c:\w\b.exe"))
    k = ev("start", 200, T0 + 6 * S, ppid=100)
    tr.observe(k)
    check(chain(tr, k) == [] and tr.stats["reuse_tombstone_total"] == 1,
          "exit record for another image than the held one: unseen reuse, pid blocked")

    # --- replicas / switch --------------------------------------------------------------------------------------------
    check(L.lineage_enabled({})[0] is True, "default: on (one replica)")
    check(L.lineage_enabled({"FENGARDE_WS4_REPLICAS": "2"})[0] is False, "two declared replicas: off")
    check(L.lineage_enabled({"FENGARDE_WS4_REPLICAS": "two"})[0] is False, "unparseable replicas: off (fail closed)")
    check(L.lineage_enabled({"FENGARDE_LINEAGE": "0"})[0] is False, "FENGARDE_LINEAGE=0: off")

    # --- real Detector + make_alert -----------------------------------------------------------------------------------
    import main as ws4  # noqa: PLC0415
    det = ws4.Detector(plugin_rule_dirs=[])
    check(det.lineage is not None, f"Detector has a tracker by default ({det.lineage_status})")
    sys.path.insert(0, str(HERE.parent / "ws2-normalization"))
    import importlib.util  # noqa: PLC0415
    spec = importlib.util.spec_from_file_location("ws2_main_for_lineage", HERE.parent / "ws2-normalization" / "main.py")
    ws2 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ws2)

    def norm(rec, iid):
        e, errs = ws2.normalize_one({"source_type": "windows_eventlog", "raw": rec,
                                     "meta": {"received_at": rec["TimeCreated"] // 1000, "ingest_id": iid}})
        check(e is not None and not errs, f"{iid} normalizes: {errs}")
        return e

    def rec4688(pid, ppid, ts, image, parent, cmd):
        return {"EventID": 4688, "TimeCreated": ts, "Computer": "FIN-WKS-3", "SubjectUserName": "amy",
                "SubjectDomainName": "CORP", "NewProcessId": hex(pid), "ProcessId": hex(ppid),
                "NewProcessName": image, "ParentProcessName": parent, "CommandLine": cmd}

    explorer, word = r"C:\Windows\explorer.exe", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
    cmd, ps = r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    seq = [
        norm(rec4688(0x1a0, 0x10, T0 - 300 * S, explorer, r"C:\Windows\System32\userinit.exe", "explorer.exe"), "e0"),
        norm(rec4688(0x2b4, 0x1a0, T0, word, explorer, "WINWORD.EXE /n invoice.docm"), "e1"),
        norm(rec4688(0x3c8, 0x2b4, T0 + 4 * S, cmd, word, "cmd.exe /c powershell"), "e2"),
        norm(rec4688(0x4dc, 0x3c8, T0 + 6 * S, ps, cmd, "powershell.exe -nop -w hidden -e SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"), "e3"),
    ]
    alerts = {}
    for e in seq:
        e2, matched, _ = det.process(copy.deepcopy(e))
        lin = det.alert_lineage(e2)
        for r in matched:
            a = ws4.make_alert(e2, r, e2["siem"]["score"], lineage=lin)
            alerts.setdefault(e["siem"]["ingest_id"], []).append(a)
    check("e2" in alerts and "e3" in alerts, f"office-spawns-shell and encoded-PowerShell fire on 4688: {sorted(alerts)}")
    for iid, al in alerts.items():
        for a in al:
            check("lineage" in a and "causal_keys" not in a, f"{iid} {a['rule_id']}: lineage present, no causal key")
            check(all(k.get("ns") != "rproc" for k in a.get("causal_keys") or []), "rproc never in causal_keys")
            check(json.dumps(a.get("lineage")).count('"h"') <= 8, "at most 8 ancestor hashes")
    if "e2" in alerts and "e3" in alerts:
        l2, l3 = alerts["e2"][0]["lineage"], alerts["e3"][0]["lineage"]
        check([x["hops"] for x in l3["ancestors"]] == [1, 2, 3], f"powershell: cmd, word, explorer: {l3['ancestors']}")
        check(l3["ancestors"][0]["h"] == l2["self"], "powershell's 1-hop ancestor is cmd's own identity")
        check(all(x["grade"] == "lifetime_untracked" for x in l3["ancestors"]), "no 4689 seen: untracked")
    # redelivery of the trigger yields the same alert lineage
    again = det.alert_lineage(det.process(copy.deepcopy(seq[3]))[0])
    check(again == alerts.get("e3", [{}])[0].get("lineage"), "redelivered trigger: identical lineage")
    # an event without lineage, and the off switch
    plain = {"class_uid": 1002, "activity_id": 1, "time": T0, "siem": {"tenant": "t1", "ingest_id": "x"}}
    check(det.alert_lineage(det.process(plain)[0]) is None, "an event without siem.lineage gets no alert lineage")
    os.environ["FENGARDE_WS4_REPLICAS"] = "3"
    try:
        off = ws4.Detector(plugin_rule_dirs=[])
        check(off.lineage is None and off.alert_lineage(seq[3]) is None, "3 declared replicas: no tracker, no lineage")
        e2, matched, _ = off.process(copy.deepcopy(seq[2]))
        check(all("lineage" not in ws4.make_alert(e2, r, 0, lineage=off.alert_lineage(e2)) for r in matched),
              "tracker off: alerts carry no lineage")
    finally:
        os.environ.pop("FENGARDE_WS4_REPLICAS", None)
    m = det.metrics()
    check(m.get("lineage_observed_start") == 4 and "lineage_hosts" in m, f"lineage metrics exported: {m.get('lineage_observed_start')}")

    if FAILS:
        for f in FAILS:
            print("FAIL:", f)
        print(f"{len(FAILS)} failure(s)")
        return 1
    print("PASS: ws4 lineage tracker + alert lineage (S13 WP-R3)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
