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
       iid=None, ip=None, method="token", source=None):
    lin = {"family": "win_security", "op": op, "host": host, "pid": pid, "ts_ms": ts, "image": image}
    if ppid is not None:
        lin["ppid"] = ppid
    if parent_image is not None:
        lin["parent_image"] = parent_image
    siem = {"tenant": tenant, "lineage": lin, "ingest_id": iid or f"{host}-{op}-{pid}-{ts}"}
    if auth:
        siem["sender"] = {"auth": {"method": method, "id": auth}}
    elif ip:
        siem["sender"] = {"ip": ip}                         # a token-less sender: only its peer address is known
    elif source:
        siem["sender"] = {"source": source}                 # a token-less sender: only a label it chose itself
    return {"time": ts, "siem": siem}


def addr(k) -> str:
    return f"10.{k >> 16 & 255}.{k >> 8 & 255}.{k & 255}"


def h_of(tracker, e):
    return tracker.alert_lineage(e)["self"]


def chain(tracker, e):
    lin = tracker.alert_lineage(e)
    return [(a["h"], a["hops"], a["grade"]) for a in (lin or {}).get("ancestors", [])]


def warm(tr, host="WKS-1", tenant="t1", auth=None):
    """A host is cold for LAG_GUARD after first sight: feed one unrelated record 2 minutes before T0."""
    tr.observe(ev("start", 9999, T0 - 120 * S, host=host, tenant=tenant, auth=auth, image=r"c:\w\idle.exe"))


def all_senders(tr) -> dict:
    """Fair-share identity -> sender, over both pools (one flat table before the token-less pool)."""
    return tr._senders if hasattr(tr, "_senders") else {**tr._verified.senders, **tr._tokenless.senders}


def consistent(tr) -> str:
    """'' when the tracker's counters and eviction indexes agree with its state, else what disagrees."""
    if tr._lifetimes != sum(h.size for h in tr._hosts.values()):
        return f"total {tr._lifetimes} != sum of hosts"
    if tr._tombs != sum(len(h.tomb) for h in tr._hosts.values()):
        return f"tombstones {tr._tombs} != sum of hosts"
    held = getattr(tr, "_held", None)
    if held is not None:                                    # held exits (RD1 mirror finding)
        if held != sum(len(h.held) for h in tr._hosts.values()):
            return f"held exits {held} != sum of hosts"
        for key, h in tr._hosts.items():
            per_pid = [(p, ts, img) for p, xs in h.held_pid.items() for ts, img in xs]
            if len(per_pid) != len(h.held) or set(per_pid) != set(h.held):
                return f"{key}: held-exit indexes disagree"
            if any(not xs for xs in h.held_pid.values()) or len(h.held) > tr.exit_hold_cap:
                return f"{key}: an empty held-exit list is kept, or the host is over EXIT_HOLD_CAP"
    if getattr(tr, "_doubts", 0) != sum(len(getattr(h, "doubt", ())) for h in tr._hosts.values()):
        return "doubted exits: total != sum of hosts"
    for fid, s in all_senders(tr).items():
        mine = [h for h in tr._hosts.values() if h.snd is s]
        if s.hosts != len(mine) or s.hosts == 0:
            return f"sender {fid}: {s.hosts} hosts counted, {len(mine)} held"
        if s.units != sum(h.size + len(h.tomb) + len(getattr(h, "held", ())) + len(getattr(h, "doubt", ())) for h in mine):
            return f"sender {fid}: units {s.units} != its hosts' lifetimes + tombstones + held exits"
    if any(h.snd is None or all_senders(tr).get(h.snd.fid) is not h.snd for h in tr._hosts.values()):
        return "a host's sender is not in the sender table"
    if hasattr(tr, "_tokenless"):                           # the two pools (token-less senders count as one)
        for name, pool, auth in (("verified", tr._verified, True), ("token-less", tr._tokenless, False)):
            if any((fid[1] == "auth") is not auth or s.pool is not pool for fid, s in pool.senders.items()):
                return f"a sender is in the wrong pool ({name})"
            if (pool.hosts, pool.units) != (sum(s.hosts for s in pool.senders.values()),
                                            sum(s.units for s in pool.senders.values())):
                return f"{name} pool: {pool.hosts} hosts / {pool.units} units != the sum of its senders"
            for by_units in (False, True):
                top = pool.most_over(by_units)
                if (top.over(by_units) if top else None) != max((s.over(by_units) for s in pool.senders.values()),
                                                                default=None):
                    return f"{name} pool: the ranking (units={by_units}) misses the sender most over"
    drop_q = getattr(tr, "_drop_q", None)
    if drop_q is not None:                                  # the per-sender dropped-host table (S10 round)
        if sum(len(q.items) for q in drop_q.values()) != len(tr._dropped) or set(tr._drop_owner) != set(tr._dropped):
            return "dropped-host queues disagree with the dropped-host table"
        if any(not q.items for q in drop_q.values()) or len(tr._dropped) > tr.drop_cap:
            return "an empty dropped-host queue is kept, or the table is over its cap"
        if any(tr._drop_owner[d] is not q for q in drop_q.values() for d in q.items):
            return "a dropped host's owner is not its queue"
        for share in (tr._drop_verified, tr._drop_tokenless) if hasattr(tr, "_drop_tokenless") else ():
            mine = [q for q in drop_q.values() if q.share is share]
            if ({(n, k) for n, b in share.by_over.items() for k in b}
                    != {(len(q.items) - q.res, q.key) for q in mine if len(q.items) > q.res}
                    or share.top != max(share.by_over, default=0) or share.held != sum(len(q.items) for q in mine)):
                return "dropped-host count buckets disagree with the queues"
    for key, h in tr._hosts.items():
        if h.size != sum(len(v) for v in h.procs.values()):
            return f"{key}: size {h.size} != lifetimes held"
        if set(h.act) != set(h.procs):
            return f"{key}: activity index keys differ from held pids"
        if any(h.act[p] != L._act(h.procs[p]) for p in h.procs):
            return f"{key}: stale activity value"
    return ""


class _NaiveCap(L.LineageTracker):
    """Reference: the pre-review eviction, a full scan of every pid for min((activity, pid))."""

    def _cap(self, h):
        while h.size > self.host_cap:
            victim = min(h.procs, key=lambda p: (max(lf.end or lf.end_unknown or lf.start for lf in h.procs[p]), p))
            self._drop_prefix(h, victim, len(h.procs[victim]))
            self.stats["evicted_pid_units_total"] += 1


def _state(tr) -> dict:
    return {k: ({p: [(lf.start, lf.end, lf.end_unknown, lf.epoch) for lf in v] for p, v in sorted(h.procs.items())},
                dict(sorted(h.tomb.items())))
            for k, h in tr._hosts.items()}


def review_311_cases() -> None:
    """Review of PR #311: B1 (eviction cost and memory bound), S1 (redelivery never opens a clock epoch), N1 (no
    ParentProcessName: graded untracked)."""
    import random  # noqa: PLC0415
    import time  # noqa: PLC0415

    # --- S1: a redelivered OLD record changes nothing (it used to open a clock epoch and drop every link) ----------
    for redeliver in (None, "start", "exit"):
        tr = L.LineageTracker()
        warm(tr)
        par = ev("start", 100, T0, image=r"c:\w\svc.exe")
        old_s = ev("start", 700, T0 - 30 * S, image=r"c:\w\o.exe")
        old_x = ev("exit", 700, T0 - 20 * S, image=r"c:\w\o.exe")
        for e in (old_s, old_x, par, ev("start", 101, T0 + 9 * S, image=r"c:\w\b.exe")):
            tr.observe(e)
        if redeliver:
            tr.observe(copy.deepcopy(old_s if redeliver == "start" else old_x))   # 39 s behind the host's latest
        kid = ev("start", 200, T0 + 10 * S, ppid=100, parent_image=r"c:\w\svc.exe")
        tr.observe(kid)
        got = chain(tr, kid)
        check(len(got) == 1 and tr.stats["clock_step_total"] == 0,
              f"redelivered old {redeliver}: link kept, no clock step: {got} steps={tr.stats['clock_step_total']}")
        check(tr.stats["redelivered_total"] == (1 if redeliver else 0), f"redelivered {redeliver} counted once")
    # the held lifetime is gone (evicted at HOST_CAP), the bounded identity set still knows the record
    tr = L.LineageTracker(host_cap=2)
    warm(tr)
    gone = ev("start", 1, T0, image=r"c:\w\g.exe")
    for e in (gone, ev("start", 2, T0 + 5 * S), ev("start", 3, T0 + 9 * S)):
        tr.observe(e)
    check(not any(lf.start == T0 for lf in next(iter(tr._hosts.values())).procs.get(1, [])), "pid 1 unit evicted")
    tr.observe(copy.deepcopy(gone))
    check(tr.stats["clock_step_total"] == 0 and tr.stats["redelivered_total"] == 1,
          f"redelivery of an evicted record: no clock step ({tr.stats})")
    # a UNIQUE late record still opens an epoch (disclosed jitter limit); the bounded set is not a reorder buffer
    tr.observe(ev("start", 4, T0 - 30 * S))
    check(tr.stats["clock_step_total"] == 1, "a unique record 39 s late is still a clock step (limit 2)")

    # --- B1: heap eviction picks exactly the victim the old full scan picked --------------------------------------
    rng = random.Random(311)
    fast, slow = L.LineageTracker(host_cap=25, max_lifetimes=10 ** 9), _NaiveCap(host_cap=25, max_lifetimes=10 ** 9)
    for tr in (fast, slow):
        warm(tr)
    t, mismatch, bad = T0, None, ""
    imgs = [r"c:\w\a.exe", r"c:\w\b.exe", r"c:\w\c.exe"]
    for i in range(4000):
        t += rng.choice((0, 200, 700, 1500, 4000))
        pid = rng.randrange(1, 60)
        if rng.random() < 0.65:
            e = ev("start", pid, t, ppid=rng.randrange(1, 60), image=rng.choice(imgs),
                   parent_image=rng.choice(imgs + [None]))
        else:
            e = ev("exit", pid, t, image=rng.choice(imgs))
        for tr in (fast, slow):
            tr.observe(copy.deepcopy(e))
        if e["siem"]["lineage"]["op"] == "start" and fast.alert_lineage(e) != slow.alert_lineage(e):
            mismatch = (i, "lineage")
        if mismatch is None and i % 97 == 0 and _state(fast) != _state(slow):
            mismatch = (i, "state")
        bad = bad or consistent(fast)
    check(mismatch is None and _state(fast) == _state(slow), f"heap eviction == full-scan eviction: {mismatch}")
    check(fast.stats["evicted_pid_units_total"] > 100, f"the run evicted: {fast.stats['evicted_pid_units_total']}")
    check(bad == "", f"counters and indexes consistent: {bad}")

    # --- B1: per-start cost at HOST_CAP stays flat (it was O(pids): ~15.7 ms per start at 8 192) -----------------
    tr = L.LineageTracker()          # default HOST_CAP 8 192; a host without 4689 never prunes unique pids
    warm(tr)
    t = T0
    ts_fill = time.perf_counter()
    for pid in range(1, L.HOST_CAP + 1):
        t += 2 * S
        tr.observe(ev("start", pid, t, ppid=pid - 1 if pid > 1 else None))
    fill = (time.perf_counter() - ts_fill) / L.HOST_CAP
    held = tr.metrics()["lifetimes"]
    n_more = 3000
    ts_cap = time.perf_counter()
    for pid in range(L.HOST_CAP + 1, L.HOST_CAP + 1 + n_more):
        t += 2 * S
        tr.observe(ev("start", pid, t, ppid=pid - 1))
    at_cap = (time.perf_counter() - ts_cap) / n_more
    check(held == L.HOST_CAP and tr.metrics()["lifetimes"] <= L.HOST_CAP, f"host held at the cap: {held}")
    check(tr.stats["evicted_pid_units_total"] >= n_more - 1, "every start at the cap evicted one unit")
    print(f"  per-start cost: {fill * 1e6:.0f} us filling to HOST_CAP, {at_cap * 1e6:.0f} us at it")
    check(at_cap < 5e-3 and at_cap < 8 * max(fill, 1e-6),
          f"per-start cost at the cap {at_cap * 1e6:.0f} us vs {fill * 1e6:.0f} us below it (bound 5 ms and 8x)")
    h1 = next(iter(tr._hosts.values()))
    check(len(h1.heap) <= 2 * len(h1.act) + 64, f"eviction heap stays bounded: {len(h1.heap)} for {len(h1.act)}")
    check(consistent(tr) == "", f"consistent after the cap run: {consistent(tr)}")

    # --- B1: memory guard over all hosts, LRU host first, never the host being written ---------------------------
    tr = L.LineageTracker(max_lifetimes=50)
    worst = 0
    for k in range(4):
        host = f"SRV-{k}"
        for j in range(30):
            tr.observe(ev("start", 1000 + j, T0 + (k * 100 + j) * S, host=host))
            worst = max(worst, tr.metrics()["lifetimes"])
            check(any(key[3] == host for key in tr._hosts), f"{host} is never evicted while it writes")
    check(worst <= 50, f"never more than MAX_LIFETIMES held: {worst}")
    check(tr.stats["evicted_hosts_lifetime_cap_total"] >= 2, f"LRU hosts evicted: {tr.stats}")
    check(consistent(tr) == "", f"consistent after the guard: {consistent(tr)}")
    check(L.LineageTracker().max_lifetimes == L.MAX_LIFETIMES, "default memory guard")
    os.environ["FENGARDE_LINEAGE_MAX_LIFETIMES"] = "1234"
    try:
        check(L.LineageTracker().max_lifetimes == 1234, "FENGARDE_LINEAGE_MAX_LIFETIMES sets the guard")
    finally:
        os.environ.pop("FENGARDE_LINEAGE_MAX_LIFETIMES", None)

    # --- B1: host table full: least recently touched host goes, via the heap --------------------------------------
    tr = L.LineageTracker(max_hosts=3)
    for k, ts in enumerate((T0, T0 + 1 * S, T0 + 2 * S)):
        tr.observe(ev("start", 1, ts, host=f"H{k}"))
    tr.observe(ev("start", 2, T0 + 3 * S, host="H0"))        # H0 touched again; H1 is now the oldest
    tr.observe(ev("start", 1, T0 + 4 * S, host="H3"))
    check(sorted(k[3] for k in tr._hosts) == ["H0", "H2", "H3"], f"LRU host H1 evicted: {sorted(tr._hosts)}")
    check(consistent(tr) == "", f"consistent after host eviction: {consistent(tr)}")

    # --- N1: no ParentProcessName on the child's 4688 -> no reuse name check -> lifetime_untracked ---------------
    tr = L.LineageTracker()
    warm(tr)
    par = ev("start", 100, T0, image=r"c:\w\svc.exe")
    tr.observe(par)
    tr.observe(ev("exit", 777, T0 + 1 * S, image=r"c:\x\other.exe"))   # the host sends 4689
    named = ev("start", 200, T0 + 5 * S, ppid=100, parent_image=r"c:\w\svc.exe")
    bare = ev("start", 201, T0 + 6 * S, ppid=100)
    tr.observe(named)
    tr.observe(bare)
    check(chain(tr, named) == [(h_of(tr, par), 1, "lifetime_tracked")], f"named parent: tracked {chain(tr, named)}")
    check(chain(tr, bare) == [(h_of(tr, par), 1, "lifetime_untracked")],
          f"no ParentProcessName: linked, lifetime_untracked {chain(tr, bare)}")


def review_311_delta_cases() -> None:
    """Delta review of PR #311: S3 / N15 (tombstones were unbounded: every pid unit evicted at HOST_CAP left one,
    and only HORIZON in event time removed them, so a stream with one frozen ts_ms never pruned any)."""
    # --- S3: same-ts unique-pid churn without 4689 (review probe E). Old code: tombstones grew with every record --
    tr = L.LineageTracker(host_cap=50, tomb_cap=200, max_lifetimes=10 ** 9)
    warm(tr)
    worst, bad = 0, ""
    for pid in range(1, 5001):
        tr.observe(ev("start", 10_000 + pid, T0))          # every start carries the same ts_ms
        worst = max(worst, max((len(h.tomb) for h in tr._hosts.values()), default=0))
        if pid % 250 == 0:
            bad = bad or consistent(tr)
    check(worst <= 200, f"tombstones per host stay at most TOMB_CAP under same-ts churn: peak {worst}")
    check(tr.stats["pruned_lifetimes_total"] == 0, "the frozen clock never prunes: the cap, not pruning, bounds it")
    check(tr.stats["evicted_hosts_tomb_cap_total"] >= 15, f"the host was dropped at the cap: {tr.stats}")
    check(bad == "" and consistent(tr) == "", f"counters consistent under churn: {bad or consistent(tr)}")
    check(tr.metrics()["tombstones"] == sum(len(h.tomb) for h in tr._hosts.values()), "metrics count tombstones")

    # --- S3: a host dropped at TOMB_CAP comes back COLD: nothing links until LAG_GUARD has passed -----------------
    tr = L.LineageTracker(host_cap=2, tomb_cap=3, max_lifetimes=10 ** 9)
    warm(tr)
    for pid in range(1, 6):                                 # 5 starts at cap 2 -> 4 evictions -> 4 tombstones > 3
        tr.observe(ev("start", pid, T0 + pid * 10))
    check(tr.stats["evicted_hosts_tomb_cap_total"] == 1 and not tr._hosts, f"host dropped at the cap: {tr.stats}")
    par = ev("start", 100, T0 + 1 * S, image=r"c:\w\svc.exe")
    kid = ev("start", 200, T0 + 2 * S, ppid=100, parent_image=r"c:\w\svc.exe")
    tr.observe(par)
    tr.observe(kid)
    check(chain(tr, kid) == [] and tr.reject_counts.get("host_cold", 0) >= 1,
          f"after the drop the host is cold: {chain(tr, kid)} {tr.reject_counts}")

    # --- S3: tombstones count against MAX_LIFETIMES; the guard holds lifetimes + tombstones over all hosts --------
    tr = L.LineageTracker(host_cap=20, tomb_cap=100, max_lifetimes=300)
    worst = 0
    for i in range(6000):
        tr.observe(ev("start", 50_000 + i, T0, host=f"SRV-{i % 12}"))
        m = tr.metrics()
        worst = max(worst, m["lifetimes"] + m["tombstones"])
    check(worst <= 300, f"lifetimes + tombstones never pass MAX_LIFETIMES: peak {worst}")
    check(tr.stats["evicted_hosts_lifetime_cap_total"] > 0, f"the guard evicted hosts for tombstones: {tr.stats}")
    check(consistent(tr) == "", f"consistent after the guard: {consistent(tr)}")

    # --- N15: a tombstone blocks the lookup it stands for, and pruning removes it and its count ------------------
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("start", 100, T0, image=r"c:\w\svc.exe"))
    tr.observe(ev("exit", 100, T0 + 5 * S, image=r"c:\w\other.exe"))   # reuse signal: a different process exited
    check(tr.metrics()["tombstones"] == 1, f"the reuse signal left one tombstone: {tr.metrics()}")
    kid = ev("start", 200, T0 + 4 * S, ppid=100, parent_image=r"c:\w\svc.exe")
    tr.observe(kid)
    check(chain(tr, kid) == [] and tr.reject_counts.get("tombstone", 0) >= 1,
          f"the tombstone blocks the link: {chain(tr, kid)} {tr.reject_counts}")
    tr.observe(ev("exit", 100, T0 + 6 * S, image=r"c:\w\other.exe"))   # same pid again: no second entry
    check(tr.metrics()["tombstones"] == 1, "a second signal for the pid updates its entry, never adds one")
    tr.observe(ev("start", 300, T0 + L.HORIZON_MS + 30 * S))           # past HORIZON (+ the 10 s prune step)
    check(tr.metrics()["tombstones"] == 0 and consistent(tr) == "",
          f"pruned past HORIZON and uncounted: {tr.metrics()} {consistent(tr)}")


def review_311_rereview_cases() -> None:
    """Re-review of PR #311: S4 (host LRU ran on the sender's clock, so future-dated hosts were never evicted), N16
    (a future-dated first record kept a host cold until that date), S5 (dicts kept their peak size after emptying)."""
    import sys  # noqa: PLC0415

    future = T0 + 10 * 365 * 86_400 * S                     # ten years ahead

    # --- S4 / review probe F2: a future-dated flood from another sender, then real hosts keep linking -------------
    tr = L.LineageTracker(max_hosts=20)
    real = [f"R{k}" for k in range(5)]
    for host in real:
        warm(tr, host=host)
    for k in range(20):                                     # fills the whole host table, dated ten years ahead
        tr.observe(ev("start", 1, future, host=f"F{k}", auth="flood"))
    linked = tried = 0
    for j in range(30):                                     # 5 minutes of real activity, every real host each 10 s
        t = T0 + j * 10 * S
        for host in real:
            tr.observe(ev("start", 1000 + j, t, host=host, image=r"c:\w\svc.exe"))
            kid = ev("start", 2000 + j, t + 1 * S, host=host, ppid=1000 + j, parent_image=r"c:\w\svc.exe")
            tr.observe(kid)
            if host == "R0" and j >= 8:                     # past the cold minute after the flood evicted R0
                tried += 1
                linked += len(chain(tr, kid)) == 1
    check(tried == 22 and linked == tried, f"after a future-dated flood the victim links again: {linked}/{tried}")
    check(sum(1 for k in tr._hosts if k[3].startswith("F")) <= 15,
          f"flood hosts are evicted as real hosts arrive: {sorted(k[3] for k in tr._hosts)}")
    check(consistent(tr) == "", f"consistent after the flood: {consistent(tr)}")

    # --- N16: a host whose FIRST record is future-dated is cold from its first real record, not for ten years -----
    tr = L.LineageTracker()
    tr.observe(ev("start", 1, future, image=r"c:\w\x.exe"))   # e.g. right after the host was dropped
    par = ev("start", 100, T0, image=r"c:\w\svc.exe")         # a clock step: a new epoch, cold from here
    tr.observe(par)
    early = ev("start", 200, T0 + 30 * S, ppid=100, parent_image=r"c:\w\svc.exe")
    late = ev("start", 201, T0 + 70 * S, ppid=100, parent_image=r"c:\w\svc.exe")
    tr.observe(early)
    tr.observe(late)
    check(chain(tr, early) == [], f"cold for LAG_GUARD after the step: {chain(tr, early)}")
    check(len(chain(tr, late)) == 1, f"links once LAG_GUARD has passed, not ten years later: {chain(tr, late)}")

    # --- S5: a host that filled and then emptied gets its tables rebuilt (dicts never shrink on delete) -----------
    tr = L.LineageTracker()
    warm(tr)
    for pid in range(1, 3001):
        tr.observe(ev("start", pid, T0))
        tr.observe(ev("exit", pid, T0 + 1 * S))
    h = next(iter(tr._hosts.values()))
    full = sys.getsizeof(h.procs) + sys.getsizeof(h.act)
    tr.observe(ev("start", 9000, T0 + L.HORIZON_MS + 30 * S))  # every exited lifetime is now past HORIZON
    h = next(iter(tr._hosts.values()))
    empty = sys.getsizeof(h.procs) + sys.getsizeof(h.act)
    check(h.size <= 2 and tr.stats["compacted_hosts_total"] == 1,
          f"emptied and compacted once: size {h.size}, {tr.stats['compacted_hosts_total']}")
    check(empty * 20 < full, f"tables rebuilt to the live size: {full} B -> {empty} B")
    check(consistent(tr) == "", f"consistent after compaction: {consistent(tr)}")
    par = ev("start", 9100, T0 + L.HORIZON_MS + 40 * S, image=r"c:\w\svc.exe")
    kid = ev("start", 9200, T0 + L.HORIZON_MS + 41 * S, ppid=9100, parent_image=r"c:\w\svc.exe")
    tr.observe(par)
    tr.observe(kid)
    check(len(chain(tr, kid)) == 1, f"the compacted host still links: {chain(tr, kid)}")

    # --- S5: images are held as fixed-size digests; the name check still tells 260-character paths apart ---------
    long_a = "c:\\" + "a" * 256 + ".exe"
    long_b = "c:\\" + "a" * 255 + "b.exe"                   # differs only in the last character before .exe
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("start", 100, T0, image=long_a.upper()))
    same = ev("start", 200, T0 + 1 * S, ppid=100, parent_image=long_a)   # case-folded: the same image
    other = ev("start", 201, T0 + 2 * S, ppid=100, parent_image=long_b)
    tr.observe(same)
    tr.observe(other)
    check(len(chain(tr, same)) == 1, f"same long image (case-folded) links: {chain(tr, same)}")
    check(chain(tr, other) == [] and tr.reject_counts.get("parent_name_mismatch", 0) >= 1,
          f"long images differing in one character do not: {chain(tr, other)} {tr.reject_counts}")
    held = next(iter(tr._hosts.values())).procs[100][0].image
    check(isinstance(held, int) and held.bit_length() <= 128, f"the tracker holds a 128-bit digest, not the path: {held!r}")
    check(L._img("") is None and L._img(None) is None, "an absent image stays absent (no name check, graded untracked)")


def review_311_fair_share_cases() -> None:
    """Re-review of PR #311, S6: one sender's VOLUME of new hosts (real timestamps) evicted every other sender's hosts,
    so long-lived parents (services.exe) never linked again. Hosts are now shared out per sender."""
    import sys  # noqa: PLC0415

    # --- S6 / review V1: senders A and B hold real hosts, sender C bursts new hosts; A's and B's old parents link ---
    tr = L.LineageTracker(max_hosts=50)
    real = [("A", f"A{k}") for k in range(3)] + [("B", f"B{k}") for k in range(3)]
    for auth, host in real:
        warm(tr, host=host, auth=auth)
        tr.observe(ev("start", 600, T0, host=host, auth=auth, image=r"c:\windows\system32\services.exe"))
    for k in range(500):                                    # ten times the host table, real timestamps
        tr.observe(ev("start", 1, T0 + 10 * S + k, host=f"C{k}", auth="C"))
    linked = 0
    for auth, host in real:
        kid = ev("start", 700, T0 + 120 * S, host=host, auth=auth, ppid=600,
                 parent_image=r"c:\windows\system32\services.exe")
        tr.observe(kid)
        linked += len(chain(tr, kid)) == 1
    check(linked == 6, f"after sender C's burst, A's and B's pre-burst parents still link: {linked}/6")
    by: dict[str, int] = {}
    for hk in tr._hosts:
        by[hk[1]] = by.get(hk[1], 0) + 1
    check(len(tr._hosts) == 50 and sum(v for s, v in by.items() if "C" in s) == 44,
          f"sender C keeps only the slots left over: {by}")
    check(consistent(tr) == "", f"consistent after the burst: {consistent(tr)}")

    # --- S6: a sender alone at the cap still evicts its own least recently arrived host --------------------------
    tr = L.LineageTracker(max_hosts=4)
    for k in range(4):
        tr.observe(ev("start", 1, T0 + k * S, host=f"S{k}", auth="solo"))
    tr.observe(ev("start", 2, T0 + 5 * S, host="S0", auth="solo"))      # S0 arrives again; S1 is now the oldest
    tr.observe(ev("start", 1, T0 + 6 * S, host="S4", auth="solo"))
    check(sorted(k[3] for k in tr._hosts) == ["S0", "S2", "S3", "S4"] and tr.stats["evicted_hosts_total"] == 1,
          f"a sole sender evicts its own LRU host: {sorted(k[3] for k in tr._hosts)}")
    check(consistent(tr) == "", f"consistent for a sole sender: {consistent(tr)}")

    # --- S6: the MAX_LIFETIMES guard takes from the sender holding the most lifetimes + tombstones ---------------
    tr = L.LineageTracker(max_lifetimes=200)
    for host in ("A0", "A1"):
        warm(tr, host=host, auth="A")
        tr.observe(ev("start", 600, T0, host=host, auth="A", image=r"c:\w\svc.exe"))
    for k in range(40):                                     # 40 hosts x 10 lifetimes from C: past the guard
        for j in range(10):
            tr.observe(ev("start", 1000 + j, T0 + 10 * S + j, host=f"C{k}", auth="C"))
    check(tr.stats["evicted_hosts_lifetime_cap_total"] > 0, f"the guard evicted: {tr.stats}")
    check(sum(1 for k in tr._hosts if k[3].startswith("A")) == 2, "the guard never took A's hosts for C's volume")
    kid = ev("start", 700, T0 + 120 * S, host="A0", auth="A", ppid=600, parent_image=r"c:\w\svc.exe")
    tr.observe(kid)
    check(len(chain(tr, kid)) == 1, f"A's pre-flood parent still links: {chain(tr, kid)}")
    check(tr._lifetimes + tr._tombs <= 200 and consistent(tr) == "", f"guard holds: {consistent(tr)}")

    # --- S6: unauthenticated senders are shared out by peer address --------------------------------------------
    e = ev("start", 1, T0, host="X")
    e["siem"]["sender"] = {"ip": "192.0.2.7"}
    fact = L.LineageTracker._fact(e)
    assert fact is not None
    check(L.LineageTracker._fair_id(e, L.LineageTracker._host_key(e, fact))[1:] == ("ip", "192.0.2.7"),
          "an unauthenticated sender is identified by its peer address for fair share")

    # --- N17: a host that peaked below 1 024 entries is compacted too (COMPACT_MIN) ------------------------------
    tr = L.LineageTracker()
    warm(tr)
    for pid in range(1, 201):
        tr.observe(ev("start", pid, T0))
        tr.observe(ev("exit", pid, T0 + 1 * S))
    full = sys.getsizeof(next(iter(tr._hosts.values())).procs)
    tr.observe(ev("start", 9000, T0 + L.HORIZON_MS + 30 * S))
    h = next(iter(tr._hosts.values()))
    check(tr.stats["compacted_hosts_total"] == 1 and sys.getsizeof(h.procs) * 4 < full,
          f"a 200-entry host is compacted: {full} B -> {sys.getsizeof(h.procs)} B, {tr.stats['compacted_hosts_total']}")



def review_311_s7_s8_cases() -> None:
    """Re-review of PR #311 at 05b8540a. S8: a dropped host that came back and stepped its clock back was warm over the
    time the dropped state covered, so a child linked to an OLDER start of its parent pid (a wrong parent). S7: one
    sender's burst cut a collector holding more than an equal share down to it, and the collector's returning hosts
    then evicted its own survivors; collectors can now hold a reserved share, and a sender at or under its share
    takes a slot from whoever is most over it."""
    import random  # noqa: PLC0415

    svc = r"c:\windows\system32\services.exe"
    t1 = T0
    # --- S8 / review probe R ------------------------------------------------------------------------------------
    tr = L.LineageTracker(max_hosts=1)
    warm(tr, host="H", auth="A")
    tr.observe(ev("start", 100, t1, host="H", auth="A", image=svc))          # the real parent
    tr.observe(ev("exit", 100, t1 + 25 * S, host="H", auth="A", image=svc))
    tr.observe(ev("start", 1, t1 + 30 * S, host="X", auth="B"))              # H is dropped (max_hosts 1)
    check("H" not in {k[3] for k in tr._hosts}, "probe R: H was dropped")
    tr.observe(ev("start", 2, t1 + 200 * S, host="H", auth="A"))             # H comes back
    tr.observe(ev("start", 3, t1 - 100 * S, host="H", auth="A"))             # backlog: a clock step, warm_since lowered
    tr.observe(ev("start", 100, t1 - 50 * S, host="H", auth="A", image=svc))  # a late, never-seen earlier pid-100 start
    kid = ev("start", 700, t1 + 20 * S, host="H", auth="A", ppid=100, parent_image=svc)
    tr.observe(kid)
    check(chain(tr, kid) == [] and tr.reject_counts.get("host_dropped", 0) >= 1,
          f"probe R: no link to the older pid-100 start over the dropped state's time: {chain(tr, kid)} {tr.reject_counts}")
    later = ev("start", 701, t1 + 300 * S, host="H", auth="A", ppid=2, image=r"c:\w\k.exe")
    tr.observe(ev("start", 2, t1 + 290 * S, host="H", auth="A"))
    tr.observe(later)
    check(len(chain(tr, later)) == 1, f"probe R: links after the covered time still work: {chain(tr, later)}")
    check(consistent(tr) == "", f"consistent after probe R: {consistent(tr)}")

    # the floor does NOT age out (re-review S11: an exit-less parent's start can be arbitrarily old)
    h = next(v for k, v in tr._hosts.items() if k[3] == "H")
    tr.observe(ev("start", 4, t1 + L.HORIZON_MS + 400 * S, host="H", auth="A"))
    check(h.floor > 0, f"the dropped-state floor is kept past HORIZON: {h.floor}")

    # the dropped-host table is bounded (oldest forgotten first, counted)
    tr = L.LineageTracker(max_hosts=1, drop_cap=3)
    for k in range(6):
        tr.observe(ev("start", 1, T0 + k * S, host=f"D{k}", auth="A"))
    check(len(tr._dropped) == 3 and tr.stats["dropped_floors_forgotten_total"] == 2,
          f"dropped-host floors bounded: {len(tr._dropped)} held, {tr.stats['dropped_floors_forgotten_total']} forgotten")

    # --- S7 / review probe, scaled 1:100: collector A (80 hosts) vs a 1 000-host burst from token B ------------------
    def collector_run(reserved):
        tr = L.LineageTracker(max_hosts=100, reserved=reserved)
        hosts = [f"A{k}" for k in range(80)]
        for host in hosts:
            warm(tr, host=host, auth="A")
            tr.observe(ev("start", 600, T0, host=host, auth="A", image=svc))
        for k in range(1000):
            tr.observe(ev("start", 1, T0 + 10 * S + k, host=f"B{k}", auth="B"))
            if k % 10 == 0:                                          # A keeps shipping from all its hosts
                host = hosts[(k // 10) % 80]
                tr.observe(ev("start", 5000 + k, T0 + 10 * S + k, host=host, auth="A", image=r"c:\w\n.exe"))
        linked = 0
        for host in hosts:
            kid = ev("start", 700, T0 + 120 * S, host=host, auth="A", ppid=600, parent_image=svc)
            tr.observe(kid)
            linked += len(chain(tr, kid)) == 1
        return tr, linked

    tr, linked = collector_run("t1/A=80")
    check(linked == 80, f"a reserved collector keeps its pre-burst links through another token's burst: {linked}/80")
    check(sum(1 for k in tr._hosts if k[3].startswith("A")) == 80 and len(tr._hosts) == 100,
          f"A holds its 80 reserved hosts: {sum(1 for k in tr._hosts if k[3].startswith('A'))}")
    check(consistent(tr) == "", f"consistent with a reservation: {consistent(tr)}")
    tr, linked = collector_run("")
    check(linked < 80, f"default (no reservation): a collector above an equal share loses hosts, as documented: {linked}/80")

    # --- S7: a sender at or under its share takes the slot from the sender most over it (no self-thrash) -------
    tr = L.LineageTracker(max_hosts=10)
    for k in range(4):
        tr.observe(ev("start", 1, T0 + k, host=f"A{k}", auth="A"))
    for k in range(6):
        tr.observe(ev("start", 1, T0 + 10 + k, host=f"B{k}", auth="B"))
    tr.observe(ev("start", 1, T0 + 20, host="A4", auth="A"))            # A (4) under B (6): B loses one
    a_held = sorted(k[3] for k in tr._hosts if k[3].startswith("A"))
    check(a_held == [f"A{k}" for k in range(5)] and sum(1 for k in tr._hosts if k[3].startswith("B")) == 5,
          f"a sender under the most-over sender takes the slot from it, not from its own survivors: {a_held}")
    tr.observe(ev("start", 1, T0 + 21, host="A5", auth="A"))            # a tie (5 = 5): A's own LRU goes
    check(sum(1 for k in tr._hosts if k[3].startswith("B")) == 5 and "A0" not in {k[3] for k in tr._hosts},
          f"on a tie the arriving sender evicts its own LRU host: {sorted(k[3] for k in tr._hosts)}")
    tr.observe(ev("start", 1, T0 + 22, host="B6", auth="B"))            # and so does B: no back-and-forth
    check(sum(1 for k in tr._hosts if k[3].startswith("A")) == 5 and "B0" not in {k[3] for k in tr._hosts},
          f"a tie never moves hosts between senders: {sorted(k[3] for k in tr._hosts)}")

    # --- S7: configuration ----------------------------------------------------------------------------------------
    check(L.parse_reserved("", 100) == ({}, "no reserved host shares (every sender gets an equal share)"), "default")
    check(L.parse_reserved("col-1=60,t2/col.2@x=20", 100)[0] == {("default", "col-1"): 60, ("t2", "col.2@x"): 20},
          "valid pairs parse; a pair without a tenant is the default tenant's")
    check(L.parse_reserved("t1/col=30,t2/col=30", 100)[0] == {("t1", "col"): 30, ("t2", "col"): 30},
          "the same token id in two tenants is two reservations")
    # N21: never an exception (ws4 must start), never a non-ASCII digit read as a number
    for bad in ("col-1", "col-1=0", "col-1=x", "a b=3", "col-1=5,col-1=6", "col-1=60,col-2=40", "a=\u00b2",
                "a=" + "9" * 5000, "a=\u0663", "a=1234567890", "T1/a=3", "t1/=3", "/a=3"):
        got, note = L.parse_reserved(bad, 100)
        check(got == {} and "nothing reserved" in note, f"invalid {bad!r} reserves nothing and says why: {note}")
    os.environ[L.RESERVED_ENV] = "t1/A=3"
    try:
        tr = L.LineageTracker(max_hosts=10)
        tr.observe(ev("start", 1, T0, host="A0", auth="A"))
        check(next(iter(all_senders(tr).values())).res == 3, f"{L.RESERVED_ENV} is read at start: {tr.reserved_note}")
    finally:
        os.environ.pop(L.RESERVED_ENV, None)
    tr = L.LineageTracker(max_hosts=10, reserved="t1/A=3")
    tr.observe(ev("start", 1, T0, host="A0", tenant="t1", auth="A"))
    tr.observe(ev("start", 1, T0, host="A0", tenant="t2", auth="A"))
    per_tenant = sorted((fid[0], s_.res) for fid, s_ in all_senders(tr).items())
    check(per_tenant == [("t1", 3), ("t2", 0)],
          f"one token id in two tenants is two senders; only t1's is reserved: {per_tenant}")

    # --- S7 fuzz: random senders and hosts; a reserved sender at or under its reservation never loses a host to
    # another sender's record, and the accounting stays consistent ----------------------------------------------
    rnd = random.Random(311)
    for trial in range(4):
        tr = L.LineageTracker(max_hosts=40, max_lifetimes=400, reserved="t1/R1=12,t1/R2=8")
        senders = ["R1", "R2", "X", "Y", "Z"]
        for i in range(6000):
            who = rnd.choice(senders + ["X", "X"])                      # X is the noisy one
            before = {sid: {k for k in tr._hosts if k[1].endswith(f'"{sid}"]')} for sid in ("R1", "R2")}
            host = f"{who}-{rnd.randrange(30 if who.startswith('R') else 300)}"
            tr.observe(ev("start", rnd.randrange(1, 60), T0 + i * 50, host=host, auth=who))
            for sid, res in (("R1", 12), ("R2", 8)):
                if sid != who and len(before[sid]) <= res:
                    lost = before[sid] - set(tr._hosts)
                    check(not lost, f"fuzz {trial}/{i}: reserved {sid} lost {len(lost)} host(s) to {who}")
            if i % 500 == 0:
                check(consistent(tr) == "", f"fuzz {trial}/{i}: {consistent(tr)}")
        check(len(tr._hosts) <= 40 and consistent(tr) == "", f"fuzz {trial} end: {consistent(tr)}")


def review_311_s9_n20_cases() -> None:
    """Re-review of PR #311 at be6df8f3. S9: token identities were merged across tenants, so tenant t2's "collector"
    burst pushed out tenant t1's "collector" (same id, chosen per ws1 instance), reserved or not. N20: the dropped-host
    floor used the all-time high, so a host whose clock was corrected stayed blind after it came back."""
    svc = r"c:\windows\system32\services.exe"

    # --- S9 / review probe T, scaled 1:100: t1 "collector" (30 hosts, under an equal share) vs t2 "collector" burst --
    for reserved in ("", "t1/collector=30"):
        tr = L.LineageTracker(max_hosts=100, reserved=reserved)
        hosts = [f"V{k}" for k in range(30)]
        for host in hosts:
            warm(tr, host=host, tenant="t1", auth="collector")
            tr.observe(ev("start", 600, T0, host=host, tenant="t1", auth="collector", image=svc))
        for k in range(1000):
            tr.observe(ev("start", 1, T0 + 10 * S + k, host=f"B{k}", tenant="t2", auth="collector"))
        linked = 0
        for host in hosts:
            kid = ev("start", 700, T0 + 120 * S, host=host, tenant="t1", auth="collector", ppid=600, parent_image=svc)
            tr.observe(kid)
            linked += len(chain(tr, kid)) == 1
        check(linked == 30, f"probe T ({reserved or 'no reservation'}): t1's collector keeps its links through t2's "
                            f"same-named token's burst: {linked}/30")
        check(consistent(tr) == "", f"probe T consistent: {consistent(tr)}")

    # --- N20: a host whose clock ran an hour (or ten years) ahead, was corrected and then dropped is not blind after
    # it comes back ------------------------------------------------------------------------------------------------
    for ahead in (3600 * S, 10 * 365 * 86_400 * S):
        tr = L.LineageTracker(max_hosts=1)
        warm(tr, host="H", auth="A")
        tr.observe(ev("start", 50, T0 + ahead, host="H", auth="A"))          # the clock is ahead
        tr.observe(ev("start", 51, T0, host="H", auth="A"))                  # corrected: a clock step back
        tr.observe(ev("start", 1, T0 + 5 * S, host="X", auth="B"))           # H is dropped
        tr.observe(ev("start", 52, T0 + 10 * S, host="H", auth="A"))         # H comes back
        tr.observe(ev("start", 100, T0 + 80 * S, host="H", auth="A", image=svc))
        kid = ev("start", 700, T0 + 81 * S, host="H", auth="A", ppid=100, parent_image=svc)
        tr.observe(kid)
        check(len(chain(tr, kid)) == 1, f"N20 ({ahead // S} s ahead, corrected, dropped): links after LAG_GUARD, not "
                                        f"when the old clock is reached: {chain(tr, kid)} {tr.reject_counts}")


def _probe_r_tail(tr, t1, svc, host="H", auth="A"):
    """The second half of review probe R: the dropped host comes back, steps back, gets a late older start of pid 100,
    then a child names pid 100. Returns the child's chain."""
    tr.observe(ev("start", 2, t1 + 200 * S, host=host, auth=auth))
    tr.observe(ev("start", 3, t1 - 100 * S, host=host, auth=auth))
    tr.observe(ev("start", 100, t1 - 50 * S, host=host, auth=auth, image=svc))
    kid = ev("start", 700, t1 + 20 * S, host=host, auth=auth, ppid=100, parent_image=svc)
    tr.observe(kid)
    return chain(tr, kid)


def review_311_s10_cases() -> None:
    """Re-review of PR #311 at b91470ca. S10: wrong-parent links after a drop with no attacker. R2: one record 110 s
    late before the drop lowered the floor to that record's time. G: a child later than everything the dropped state
    covered linked to a late OLDER start of a still-running parent (the check looked at the child's time only). Also:
    the dropped-host table is shared out per sender, so another token's churn no longer forgets a victim's floor."""
    svc = r"c:\windows\system32\services.exe"
    t1 = T0

    # --- R2: probe R plus ONE record 110 s late before the drop ----------------------------------------------------
    tr = L.LineageTracker(max_hosts=1)
    warm(tr, host="H", auth="A")
    tr.observe(ev("start", 100, t1, host="H", auth="A", image=svc))
    tr.observe(ev("exit", 100, t1 + 25 * S, host="H", auth="A", image=svc))
    tr.observe(ev("start", 60, t1 + 25 * S - 110 * S, host="H", auth="A"))   # one record 110 s late: an epoch
    tr.observe(ev("start", 1, t1 + 30 * S, host="X", auth="B"))              # H is dropped
    got = _probe_r_tail(tr, t1, svc)
    check(got == [] and tr.reject_counts.get("host_dropped", 0) >= 1,
          f"R2: a late record before the drop does not lower the floor: {got} {tr.reject_counts}")

    # --- G: the parent keeps running; the child is later than everything the dropped state covered ----------------
    tr = L.LineageTracker(max_hosts=1)
    warm(tr, host="H", auth="A")
    tr.observe(ev("start", 100, t1, host="H", auth="A", image=svc))         # the real parent, never exits
    tr.observe(ev("start", 61, t1 + 30 * S, host="H", auth="A"))
    tr.observe(ev("start", 1, t1 + 40 * S, host="X", auth="B"))              # H is dropped (covered up to t1 + 30 s)
    tr.observe(ev("start", 100, t1 - 50 * S, host="H", auth="A", image=svc))  # back: a late older pid-100 start first
    tr.observe(ev("start", 62, t1 + 200 * S, host="H", auth="A"))
    kid = ev("start", 700, t1 + 300 * S, host="H", auth="A", ppid=100, parent_image=svc)
    tr.observe(kid)
    check(chain(tr, kid) == [] and tr.reject_counts.get("host_dropped", 0) >= 1,
          f"G: no link to a parent start inside the dropped state's time: {chain(tr, kid)} {tr.reject_counts}")
    tr.observe(ev("start", 101, t1 + 310 * S, host="H", auth="A", image=svc))
    kid2 = ev("start", 701, t1 + 311 * S, host="H", auth="A", ppid=101, parent_image=svc)
    tr.observe(kid2)
    check(len(chain(tr, kid2)) == 1, f"G: a parent started after the covered time links: {chain(tr, kid2)}")

    # --- a step back of MORE than HORIZON just before the drop is a clock correction: not kept (the documented
    # residual; N20's cases need it) -----------------------------------------------------------------------------
    tr = L.LineageTracker(max_hosts=1)
    warm(tr, host="H", auth="A")
    tr.observe(ev("start", 50, T0 + 3600 * S, host="H", auth="A"))
    tr.observe(ev("start", 51, T0, host="H", auth="A"))
    h = next(v for k, v in tr._hosts.items() if k[3] == "H")
    check(h.hi == 0, f"a step back of more than HORIZON does not keep the earlier epoch's time: {h.hi}")

    # --- per-sender dropped-host table: another token's churn forgets only its own drops --------------------------
    tr = L.LineageTracker(max_hosts=2, drop_cap=10)
    warm(tr, host="H", auth="A")
    tr.observe(ev("start", 100, t1, host="H", auth="A", image=svc))
    tr.observe(ev("exit", 100, t1 + 25 * S, host="H", auth="A", image=svc))
    tr._drop_host(next(k for k in tr._hosts if k[3] == "H"))                 # H is dropped (any cause)
    for k in range(60):                                                      # token B churns: 50+ drops of its own
        tr.observe(ev("start", 1, t1 + 40 * S + k, host=f"C{k}", auth="B"))
    check(tr.stats["dropped_floors_forgotten_total"] > 0 and consistent(tr) == "",
          f"the table stays bounded under churn: {tr.stats['dropped_floors_forgotten_total']} {consistent(tr)}")
    got = _probe_r_tail(tr, t1, svc)
    check(got == [] and tr.reject_counts.get("host_dropped", 0) >= 1,
          f"another token's churn does not make H forget its floor (probe R stays rejected): {got} {tr.reject_counts}")
    check(consistent(tr) == "", f"consistent after H came back: {consistent(tr)}")
    # one sender's own churn forgets its own oldest drops first
    tr = L.LineageTracker(max_hosts=1, drop_cap=4)
    for k in range(10):
        tr.observe(ev("start", 1, T0 + k * S, host=f"O{k}", auth="A"))
    key9 = next(iter(tr._hosts))
    newest = {L._key_digest(key9[:3] + (f"O{k}",) + key9[4:]) for k in range(5, 9)}
    check(set(tr._dropped) == newest and consistent(tr) == "",
          f"own churn keeps its newest 4 drops (O5-O8): {len(tr._dropped)} {consistent(tr)}")

    # --- GL (re-review S11 at e4e5a841): G's shape, but the host sends one record 16 min past the floor before the
    # late older start arrives; the floor used to age out to 0 there and the child linked to the wrong parent ------
    tr = L.LineageTracker(max_hosts=1)
    warm(tr, host="H", auth="A")
    tr.observe(ev("start", 100, t1, host="H", auth="A", image=svc))         # the real parent, never exits
    tr.observe(ev("start", 61, t1 + 30 * S, host="H", auth="A"))
    tr.observe(ev("start", 1, t1 + 40 * S, host="X", auth="B"))              # H is dropped (covered up to t1 + 30 s)
    tr.observe(ev("start", 62, t1 + 30 * S + 16 * 60 * S, host="H", auth="A"))  # back: 16 min past the floor
    tr.observe(ev("start", 100, t1 - 50 * S, host="H", auth="A", image=svc))  # then a late older pid-100 start
    tr.observe(ev("start", 63, t1 + 30 * S + 17 * 60 * S, host="H", auth="A"))
    kid = ev("start", 700, t1 + 30 * S + 17 * 60 * S + S, host="H", auth="A", ppid=100, parent_image=svc)
    tr.observe(kid)
    check(chain(tr, kid) == [] and tr.reject_counts.get("host_dropped", 0) >= 1,
          f"GL: the floor does not age out under a late older start: {chain(tr, kid)} {tr.reject_counts}")

    # --- drop-table fuzz: small caps, hosts that come back, several senders; the bookkeeping stays exact ---------
    import random  # noqa: PLC0415
    rnd = random.Random(1010)
    tr = L.LineageTracker(max_hosts=6, drop_cap=7)
    for i in range(4000):
        who = rnd.choice(["A", "B", "B", "C", "D"])
        tr.observe(ev("start", rnd.randrange(1, 9), T0 + i * 100, host=f"{who}{rnd.randrange(12)}", auth=who))
        if i % 50 == 0:
            check(consistent(tr) == "", f"drop-table fuzz {i}: {consistent(tr)}")
    check(consistent(tr) == "" and tr.stats["dropped_floors_forgotten_total"] > 0, f"drop-table fuzz end: {consistent(tr)}")

    # --- reservations with no sender seen (a typo reserves for nobody): counted ----------------------------------
    tr = L.LineageTracker(max_hosts=10, reserved="t1/A=3,t1/typo=2")
    tr.observe(ev("start", 1, T0, host="A0", auth="A"))
    check(tr.metrics()["reserved_unseen"] == 1, f"one reservation has no sender yet: {tr.metrics()['reserved_unseen']}")

def documented_limit_cases() -> None:
    """Pins two limits the docs state (INTERFACE, SECURITY.md section 13, ADR-012 limit 9), so a change of behaviour
    reaches the wording. Neither is a fix: both pass on the code from before this test."""
    # The dropped-host table: one other sender's churn takes a sender down to an equal share, never below it.
    a, b = ("t1", "auth", "A"), ("t1", "auth", "B")
    for held, kept in ((4, 4), (8, 5)):
        tr = L.LineageTracker(drop_cap=10)
        for i in range(held):
            tr._remember_drop(i, 1, a)
        for i in range(100):
            tr._remember_drop(1000 + i, 1, b)
        got = sum(1 for d in tr._dropped if d < 1000)
        check(got == kept, f"a sender holding {held} of 10 dropped-host entries keeps {kept} under another's churn: {got}")

    # Token-less senders still share one part among themselves: many addresses make the tracker forget another address's
    # single entry (a verified sender's is safe: tokenless_one_sender_cases).
    tr = L.LineageTracker(drop_cap=10)
    tr._remember_drop(0, 1, ("t1", "ip", "192.0.2.1"))
    for i in range(10):
        tr._remember_drop(1000 + i, 1, ("t1", "ip", addr(i)))
    check(0 not in tr._dropped, "ten other addresses push out one address's only entry in a table of ten")

    # Verified senders that fill the table first leave the token-less ones what they hold at that moment: they keep that
    # number of slots and share it, and it does not grow back to one part (a verified host would have to go for it).
    tr = L.LineageTracker(max_hosts=30)
    for i in range(5):
        tr.observe(ev("start", 1, T0 + i, host=f"F{i}", ip=addr(i)))
    for i in range(200):
        tr.observe(ev("start", 1, T0 + S + i, host=f"A{i}", auth="A"))
    check(_held_by(tr) == {"-": 5, "A": 25}, f"another sender's burst leaves the token-less hosts held: {_held_by(tr)}")
    for i in range(200):
        tr.observe(ev("start", 1, T0 + 2 * S + i, host=f"G{i}", ip=addr(i)))
    check(_held_by(tr) == {"-": 5, "A": 25}, f"they cannot grow back to an equal part: {_held_by(tr)}")

    # A host whose last clock epoch is future-dated when dropped links nothing until its clock passes that time.
    svc = r"c:\windows\system32\services.exe"
    ahead = 3600 * S
    for back, linked in ((0, 0), (ahead, 1)):
        tr = L.LineageTracker(max_hosts=1)
        warm(tr, host="H", auth="A")
        tr.observe(ev("start", 50, T0 + ahead, host="H", auth="A"))           # dated ahead, not corrected yet
        tr.observe(ev("start", 1, T0 + 5 * S, host="X", auth="B"))            # H is dropped
        t = T0 + back + 10 * S
        tr.observe(ev("start", 52, t, host="H", auth="A"))                    # H comes back
        tr.observe(ev("start", 100, t + 70 * S, host="H", auth="A", image=svc))
        kid = ev("start", 700, t + 71 * S, host="H", auth="A", ppid=100, parent_image=svc)
        tr.observe(kid)
        check(len(chain(tr, kid)) == linked, f"future-dated at drop, returning {back // S} s on: {linked} link(s): "
                                             f"{chain(tr, kid)} {tr.reject_counts}")


def held_exit_cases() -> None:
    """RD1 mirror finding (PR #321): a 4689 that arrives before its own 4688 used to be dropped, so the late lifetime
    stayed open and a later child of the pid linked to it. The exit is now held and replayed when the start arrives.
    Every case below that says NEGATIVE linked (or kept the lifetime open) on the pre-change tracker."""
    cmd = r"c:\w\cmd.exe"
    # 1. Same-second reorder (no clock step): exit, then its own start. A child 8 s later must not link to it.
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("exit", 100, T0, image=cmd))
    check(tr.stats["exit_held_total"] == 1 and tr.metrics()["exits_held"] == 1, "an exit with no start is held")
    q = ev("start", 100, T0, image=cmd, ppid=4)
    tr.observe(q)
    h = tr._hosts[next(k for k in tr._hosts if k[3] == "WKS-1")]
    check(h.procs[100][0].end == T0 and tr.stats["exit_held_applied_total"] == 1 and tr.metrics()["exits_held"] == 0,
          f"the late start is closed by its held exit: {[(lf.start, lf.end) for lf in h.procs[100]]}")
    kid = ev("start", 200, T0 + 8 * S, ppid=100, parent_image=cmd)
    tr.observe(kid)
    check(chain(tr, kid) == [] and tr.reject_counts.get("parent_exited") == 1,
          f"NEGATIVE: a child after the held exit does not link to the closed lifetime: {chain(tr, kid)}")
    check(consistent(tr) == "", f"counters consistent after a replayed exit: {consistent(tr)}")

    # 2. The mirror mechanism: exit before start (same second), then the earlier holder's exit closes nothing open and
    #    is held; a child in that second finds the reused lifetime CLOSED (it linked before the change).
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("exit", 300, T0, image=cmd))
    tr.observe(ev("start", 300, T0, image=cmd))                # Q: closed by its own held exit
    tr.observe(ev("exit", 300, T0 + 8 * S, image=cmd))        # P's exit: Q already has its exit -> held, not on Q
    kid = ev("start", 400, T0 + 8 * S, ppid=300, parent_image=cmd)
    tr.observe(kid)
    check(chain(tr, kid) == [], f"NEGATIVE: the mirrored child does not link to the earlier pid holder: {chain(tr, kid)}")
    check(tr.metrics()["exits_held"] == 1, "the exit that found its lifetime closed is held, not dropped")
    p = ev("start", 300, T0 + 9 * S, image=cmd)              # a start AFTER the held exit: a new holder, never closed
    tr.observe(p)
    hp = tr._hosts[next(k for k in tr._hosts if k[3] == "WKS-1")].procs[300]
    check(hp[-1].start == T0 + 9 * S and hp[-1].end is None,
          "NEGATIVE: a held exit never closes a start that comes after it (a pid reuse stays open)")
    kid2 = ev("start", 401, T0 + 12 * S, ppid=300, parent_image=cmd)
    tr.observe(kid2)
    check(chain(tr, kid2) == [(h_of(tr, p), 1, "lifetime_tracked")], f"the new holder's child links: {chain(tr, kid2)}")

    # 3. Reorder past EPS (a clock step): the start opens a new epoch, still gets its exit, and its child stays unlinked.
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("exit", 500, T0 + 5 * S, image=cmd))
    tr.observe(ev("start", 500, T0, image=cmd))
    kid = ev("start", 501, T0 + 7 * S, ppid=500, parent_image=cmd)
    tr.observe(kid)
    check(tr.stats["clock_step_total"] == 1 and chain(tr, kid) == [] and tr.reject_counts.get("parent_exited") == 1,
          f"NEGATIVE: reordered by 5 s, the child after the exit does not link: {chain(tr, kid)} {tr.reject_counts}")

    # 4. A held exit for another image than the late start: an unseen reuse, the pid is tombstoned (as in order).
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("exit", 600, T0 + S, image=r"c:\w\b.exe"))
    tr.observe(ev("start", 600, T0, image=cmd))
    kid = ev("start", 601, T0 + 2 * S, ppid=600, parent_image=cmd)
    tr.observe(kid)
    check(chain(tr, kid) == [] and tr.stats["reuse_tombstone_total"] == 1,
          f"NEGATIVE: held exit of another image tombstones the pid: {chain(tr, kid)} {tr.reject_counts}")

    # 5. Expiry: once the host's clock is EXIT_HOLD_MS past a held exit, _prune forgets it (counted).
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("exit", 700, T0, image=cmd))
    tr.observe(ev("start", 701, T0 + 5 * S, image=r"c:\w\x.exe"))
    check(tr.metrics()["exits_held"] == 1, "still held 5 s later")
    tr.observe(ev("start", 702, T0 + 30 * S, image=r"c:\w\x.exe"))  # prune runs: the held exit is past EXIT_HOLD_MS
    check(tr.metrics()["exits_held"] == 0 and tr.stats["exit_held_expired_total"] == 1,
          f"an expired held exit is forgotten and counted: {tr.metrics()['exits_held']} {tr.stats['exit_held_expired_total']}")
    check(consistent(tr) == "", f"counters consistent after expiry: {consistent(tr)}")

    # 6. Bounds: EXIT_HOLD_CAP per host (oldest arrival forgotten), redelivery, MAX_LIFETIMES counts held exits.
    tr = L.LineageTracker(exit_hold_cap=2)
    warm(tr)
    for i in range(3):
        tr.observe(ev("exit", 800 + 4 * i, T0 + i, image=cmd))
    h = tr._hosts[next(k for k in tr._hosts if k[3] == "WKS-1")]
    check(len(h.held) == 2 and 800 not in h.held_pid and tr.stats["exit_held_capped_total"] == 1
          and tr.stats["exit_held_expired_total"] == 0,
          f"past EXIT_HOLD_CAP the oldest held exit is forgotten (counted as capped): {list(h.held)}")
    tr.observe(ev("exit", 808, T0 + 2, image=cmd))
    check(tr.stats["redelivered_total"] == 1 and len(h.held) == 2, "a redelivered held exit is dropped once")
    check(consistent(tr) == "", f"counters consistent with held exits: {consistent(tr)}")
    tr = L.LineageTracker(max_lifetimes=6)
    for i in range(4):
        tr.observe(ev("exit", 900 + 4 * i, T0 + i, host="A", image=cmd, auth="a"))
    for i in range(3):
        tr.observe(ev("exit", 950 + 4 * i, T0 + i, host="B", image=cmd, auth="b"))
    check(tr._lifetimes + tr._tombs + tr._held <= 6 and tr.stats["evicted_hosts_lifetime_cap_total"] >= 1,
          f"held exits count against MAX_LIFETIMES: {tr._held} held, evictions "
          f"{tr.stats['evicted_hosts_lifetime_cap_total']}")
    check(consistent(tr) == "", f"counters consistent after a held-exit eviction: {consistent(tr)}")

    # 7. In-order streams are unchanged: an exit after its start closes it directly and nothing is held.
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("start", 1000, T0, image=cmd))
    tr.observe(ev("exit", 1000, T0 + S, image=cmd))
    check(tr.metrics()["exits_held"] == 0 and tr.stats["exit_held_total"] == 0, "an in-order exit is never held")

    # 8. Review of PR #325, F1: a held exit from another clock epoch, or dated in the future, is never replayed into
    #    the present. It used to close the next start of its pid far too late, so that start's real exit was held
    #    and expired and a child long after it linked lifetime_tracked (the pre-#325 tracker rejected it).
    for label, ahead in (("1 h step back", 3601 * S), ("exit dated +1 day", 86_400 * S)):
        tr = L.LineageTracker()
        warm(tr)
        tr.observe(ev("exit", 100, T0 + ahead, image=cmd))          # no start: held; the host's clock jumps ahead
        tr.observe(ev("start", 100, T0, image=cmd))                 # the clock steps back: a new epoch
        tr.observe(ev("exit", 100, T0 + 5 * S, image=cmd))          # its real exit
        kid = ev("start", 200, T0 + 60 * S, ppid=100, parent_image=cmd)
        tr.observe(kid)
        check(chain(tr, kid) == [] and tr.reject_counts.get("parent_exited") == 1
              and tr.stats["exit_held_expired_total"] == 1 and tr.stats["exit_held_applied_total"] == 0,
              f"NEGATIVE ({label}): a held exit from the clock left behind never closes a start of the new epoch: "
              f"{chain(tr, kid)} {tr.reject_counts} {tr.stats['exit_held_expired_total']}")
        check(consistent(tr) == "", f"counters consistent after a clock step drops held exits: {consistent(tr)}")

    # 9. An exit EARLIER than the one a lifetime was closed with (a replayed held exit first, the real exit later):
    #    the lifetime ends at the earlier exit and the later one is held again for its own (unseen) holder.
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("exit", 110, T0 + 6 * S, image=cmd))              # a later holder's exit, held
    tr.observe(ev("start", 110, T0, image=cmd))                     # 6 s late (a clock step within EXIT_HOLD_MS)
    tr.observe(ev("exit", 110, T0 + 2 * S, image=cmd))              # this process's own exit
    kid = ev("start", 210, T0 + 4 * S, ppid=110, parent_image=cmd)
    tr.observe(kid)
    h = tr._hosts[next(k for k in tr._hosts if k[3] == "WKS-1")]
    check(chain(tr, kid) == [] and h.procs[110][0].end == T0 + 2 * S and tr.stats["exit_displaced_total"] == 1
          and tr.metrics()["exits_held"] == 1,
          f"NEGATIVE: the earlier exit ends the lifetime, the later one is held again: {chain(tr, kid)} "
          f"{[(lf.start, lf.end) for lf in h.procs[110]]} {tr.reject_counts}")
    check(consistent(tr) == "", f"counters consistent after a displaced exit: {consistent(tr)}")

    # 10. Review of PR #325, F6 (also on main before): an exit of another image marks the lifetime dead; a later exit
    #     of the right image belongs to an unseen later holder and must not make the dead lifetime alive until then.
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("start", 120, T0, image=cmd))
    tr.observe(ev("exit", 120, T0 + S, image=r"c:\w\b.exe"))          # another image: dead by T0 + 1 s
    tr.observe(ev("exit", 120, T0 + 5 * S, image=cmd))             # a later holder's exit
    kid = ev("start", 220, T0 + 4500, ppid=120, parent_image=cmd)
    tr.observe(kid)
    check(chain(tr, kid) == [] and tr.reject_counts.get("parent_dead") == 1 and tr.metrics()["exits_held"] == 1,
          f"NEGATIVE: an exit after end_unknown does not revive the dead lifetime: {chain(tr, kid)} {tr.reject_counts}")

    # 11. Compaction keeps held exits (both indexes) and counts them in the peak (review of PR #325, F7/F8).
    tr = L.LineageTracker()
    warm(tr)
    for i in range(12):
        tr.observe(ev("start", 1100 + 4 * i, T0, image=cmd))
        tr.observe(ev("exit", 1100 + 4 * i, T0, image=cmd))
    late = T0 + 16 * 60 * S
    tr.observe(ev("exit", 1300, late, image=cmd))                   # held; the prune here drops the 12 lifetimes
    tr.observe(ev("start", 1400, late, image=cmd))
    h = tr._hosts[next(k for k in tr._hosts if k[3] == "WKS-1")]
    check(tr.stats["compacted_hosts_total"] >= 1 and list(h.held) == [(1300, late, L._img(cmd))]
          and list(h.held_pid) == [1300] and consistent(tr) == "",
          f"compaction keeps the held exit: {tr.stats['compacted_hosts_total']} {list(h.held)} {consistent(tr)}")
    tr.observe(ev("start", 1300, late - S, image=cmd))
    check(tr.stats["exit_held_applied_total"] == 1 and h.procs[1300][0].end == late,
          "a held exit kept through compaction still closes its late start")

    # 12. A redelivered held exit is caught by the held table itself, not only by the recent-record set (seen_cap=1).
    tr = L.LineageTracker(seen_cap=1)
    warm(tr)
    tr.observe(ev("exit", 1500, T0, image=cmd))
    tr.observe(ev("start", 1501, T0 + S, image=cmd))               # pushes the exit out of the recent-record set
    tr.observe(ev("exit", 1500, T0, image=cmd))
    check(tr.stats["redelivered_total"] == 1 and tr.stats["exit_held_total"] == 1 and tr.metrics()["exits_held"] == 1,
          f"a redelivered held exit is dropped by the held table: {tr.stats['redelivered_total']}")

    # 13-17. The guards of the PR #325 review one by one: each case fails when only its own guard is broken (they were
    #        tested as a group before, so any one of them could go unnoticed).
    def closed_twice():
        """Pid 140 ran T0 .. T0 + 1 h; the clock then steps back to its real exit at T0 + 60 s, so the later exit is
        held again, almost an hour past the host's present."""
        tr = L.LineageTracker()
        warm(tr)
        tr.observe(ev("start", 140, T0, image=cmd))
        tr.observe(ev("exit", 140, T0 + 3600 * S, image=cmd))
        tr.observe(ev("exit", 140, T0 + 60 * S, image=cmd))
        check(tr.metrics()["exits_held"] == 1 and tr.stats["exit_displaced_total"] == 1, "the later exit is held again")
        return tr, tr._hosts[next(k for k in tr._hosts if k[3] == "WKS-1")]

    # 13. F1, clock step: held exits dated past the new present go with the step itself, before any prune or replay.
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("exit", 130, T0 + 3600 * S, image=cmd))
    tr.observe(ev("start", 131, T0, image=cmd))
    check(tr.metrics()["exits_held"] == 0 and tr.stats["exit_held_expired_total"] == 1,
          f"NEGATIVE: the step itself forgets a held exit of the clock left behind: {tr.metrics()['exits_held']}")
    # 14. F1, replay: a held exit dated past the present does not close the next start of its pid.
    tr, h = closed_twice()
    tr.observe(ev("start", 140, T0 + 65 * S, image=cmd))
    check(h.procs[140][-1].end is None and tr.stats["exit_held_applied_total"] == 0,
          f"NEGATIVE: an exit an hour ahead is not replayed: {[(lf.start - T0, lf.end) for lf in h.procs[140]]}")
    # 15. F1, prune: expiry also works on the future side.
    tr, h = closed_twice()
    tr.observe(ev("start", 141, T0 + 71 * S, image=cmd))
    check(tr.metrics()["exits_held"] == 0 and tr.stats["exit_held_expired_total"] == 1,
          f"NEGATIVE: a held exit an hour ahead expires at the next prune: {tr.metrics()['exits_held']}")
    # 16. F7: held exits count in the peak (a host that held only exits gives its tables back) and as live entries (a
    #     host that still holds them is not rebuilt at every prune).
    tr = L.LineageTracker()
    warm(tr)
    for i in range(200):
        tr.observe(ev("exit", 2000 + 4 * i, T0, image=cmd))
    h = tr._hosts[next(k for k in tr._hosts if k[3] == "WKS-1")]
    full = sys.getsizeof(h.held)
    tr.observe(ev("start", 142, T0 + 30 * S, image=cmd))
    check(tr.stats["compacted_hosts_total"] == 1 and sys.getsizeof(h.held) * 4 < full,
          f"200 expired held exits are given back: {full} B -> {sys.getsizeof(h.held)} B")
    tr = L.LineageTracker()
    warm(tr)
    tr.observe(ev("start", 143, T0, image=cmd))
    for i in range(40):
        tr.observe(ev("exit", 2000 + 4 * i, T0 + 5 * S, image=cmd))
    tr.observe(ev("start", 144, T0 + 11 * S, image=cmd))            # prune runs; the 40 exits are still held
    check(tr.metrics()["exits_held"] == 40 and tr.stats["compacted_hosts_total"] == 0,
          f"a host full of held exits is not compacted: {tr.stats['compacted_hosts_total']}")
    #     and they count towards their sender's units: the guard takes from the sender that holds them.
    tr = L.LineageTracker(max_lifetimes=20)
    for pid in range(5):
        tr.observe(ev("start", 150 + pid, T0, host="A", auth="a"))
    for i in range(16):
        tr.observe(ev("exit", 2000 + 4 * i, T0 + i, host=f"B{i % 2}", auth="b", image=cmd))
    check(sorted(k[3] for k in tr._hosts) == ["A", "B1"] and consistent(tr) == "",
          f"the guard takes a host of the sender with the held exits: {sorted(k[3] for k in tr._hosts)} {consistent(tr)}")
    # 17. Replay re-check: a held exit forgotten at EXIT_HOLD_CAP by a re-hold during the same replay is not applied. The
    #     two held exits are put there by hand: arriving as records, both would have been applied at once.
    tr = L.LineageTracker(exit_hold_cap=2)
    warm(tr)
    tr.observe(ev("start", 160, T0, image=cmd))
    tr.observe(ev("exit", 160, T0 + 7 * S, image=cmd))
    tr.observe(ev("start", 160, T0 + 8 * S, image=cmd))
    h = tr._hosts[next(k for k in tr._hosts if k[3] == "WKS-1")]
    tr._hold(h, 160, T0 + 9 * S, L._img(cmd))                       # the oldest arrival: forgotten first
    tr._hold(h, 160, T0 + 5 * S, L._img(cmd))
    tr._replay_held(h, 160, T0)                                     # 5 s ends the first lifetime, its 7 s is held again
    check([(lf.start - T0, lf.end and lf.end - T0) for lf in h.procs[160]] == [(0, 5 * S), (8 * S, None)]
          and list(h.held) == [(160, T0 + 7 * S, None)] and tr.stats["exit_held_capped_total"] == 1,
          f"NEGATIVE: the forgotten exit does not close the second lifetime: {[(lf.start - T0, lf.end) for lf in h.procs[160]]}")


def tokenless_published_cases() -> None:
    """The numbers published in SECURITY.md section 13 until this change, at the default caps: senders without a token
    (only a peer address, which a UDP sender can forge) together took both tables away from a sender with one."""
    svc = r"c:\windows\system32\services.exe"

    # --- 42 769 addresses, one host each, made the tracker forget a verified sender's single dropped host, and probe
    # R's wrong parent linked again -----------------------------------------------------------------------------------
    tr = L.LineageTracker()
    warm(tr, host="H", auth="A")
    tr.observe(ev("start", 100, T0, host="H", auth="A", image=svc))          # the real parent
    tr.observe(ev("exit", 100, T0 + 25 * S, host="H", auth="A", image=svc))
    tr._drop_host(next(iter(tr._hosts)))
    for k in range(42_769):
        tr.observe(ev("start", 1, T0 + 30 * S + k, host=f"F{k}", ip=addr(k)))
    check(len(tr._dropped) == L.DROP_CAP and tr.stats["dropped_floors_forgotten_total"] > 0,
          f"the flood filled the dropped-host table: {len(tr._dropped)}")
    got = _probe_r_tail(tr, T0, svc)
    check(got == [] and tr.reject_counts.get("host_dropped", 0) >= 1,
          f"42 769 token-less addresses: H's covered time is kept and the wrong parent stays rejected: {got}")

    # --- 22 769 addresses forgot the oldest of 10 000 entries, 65 536 all of them -----------------------------------
    tr = L.LineageTracker()
    for i in range(10_000):
        tr._remember_drop(i, 1, ("t1", "auth", "A"))
    for k in range(65_536):
        tr._remember_drop(1_000_000 + k, 1, ("t1", "ip", addr(k)))
        if k + 1 in (22_769, 65_536):
            left = sum(1 for d in range(10_000) if d in tr._dropped)
            check(left == 10_000, f"{k + 1} token-less drops: a verified sender keeps its 10 000 entries: {left}")

    # --- 10 000 addresses, one host each, pushed out a quiet collector's 8 000 hosts: 0/8 000 links -----------------
    tr = L.LineageTracker()
    for i in range(8000):
        warm(tr, host=f"A{i}", auth="A")
        tr.observe(ev("start", 600, T0, host=f"A{i}", auth="A", image=svc))
    for k in range(10_000):
        tr.observe(ev("start", 1, T0 + 10 * S + k, host=f"F{k}", ip=addr(k)))
    linked = 0
    for i in range(8000):
        kid = ev("start", 700, T0 + 120 * S, host=f"A{i}", auth="A", ppid=600, parent_image=svc)
        tr.observe(kid)
        linked += len(chain(tr, kid)) == 1
    check(linked == 8000, f"10 000 token-less addresses: an unreserved collector keeps its links: {linked}/8000")
    check(len(tr._hosts) == L.MAX_HOSTS and tr.metrics().get("tokenless_hosts") == 2000,
          f"the token-less senders share the slots left over: {tr.metrics().get('tokenless_hosts')}")


def _held_by(tr) -> dict:
    """Hosts held per sender id; every token-less sender counts under "-"."""
    out: dict[str, int] = {}
    for fid, s in all_senders(tr).items():
        who = json.loads(fid[2])[1] if fid[1] == "auth" else "-"
        out[who] = out.get(who, 0) + s.hosts
    return out


def _drops_of(tr, *fids) -> set:
    """The dropped-host entries held for these senders."""
    keys = {L._key_digest(f) for f in fids}
    return {d for d, q in tr._drop_owner.items() if q.key in keys}


def _only_one_kind(seed: int, verified: bool) -> tuple:
    """One random stream from 12 senders that are all peer addresses, or all tokens: everything it leaves behind."""
    import random  # noqa: PLC0415
    rnd = random.Random(seed)
    tr = L.LineageTracker(max_hosts=20, max_lifetimes=30 if seed % 2 else 10_000, drop_cap=25, host_cap=12)
    chains = []
    names = {}
    for i in range(3000):
        k = min(rnd.randrange(12), rnd.randrange(12))                       # low numbers send more
        who = {"auth": f"s{k}"} if verified else {"ip": addr(k)}
        host = f"{k}-{rnd.randrange(k + 2)}"
        e = ev(rnd.choice(["start", "start", "exit"]), rnd.randrange(1, 20), T0 + i * 700 - rnd.choice([0, 0, 0, 5000]),
               host=host, ppid=rnd.randrange(1, 20), **who)
        tr.observe(e)
        chains.append([(hops, grade) for _, hops, grade in chain(tr, e)])
        names[L._key_digest(("t1", json.dumps(["token", f"s{k}"], separators=(",", ":")) if verified else "", verified,
                             host, "win_security"))] = host
    check(consistent(tr) == "", f"one kind of sender, stream {seed}: {consistent(tr)}")
    held = [(k[3], h.floor, sorted(h.procs), sorted(h.tomb.items())) for k, h in tr._hosts.items()]
    return held, [(names[d], t) for d, t in tr._dropped.items()], chains, dict(tr.stats)


def tokenless_one_sender_cases() -> None:
    """Senders without a verified token count as ONE sender (TWO LEVELS in lineage.py), and never take a place from a
    verified one; among themselves they share as before."""
    import random  # noqa: PLC0415
    svc = r"c:\windows\system32\services.exe"

    # --- a deployment without any token: twelve addresses alone share both tables exactly like twelve tokens alone, which
    # is the rule from before this change (it did not tell the two apart); no switch, nothing refused ----------------
    reached: dict[str, int] = {}
    for seed in range(4):
        a, b = _only_one_kind(seed, verified=False), _only_one_kind(seed, verified=True)
        for what, x, y in zip(("hosts", "dropped hosts", "chains", "counters"), a, b):
            check(x == y, f"no token anywhere, stream {seed}: {what} as with the rule before")
        reached = {what: reached.get(what, 0) + n for what, n in a[3].items()}
    check(reached.get("tokenless_refused_total", 0) == 0 and min(reached[c] for c in (
              "evicted_hosts_total", "evicted_hosts_lifetime_cap_total", "dropped_floors_forgotten_total",
              "chains_emitted")) > 0, f"no token anywhere: every cap was reached and nothing refused: {reached}")
    tr = L.LineageTracker(max_hosts=50)
    for k in range(10):
        tr.observe(ev("start", 1, T0 + k, host=f"V{k}", ip="192.0.2.1"))
    for k in range(500):
        tr.observe(ev("start", 1, T0 + 10 * S + k, host=f"B{k}", ip="192.0.2.2"))
    v = sum(1 for k in tr._hosts if k[3].startswith("V"))
    check(v == 10 and len(tr._hosts) == 50, f"no token: the whole table is used, one address cannot push out another: {v}")
    tr = L.LineageTracker(max_lifetimes=20)                                  # one host past the memory guard stays, as before
    for pid in range(1, 41):
        tr.observe(ev("start", pid, T0, host="V", ip="192.0.2.1"))
    check(len(tr._hosts) == 1 and tr._lifetimes == 40, f"no token: a sole host is never dropped for itself: {tr._lifetimes}")

    # --- a mix: two tokens and 30 addresses that all send new hosts get one part each: 30 / 30 / 30, and a reservation
    # comes off the top ---------------------------------------------------------------------------------------------
    for reserved, want in (("", {"A": 30, "B": 30, "-": 30}), ("t1/R=30", {"R": 30, "A": 20, "B": 20, "-": 20})):
        tr = L.LineageTracker(max_hosts=90, reserved=reserved)
        for i in range(300):
            if reserved and i < 30:
                tr.observe(ev("start", 1, T0 + i, host=f"R{i}", auth="R"))
            for auth in ("A", "B"):
                tr.observe(ev("start", 1, T0 + i, host=f"{auth}{i}", auth=auth))
            for k in range(3):
                tr.observe(ev("start", 1, T0 + i, host=f"F{i}-{k}", ip=addr((3 * i + k) % 30)))
        check(_held_by(tr) == want, f"a mix ({reserved or 'no reservation'}): one part for all addresses: {_held_by(tr)}")
        check(consistent(tr) == "", f"a mix is consistent: {consistent(tr)}")

    # --- a verified sender that comes late takes its part from the token-less ones, down to an equal part -----------
    tr = L.LineageTracker(max_hosts=90)
    for k in range(200):
        tr.observe(ev("start", 1, T0 + k, host=f"F{k}", ip=addr(k)))
    check(_held_by(tr) == {"-": 90}, f"alone, the addresses use the whole table: {_held_by(tr)}")
    for i in range(45):
        tr.observe(ev("start", 1, T0 + S + i, host=f"A{i}", auth="A"))
    check(_held_by(tr) == {"-": 45, "A": 45}, f"a late verified sender gets its part: {_held_by(tr)}")
    for i in range(45, 60):
        tr.observe(ev("start", 1, T0 + S + i, host=f"A{i}", auth="A"))
    check(_held_by(tr) == {"-": 45, "A": 45}, f"past an equal part it gives up its own hosts: {_held_by(tr)}")

    # --- a third sender that needs a slot while a verified one and the token-less ones hold the same: theirs goes, in both
    # tables ---------------------------------------------------------------------------------------------------------
    a, b = ("t1", "auth", '["token","A"]'), ("t1", "auth", '["token","B"]')
    tr = L.LineageTracker(max_hosts=10, drop_cap=4)
    for i in range(5):
        tr.observe(ev("start", 1, T0 + i, host=f"A{i}", auth="A"))
        tr.observe(ev("start", 1, T0 + i, host=f"F{i}", ip=addr(i)))
    tr.observe(ev("start", 1, T0 + S, host="B0", auth="B"))
    check(_held_by(tr) == {"A": 5, "B": 1, "-": 4}, f"a tie costs the token-less senders the slot: {_held_by(tr)}")
    tr = L.LineageTracker(drop_cap=4)
    for i in range(2):
        tr._remember_drop(i, 1, a)
        tr._remember_drop(10 + i, 1, ("t1", "ip", addr(i)))
    tr._remember_drop(20, 1, b)
    check(set(tr._dropped) == {0, 1, 11, 20}, f"a tie costs the token-less senders the entry: {sorted(tr._dropped)}")

    # --- verified senders hold every slot: a new token-less host is refused, counted, and gets no lineage; its covered
    # time is kept, so probe R's wrong parent is rejected once it does get a slot -------------------------------------
    tr = L.LineageTracker(max_hosts=3)
    for i in range(3):
        tr.observe(ev("start", 1, T0 - 200 * S, host=f"A{i}", auth="A"))
    seq = [ev("start", 100, T0, host="H", ip="192.0.2.1", image=svc),
           ev("exit", 100, T0 + 25 * S, host="H", ip="192.0.2.1", image=svc),
           ev("start", 60, T0 - 85 * S, host="H", ip="192.0.2.1")]           # a late record does not lower that time
    for e in seq:
        tr.observe(e)
    lin = tr.alert_lineage(seq[0]) or {}
    check(_held_by(tr) == {"A": 3} and tr.metrics().get("tokenless_refused_total") == 3,
          f"a token-less host is refused, never a verified one dropped: {_held_by(tr)}")
    check(lin.get("ancestors") == [] and bool(lin.get("self")) and lin.get("trust") == "asserted",
          f"a refused host's alert carries its own identity and no ancestors: {lin}")
    tr._drop_host(next(iter(tr._hosts)))                                     # a slot frees up (any cause)
    late = [ev("start", 2, T0 + 200 * S, host="H", ip="192.0.2.1"), ev("start", 3, T0 - 100 * S, host="H", ip="192.0.2.1"),
            ev("start", 100, T0 - 50 * S, host="H", ip="192.0.2.1", image=svc),
            ev("start", 700, T0 + 20 * S, host="H", ip="192.0.2.1", ppid=100, parent_image=svc)]
    for e in late:
        tr.observe(e)
    check(chain(tr, late[-1]) == [] and tr.reject_counts.get("host_dropped", 0) >= 1,
          f"a refused host counts as dropped: no wrong parent once it is let in: {chain(tr, late[-1])} {tr.reject_counts}")
    check(consistent(tr) == "", f"consistent after a refusal: {consistent(tr)}")

    # --- the memory guard: a token-less host that grows past what is left goes itself, not a verified sender's host -
    tr = L.LineageTracker(max_lifetimes=100)
    for i in range(9):
        for pid in range(1, 11):
            tr.observe(ev("start", pid, T0, host=f"A{i}", auth="A"))
    seen = set()
    for pid in range(1, 60):
        tr.observe(ev("start", pid, T0 + pid, host="F", ip="192.0.2.1"))
        seen.add((tr._lifetimes <= 100, _held_by(tr).get("A")))
    check(seen == {(True, 9)}, f"the guard holds and never costs a verified sender a host: {seen}")
    check(tr.stats["evicted_hosts_lifetime_cap_total"] >= 1 and consistent(tr) == "", f"guard: {consistent(tr)}")

    # --- the dropped-host table, by hand: one part for all addresses, and an entry of theirs never costs a verified one -
    tr = L.LineageTracker(drop_cap=12)
    for i in range(100):
        tr._remember_drop(i, 1, a)
        tr._remember_drop(1000 + i, 1, b)
        for k in range(3):
            tr._remember_drop(10_000 + 3 * i + k, 1, ("t1", "ip", addr(3 * i + k)))
    check((len(_drops_of(tr, a)), len(_drops_of(tr, b)), len(tr._dropped)) == (4, 4, 12),
          f"dropped hosts, two tokens and 300 addresses: 4 of 12 each: {len(_drops_of(tr, a))}, {len(_drops_of(tr, b))}")
    tr = L.LineageTracker(drop_cap=12)
    for i in range(12):
        tr._remember_drop(i, 1, a)
    for k in range(50):
        tr._remember_drop(10_000 + k, 1, ("t1", "ip", addr(k)))
    check(_drops_of(tr, a) == set(range(12)), f"a full table of verified entries stays whole: {len(_drops_of(tr, a))}")

    # --- fuzz: tokens, one client certificate, a reservation and 40 addresses at small caps. A token-less record never
    # costs a verified sender a host or a dropped-host entry; a verified sender loses a host to another verified one only
    # when the token-less ones together hold no more than it does past its reservation ------------------------------
    who = {"R": "token", "V": "token", "W": "token", "M": "mtls"}
    fids = {n: ("t1", "auth", json.dumps([m, n], separators=(",", ":"))) for n, m in who.items()}
    res = {"R": 12}
    for trial, (max_lifetimes, addresses) in enumerate(((10_000, 40), (10_000, 3), (130, 40), (130, 3))):
        rnd = random.Random(1300 + trial)
        tr = L.LineageTracker(max_hosts=40, max_lifetimes=max_lifetimes, drop_cap=45, reserved="t1/R=12")
        bad: set[str] = set()
        for i in range(2500):
            n = rnd.choice(list(who) + ["-"] * 5)
            before = {v: {k for k in tr._hosts if k[1] == f[2]} for v, f in fids.items()}
            drops, crowd = _drops_of(tr, *fids.values()), _held_by(tr).get("-", 0)
            t = T0 + i * 40
            if n == "-":
                k = rnd.randrange(addresses)
                tr.observe(ev("start", rnd.randrange(1, 9), t, host=f"F{k}-{rnd.randrange(8)}", ip=addr(k)))
            else:
                tr.observe(ev("start", rnd.randrange(1, 9), t, host=f"{n}{rnd.randrange(30)}", auth=n, method=who[n]))
            for name, had in before.items():
                lost = had - set(tr._hosts)
                if n == "-" and lost:
                    bad.add(f"a token-less record cost {name} a host")
                if n != "-" and lost and max_lifetimes == 10_000 and len(had) - res.get(name, 0) < crowd:
                    bad.add(f"{name} lost a host while the token-less senders held more")
            if n == "-" and drops - _drops_of(tr, *fids.values()):
                bad.add("a token-less record cost a verified sender a dropped-host entry")
            if i % 250 == 0:
                bad |= {consistent(tr)} - {""}
        check(not bad and consistent(tr) == "", f"mix fuzz {trial}: {sorted(bad)} {consistent(tr)}")
        check(len(tr._hosts) <= 40 and tr._lifetimes <= max_lifetimes and tr.stats["dropped_floors_forgotten_total"] > 0,
              f"mix fuzz {trial}: the caps hold and were reached: {len(tr._hosts)} {tr._lifetimes}")


def reserved_drop_cases() -> None:
    """Reservations also cover the dropped-host table, by the same fraction as the host table."""
    r = ("t1", "auth", '["token","R"]')
    others = [("t1", "auth", f'["token","{x}"]') for x in "BCD"]

    def churn(tr, mine):
        for i in range(mine):
            tr._remember_drop(i, 1, r)
        for i in range(100):
            for n, f in enumerate(others):
                tr._remember_drop(1000 * (n + 1) + i, 1, f)
        return sorted(_drops_of(tr, r))

    for reserved, mine, kept in (("", 10, 5), ("t1/R=50", 10, 10), ("t1/R=50", 4, 4)):
        tr = L.LineageTracker(max_hosts=100, drop_cap=20, reserved=reserved)
        got = churn(tr, mine)
        check(got == list(range(mine))[-kept:] and len(tr._dropped) == 20 and consistent(tr) == "",
              f"{reserved or 'no reservation'}, {mine} entries against three other tokens: {kept} kept: {got} {consistent(tr)}")
    tr = L.LineageTracker(max_hosts=100, drop_cap=20, reserved="t1/R=50")
    got = churn(tr, 20)
    check(got == list(range(20))[-len(got):] and 10 < len(got) < 20,
          f"past its reserved entries a sender loses its oldest, never the reserved part: {got}")

    # --- a reservation larger than the table reserves nothing, says so, and both tables work as without one ------------
    for hosts in (100, 5000):
        tr = L.LineageTracker(max_hosts=100, drop_cap=20, reserved=f"t1/R={hosts}")
        check("nothing reserved" in tr.reserved_note and tr.metrics()["reserved_unseen"] == 0, f"R={hosts}: {tr.reserved_note}")
        check(churn(tr, 10) == list(range(5, 10)), f"R={hosts} of 100: the dropped-host table is shared as without one")
        for i in range(150):
            tr.observe(ev("start", 1, T0 + i, host=f"R{i}", auth="R"))
            tr.observe(ev("start", 1, T0 + i, host=f"B{i}", auth="B"))
        check(_held_by(tr) == {"R": 50, "B": 50}, f"R={hosts} of 100: the host table too: {_held_by(tr)}")
    # the largest valid one, on a dropped-host table smaller than the reservation: the rest still get an entry
    tr = L.LineageTracker(max_hosts=100, drop_cap=4, reserved="t1/R=99")
    got = churn(tr, 10)
    check(got == [7, 8, 9] and len(tr._dropped) == 4 and consistent(tr) == "",
          f"99 of 100 hosts reserved, 4 dropped-host entries: 3 stay reserved: {got} {consistent(tr)}")


def arrival_order_cases() -> None:
    """What a verified sender keeps against token-less ones depends on its size and on who arrives first: up to its
    reservation, or an equal part of the unreserved slots, always; past that only the hosts it already holds."""
    svc = r"c:\windows\system32\services.exe"

    def links(order, mine, reserved, max_hosts, crowd):
        """(A's hosts held, A's links to parents from before) for ``mine`` hosts of A and ``crowd`` addresses."""
        tr = L.LineageTracker(max_hosts=max_hosts, reserved=reserved)

        def ship(i):
            warm(tr, host=f"A{i}", auth="A")
            tr.observe(ev("start", 600, T0, host=f"A{i}", auth="A", image=svc))

        def flood(k):
            tr.observe(ev("start", 1, T0 + k, host=f"F{k}", ip=addr(k)))

        if order == "mixed":
            for k in range(crowd):
                flood(k)
                if k < mine:
                    ship(k)
        else:
            for step, n in ((ship, mine), (flood, crowd)) if order == "A first" else ((flood, crowd), (ship, mine)):
                for i in range(n):
                    step(i)
        held, linked = _held_by(tr).get("A"), 0
        for i in range(mine):
            kid = ev("start", 700, T0 + 120 * S, host=f"A{i}", auth="A", ppid=600, parent_image=svc)
            tr.observe(kid)
            linked += len(chain(tr, kid)) == 1
        check(consistent(tr) == "", f"{order}, {mine} hosts, {reserved or 'nothing reserved'}: {consistent(tr)}")
        return held, linked

    for order in ("A first", "addresses first", "mixed"):
        late = order != "A first"                               # e.g. after a ws4 restart
        for mine, reserved, want in (
                (50, "", (50, 50)),                             # an equal part (1/2 of 100): safe in every order
                (51, "", (50, 0) if late else (51, 51)),        # one more: its hosts push each other out in turn
                (80, "", (50, 0) if late else (80, 80)),
                (75, "t1/A=50", (75, 75)),                      # its reservation and half of the other 50
                (76, "t1/A=50", (75, 0) if late else (76, 76)),
                (80, "t1/A=80", (80, 80))):
            got = links(order, mine, reserved, 100, 300)
            check(got == want, f"{order}, A has {mine} of 100 hosts, {reserved or 'nothing reserved'}: {got}, not {want}")
    # the numbers in SECURITY.md section 13, at the default caps
    for reserved, want in (("", (5000, 0)), ("t1/A=8000", (8000, 8000))):
        got = links("addresses first", 8000, reserved, L.MAX_HOSTS, 10_000)
        check(got == want, f"10 000 addresses first, A has 8 000 hosts, {reserved or 'nothing reserved'}: {got}")

    # The dropped-host table the same way: 20 of 32 entries, token-less entries first or after.
    a = ("t1", "auth", '["token","A"]')
    for first, reserved, kept in ((True, "", 16), (False, "", 20), (True, "t1/A=80", 20)):
        tr = L.LineageTracker(max_hosts=100, drop_cap=32, reserved=reserved)
        for d in [*range(100, 200), *range(20)] if first else [*range(20), *range(100, 200)]:
            tr._remember_drop(d, 1, a if d < 100 else ("t1", "ip", addr(d)))
        check(len(_drops_of(tr, a)) == kept, f"dropped hosts, token-less first={first}, {reserved or 'nothing reserved'}: "
                                             f"{len(_drops_of(tr, a))} of 20 kept, not {kept}")


def tokenless_loss_cases() -> None:
    """A verified sender that fills the table first leaves a token-less forwarder without links. That is new with the two
    levels (it had 30/30 before), so every host lost that way is counted, and ws4 says so once per period."""
    svc = r"c:\windows\system32\services.exe"
    # Token-less slots held when A comes. W sends two records for each of its 30 hosts, then one more for each. With no
    # slot, all 90 records are refused. With ten, W gets one of them and each of its hosts pushes out the one before
    # (30, then 30 again): nothing is refused, so the refusals alone would not show it.
    for before, refused, lost in ((0, 90, 90), (10, 0, 60)):
        tr = L.LineageTracker(max_hosts=100)
        for k in range(before):
            tr.observe(ev("start", 1, T0 - 130 * S + k, host=f"F{k}", ip=addr(k)))
        for i in range(100):
            tr.observe(ev("start", 1, T0 - 125 * S + i, host=f"A{i}", auth="A"))
        start = tr.metrics()
        check(start["tokenless_hosts"] == before and start["tokenless_lost_total"] == 0,
              f"{before} token-less slots are left, none lost: {start['tokenless_hosts']} {start['tokenless_lost_total']}")
        for i in range(30):
            tr.observe(ev("start", 9999, T0 - 120 * S, host=f"W{i}", ip="198.51.100.7"))
            tr.observe(ev("start", 600, T0, host=f"W{i}", ip="198.51.100.7", image=svc))
        linked = 0
        for i in range(30):
            kid = ev("start", 700, T0 + 120 * S, host=f"W{i}", ip="198.51.100.7", ppid=600, parent_image=svc)
            tr.observe(kid)
            linked += len(chain(tr, kid)) == 1
        m = tr.metrics()
        check(linked == 0 and m["tokenless_refused_total"] == refused and m["tokenless_lost_total"] == lost
              and _held_by(tr).get("A") == 100 - before,
              f"a late token-less forwarder, {before} slots: {linked}/30 links, refused {m['tokenless_refused_total']}, "
              f"lost {m['tokenless_lost_total']}, {_held_by(tr)}")

    tr = L.LineageTracker()
    for i in range(3):
        for pid in (1, 2):
            tr.observe(ev("start", pid, T0, host=f"W{i}", ip="198.51.100.7"))
    check(tr.metrics()["tokenless_hosts"] == 3, f"slots are counted, not addresses or lifetimes: {tr.metrics()['tokenless_hosts']}")

    # counted as well: a slot a verified sender takes (its first one too), and the memory guard. Not counted: no verified
    # sender anywhere.
    tr = L.LineageTracker(max_hosts=4)
    for k in range(9):
        tr.observe(ev("start", 1, T0 + k, host=f"F{k}", ip=addr(k)))
    check(tr.stats["evicted_hosts_total"] == 5 and tr.stats["tokenless_lost_total"] == 0, "no token: nothing is counted")
    for i in range(3):
        tr.observe(ev("start", 1, T0 + S + i, host=f"A{i}", auth="A"))
    check(_held_by(tr) == {"-": 2, "A": 2} and tr.stats["tokenless_lost_total"] == 2,
          f"two slots taken, then A gives up its own: {_held_by(tr)} {tr.stats['tokenless_lost_total']}")
    tr = L.LineageTracker(max_lifetimes=20)
    for i in range(18):
        tr.observe(ev("start", 1 + i, T0 + i, host="A", auth="A"))
    for pid in range(1, 4):
        tr.observe(ev("start", pid, T0 + pid, host="F", ip="192.0.2.1"))
    check(_held_by(tr) == {"A": 1} and tr.stats["tokenless_lost_total"] == 1,
          f"the memory guard counts too: {_held_by(tr)} {tr.stats['tokenless_lost_total']}")

    # one line at most per period, with the number lost since the last one, and nothing a sender wrote
    import contextlib  # noqa: PLC0415
    import io  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415
    import main as ws4  # noqa: PLC0415
    det = ws4.Detector(plugin_rule_dirs=[])
    det.lineage = L.LineageTracker(max_hosts=2)
    clock, out, n = [1000.0], io.StringIO(), 0

    def send(count, **who):
        nonlocal n
        for _ in range(count):
            n += 1
            det.process(ev("start", 1, T0 + n, host=f"secret{n}", **who))

    def lines():
        got = [json.loads(x) for x in out.getvalue().splitlines() if "pushed out while verified senders" in x]
        return [(x["level"], x["lost"], x["tokenless_hosts"], x["hosts"]) for x in got]

    with mock.patch.object(ws4.time, "monotonic", lambda: clock[0]), contextlib.redirect_stdout(out):
        send(5, ip="192.0.2.1")
        check(lines() == [], f"no verified sender, no line: {lines()}")
        send(2, auth="A")
        check(lines() == [("warn", 1, 1, 2)], f"the first loss is logged at once: {lines()}")
        send(50, ip="192.0.2.1")
        clock[0] += ws4.LINEAGE_LOSS_LOG_S - 1
        send(1, ip="192.0.2.1")
        check(len(lines()) == 1, f"no second line within the period: {lines()}")
        clock[0] += 1
        det.process({"time": T0})                                  # any event: the losses may have ended by now
        check(lines()[1:] == [("warn", 51, 1, 2)], f"after it, one line with all since the last: {lines()}")
        clock[0] += 10 * ws4.LINEAGE_LOSS_LOG_S
        det.process({"time": T0})
        check(len(lines()) == 2, f"nothing lost since, no line: {lines()}")
    check("secret" not in out.getvalue() and "192.0.2.1" not in out.getvalue(), "no host name or address in the line")
    check(det.metrics().get("lineage_tokenless_lost_total") == 52, "and ws4 exports the count")


def identity_and_unit_cases() -> None:
    """Which senders count as verified, whose reservation it is, and what the memory guard compares (each case fails when
    only its own line is broken; the outside review of this change found them untested)."""
    # A source label is chosen by the sender itself: it is token-less, in both tables.
    tr = L.LineageTracker(max_hosts=4, drop_cap=4)
    for i in range(4):
        tr.observe(ev("start", 1, T0 + i, host=f"A{i}", auth="A"))
    for i in range(20):
        tr.observe(ev("start", 1, T0 + S + i, host=f"L{i}", source=f"label{i}"))
    check(_held_by(tr) == {"A": 4} and tr.stats["tokenless_refused_total"] == 20,
          f"labels take no slot from a verified sender: {_held_by(tr)} {tr.stats['tokenless_refused_total']}")
    tr = L.LineageTracker(max_hosts=6)
    for i in range(20):
        tr.observe(ev("start", 1, T0 + i, host=f"L{i}", source=f"label{i}"))
        tr.observe(ev("start", 1, T0 + i, host=f"A{i}", auth="A"))
    check(_held_by(tr) == {"A": 3, "-": 3} and consistent(tr) == "", f"all labels are one sender: {_held_by(tr)} {consistent(tr)}")
    a = ("t1", "auth", '["token","A"]')
    tr = L.LineageTracker(drop_cap=4)
    for i in range(4):
        tr._remember_drop(i, 1, a)
    for i in range(20):
        tr._remember_drop(100 + i, 1, ("t1", "source", f"label{i}"))
    check(_drops_of(tr, a) == {0, 1, 2, 3}, f"labels push out no dropped host of a verified sender: {sorted(tr._dropped)}")

    # A reservation names a token: a client certificate with the same id does not get it.
    for method, want in (("token", 60), ("mtls", 50)):
        tr = L.LineageTracker(max_hosts=100, reserved="t1/M=60")
        for i in range(200):
            tr.observe(ev("start", 1, T0 + i, host=f"M{i}", auth="M", method=method))
            tr.observe(ev("start", 1, T0 + i, host=f"B{i}", auth="B"))
        got = _held_by(tr)
        check(got["M"] >= want if method == "token" else got == {"M": 50, "B": 50}, f"M=60 reserved, M is a {method}: {got}")
        check(tr.metrics()["reserved_unseen"] == (method == "mtls"), f"the reservation is seen only for the token: {method}")

    # The memory guard compares lifetimes, not hosts: 2 token-less hosts with 60 go before 3 verified ones with 30.
    tr = L.LineageTracker(max_lifetimes=100)
    for h, count, who in [(f"F{i}", 30, {"ip": addr(i)}) for i in range(2)] + [(f"A{i}", 10, {"auth": "A"}) for i in range(3)]:
        for pid in range(1, count + 1):
            tr.observe(ev("start", pid, T0, host=h, **who))
    for pid in range(1, 12):
        tr.observe(ev("start", pid, T0, host="B0", auth="B"))
    check(_held_by(tr) == {"A": 3, "B": 1, "-": 1} and consistent(tr) == "",
          f"past the memory guard the token-less senders' lifetimes count together: {_held_by(tr)} {consistent(tr)}")


def restart_and_reload_cases() -> None:
    """Who counts as one sender follows from the hosts held, so a restart needs no setting and a rule reload changes
    nothing; the reservations are read when ws4 starts."""
    svc = r"c:\windows\system32\services.exe"

    # --- restart: the state is gone and the addresses are back first. A (no reservation, exactly an equal part: more is
    # not safe then, arrival_order_cases) still gets its part and R its reservation, and both keep them while the flood
    # goes on ---------------------------------------------------------------------------------------------------------
    for run in ("first start", "restart"):
        tr = L.LineageTracker(max_hosts=100, reserved="t1/R=20")
        for k in range(300):
            tr.observe(ev("start", 1, T0 - 130 * S + k, host=f"F{k}", ip=addr(k)))
        mine = [("R", f"R{i}") for i in range(20)] + [("A", f"A{i}") for i in range(40)]
        for auth, host in mine:
            warm(tr, host=host, auth=auth)
            tr.observe(ev("start", 600, T0, host=host, auth=auth, image=svc))
        for k in range(1000):
            tr.observe(ev("start", 1, T0 + S + k, host=f"G{k}", ip=addr(k)))
        linked = 0
        for auth, host in mine:
            kid = ev("start", 700, T0 + 120 * S, host=host, auth=auth, ppid=600, parent_image=svc)
            tr.observe(kid)
            linked += len(chain(tr, kid)) == 1
        check(linked == 60 and _held_by(tr) == {"R": 20, "A": 40, "-": 40}, f"{run}: {linked}/60 links, {_held_by(tr)}")

    # --- hot reload: rules only. The tracker, its shares and its reservations stay; a changed variable waits for a start -
    import main as ws4  # noqa: PLC0415
    os.environ[L.RESERVED_ENV] = "t1/R=7"
    try:
        det = ws4.Detector(plugin_rule_dirs=[])
        assert det.lineage is not None
        det.process(ev("start", 1, T0, host="R0", auth="R"))
        det.process(ev("start", 1, T0, host="F0", ip="192.0.2.1"))
        before, was = det.lineage, _state(det.lineage)
        os.environ[L.RESERVED_ENV] = "t1/R=9"
        check(det.reload() is True, "the rules reload")
        check(det.lineage is before and _state(det.lineage) == was and _held_by(det.lineage) == {"R": 1, "-": 1},
              "a reload keeps the tracker and who holds what")
        res = {json.loads(f[2])[1]: s.res for f, s in all_senders(det.lineage).items() if f[1] == "auth"}
        check(res == {"R": 7} and det.metrics().get("lineage_tokenless_hosts") == 1
              and det.metrics().get("lineage_tokenless_refused_total") == 0,
              f"a reload does not re-read the reservations: {res}")
        after = ws4.Detector(plugin_rule_dirs=[]).lineage
        check(after is not None and "9 of" in after.reserved_note, "a restart does")
    finally:
        os.environ.pop(L.RESERVED_ENV, None)


def same_second_exit_cases() -> None:
    """A pid and its reuse can start AND exit in one whole second. The second exit must not be lost as a repeat:
    a false link is worse than a missing one."""
    a, b, c = r"c:\x\a.exe", r"c:\x\b.exe", r"c:\x\c.exe"

    def late_child(tr, t, parent_image):
        kid = ev("start", 300, t, ppid=120, image=c, parent_image=parent_image)
        tr.observe(kid)
        return chain(tr, kid)

    def base():
        tr = L.LineageTracker()
        warm(tr)
        tr.observe(ev("start", 100, T0 - 5 * S))
        tr.observe(ev("start", 104, T0 - 5 * S))
        tr.observe(ev("exit", 9999, T0 - 4 * S, image=r"c:\w\idle.exe"))
        return tr

    orders = {"in order": "a1 a2 b1 b2", "second exit before its start": "a1 a2 b2 b1",
              "both exits before both starts": "a2 b2 a1 b1"}
    for what, image, ppid in (("other image", b, 100), ("same image, other parent", a, 104)):
        for order, seq in orders.items():
            # distinct ids: two records. Same id: what a collector that hashes identical lines would send (not tested)
            rec = {"a1": ev("start", 120, T0, ppid=100, image=a, iid="a1"), "a2": ev("exit", 120, T0, iid="a2"),
                   "b1": ev("start", 120, T0, ppid=ppid, image=image, iid="b1"),
                   "b2": ev("exit", 120, T0, image=image, iid="b2")}
            tr = base()
            for k in seq.split():
                tr.observe(rec[k])
            got = late_child(tr, T0 + 60 * S, image)
            check(got == [], f"same second, {what}, {order}: both exited, no link from a later child: {got}")
            check(consistent(tr) == "", f"same second, {what}, {order}: accounting {consistent(tr)}")
            tr.observe(ev("start", 120, T0 + 90 * S, ppid=100, image=a, iid="d1"))
            check(tr.stats["missed_exit_total"] <= (1 if order == "both exits before both starts" else 0),
                  f"same second, {what}, {order}: no missed exit counted: {tr.stats['missed_exit_total']}")

        # the same with no record id at all: fail closed, not open
        tr = base()
        for e in (ev("start", 120, T0, ppid=100, image=a), ev("exit", 120, T0),
                  ev("start", 120, T0, ppid=ppid, image=image), ev("exit", 120, T0, image=image)):
            del e["siem"]["ingest_id"]
            tr.observe(e)
        got = late_child(tr, T0 + 60 * S, image)
        check(got == [], f"same second, {what}, no record ids: no link: {got}")

    # the clock step of the commit's case, and the second holder exits at the second the first one did
    for what, image in (("other image", b), ("same image", a)):
        tr = L.LineageTracker()
        warm(tr)
        tr.observe(ev("start", 100, T0))
        tr.observe(ev("start", 120, T0 + 100 * S, ppid=100, image=a))
        tr.observe(ev("exit", 120, T0 + 101 * S, iid="a2"))
        tr.observe(ev("start", 108, T0 + 130 * S))
        tr.observe(ev("start", 120, T0 + 100 * S, ppid=104, image=image, iid="b1"))
        tr.observe(ev("exit", 120, T0 + 101 * S, image=image, iid="b2"))
        got = late_child(tr, T0 + 160 * S, image)
        check(got == [], f"step back, second exit at the same second ({what}): no link: {got}")

    # a true redelivery (same record id) is still dropped and changes nothing, also next to a live reuse
    tr = base()
    first = [ev("start", 120, T0, ppid=100, image=a, iid="a1"), ev("exit", 120, T0, iid="a2")]
    live = ev("start", 120, T0, ppid=104, image=a, iid="b1")
    for e in (*first, live, ev("start", 108, T0 + 30 * S)):
        tr.observe(e)
    before = (_state(tr), dict(tr.stats))
    for e in (*first, live):
        tr.observe(copy.deepcopy(e))
    after = (_state(tr), dict(tr.stats))
    before[1]["redelivered_total"] += 3
    check(before == after, f"true redeliveries: dropped, no epoch, no count, no state change: {before} {after}")
    got = late_child(tr, T0 + 60 * S, a)
    check(bool(got) and got[0][2] == "lifetime_tracked", f"the live reuse keeps its tracked link: {got}")

    # a redelivery without image or record id is dropped too, without moving the clock or counting an exit
    tr = base()
    tr.observe(ev("start", 120, T0, ppid=100, image=a))
    tr.observe(ev("exit", 120, T0))
    tr.observe(ev("start", 108, T0 + 30 * S))
    n = (tr.stats["observed_exit"], tr.stats["clock_step_total"])
    bare = ev("exit", 120, T0)
    del bare["siem"]["ingest_id"], bare["siem"]["lineage"]["image"]
    tr.observe(bare)
    check((tr.stats["observed_exit"], tr.stats["clock_step_total"]) == n and tr.stats["redelivered_total"] == 1,
          f"redelivery with fields missing: dropped: {tr.stats}")


def unheld_exit_cases() -> None:
    """A needed exit that cannot wait for its late start among the held exits still keeps that start from linking."""
    a, b, c = r"c:\x\a.exe", r"c:\x\b.exe", r"c:\x\c.exe"

    def late_child(tr, t, parent_image):
        kid = ev("start", 300, t, ppid=120, image=c, parent_image=parent_image)
        tr.observe(kid)
        return chain(tr, kid)

    def base(**kw):
        tr = L.LineageTracker(**kw)
        warm(tr)
        tr.observe(ev("start", 100, T0 - 5 * S))
        tr.observe(ev("start", 104, T0 - 5 * S))
        tr.observe(ev("exit", 9999, T0 - 4 * S, image=r"c:\w\idle.exe"))
        return tr

    # the clock steps back 30 s and the reuse's exit arrives before its start
    tr = base()
    tr.observe(ev("start", 120, T0 + 100 * S, ppid=100, image=a))
    tr.observe(ev("exit", 120, T0 + 101 * S, image=a, iid="a2"))
    tr.observe(ev("start", 108, T0 + 130 * S))
    tr.observe(ev("exit", 120, T0 + 101 * S, image=a, iid="b2"))
    tr.observe(ev("start", 120, T0 + 100 * S, ppid=104, image=a, iid="b1"))
    got = late_child(tr, T0 + 160 * S, a)
    check(got == [], f"step back, the reuse's exit before its start: no link: {got}")

    # 600 exits sent again under new ids must not push out a real exit that waits for its start
    tr = base()
    ex = [(ev("start", 1000 + 4 * i, T0, ppid=100, image=b, iid=f"s{i}"),
           ev("exit", 1000 + 4 * i, T0 + S, image=b, iid=f"x{i}")) for i in range(600)]
    for st, _ in ex:
        tr.observe(st)
    for _, end in ex:
        tr.observe(end)
    tr.observe(ev("exit", 120, T0 + S, image=a, iid="a2"))
    for _, end in ex:
        again = copy.deepcopy(end)
        again["siem"]["ingest_id"] += "r"
        tr.observe(again)
    check(tr.stats["exit_held_capped_total"] == 0, f"repeats take no held-exit place: {tr.stats['exit_held_capped_total']}")
    tr.observe(ev("start", 120, T0, ppid=100, image=a, iid="a1"))
    got = late_child(tr, T0 + 60 * S, a)
    check(got == [], f"an early exit, 600 re-sent exits, then its start: no link: {got}")
    check(consistent(tr) == "", f"re-sent exits: accounting {consistent(tr)}")

    # real exits past EXIT_HOLD_CAP: the one that is pushed out still keeps its start from linking
    tr = base(exit_hold_cap=2)
    for pid in (120, 124, 128):
        tr.observe(ev("exit", pid, T0 + S, image=a))
    tr.observe(ev("start", 120, T0, ppid=100, image=a))
    got = late_child(tr, T0 + 60 * S, a)
    check(tr.stats["exit_held_capped_total"] == 1 and got == [], f"a held exit pushed out at the cap: no link: {got}")
    check(consistent(tr) == "", f"capped exit: accounting {consistent(tr)}")

    # what is remembered for such exits is bounded like tombstones: past TOMB_CAP the host goes and comes back cold
    tr = base(tomb_cap=4)
    for i in range(6):
        tr.observe(ev("start", 400 + 4 * i, T0, ppid=100, image=b))
        tr.observe(ev("exit", 400 + 4 * i, T0 + S, image=b, iid=f"x{i}"))
    for i in range(6):
        tr.observe(ev("exit", 400 + 4 * i, T0 + S, image=b, iid=f"y{i}"))
    check(tr.stats["evicted_hosts_tomb_cap_total"] == 1 and consistent(tr) == "",
          f"the memory limit holds: {tr.stats['evicted_hosts_tomb_cap_total']} {consistent(tr)}")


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
    check((tr.alert_lineage(p) or {}).get("ancestors") == [], "parent whose own parent start was never seen: no ancestors (no guess)")
    check((tr.alert_lineage(c) or {}).get("trust") == "asserted", "no authenticated sender: asserted")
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
    c1 = ev("start", 30, T0 + 20 * S, ppid=20, parent_image=r"c:\w\p.exe")   # named: hop 1 can be tracked (N1)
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
    lin = tr.alert_lineage(genuine) or {}
    check(len(lin.get("ancestors", [])) == 1 and lin["trust"] == "observed", f"same sender links, observed: {lin}")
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

    # A step back can put a new process on the very second an older holder of its pid started at. It is another
    # start (other image or other parent), not a redelivery, and must not take over the older epoch.
    for what, image, ppid in (("image", r"c:\x\b.exe", 100), ("parent", r"c:\x\a.exe", 104)):
        tr = L.LineageTracker()
        warm(tr)
        tr.observe(ev("start", 100, T0))
        tr.observe(ev("start", 104, T0 + S))
        tr.observe(ev("start", 120, T0 + 100 * S, ppid=104 if what == "image" else 100))
        tr.observe(ev("exit", 120, T0 + 101 * S))
        tr.observe(ev("start", 108, T0 + 130 * S))
        new = ev("start", 120, T0 + 100 * S, ppid=ppid, image=image, iid="after-the-step")  # clock is 30 s back
        tr.observe(new)
        got = chain(tr, new)
        check(tr.stats["clock_step_total"] == 1 and tr.stats["redelivered_total"] == 0 and got == [],
              f"pid reused at the same second after a step (other {what}): a new start, no link across: "
              f"{tr.stats['clock_step_total']} {tr.stats['redelivered_total']} {got}")
        tr.observe(copy.deepcopy(new))
        check(tr.stats["redelivered_total"] == 1 and chain(tr, new) == got, "its own redelivery is still dropped")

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

    review_311_cases()
    review_311_delta_cases()
    review_311_rereview_cases()
    review_311_fair_share_cases()
    review_311_s7_s8_cases()
    review_311_s9_n20_cases()
    review_311_s10_cases()
    held_exit_cases()
    documented_limit_cases()
    tokenless_published_cases()
    tokenless_one_sender_cases()
    reserved_drop_cases()
    arrival_order_cases()
    tokenless_loss_cases()
    identity_and_unit_cases()
    restart_and_reload_cases()
    same_second_exit_cases()
    unheld_exit_cases()

    # --- replicas / switch --------------------------------------------------------------------------------------------
    check(L.lineage_enabled({})[0] is True, "default: on (one replica)")
    check(L.lineage_enabled({"FENGARDE_WS4_REPLICAS": "2"})[0] is False, "two declared replicas: off")
    check(L.lineage_enabled({"FENGARDE_WS4_REPLICAS": "two"})[0] is False, "unparseable replicas: off (fail closed)")
    for bad_n in ("0", "-3"):
        check(L.lineage_enabled({"FENGARDE_WS4_REPLICAS": bad_n})[0] is False, f"replicas {bad_n}: off (fail closed)")
    check(L.lineage_enabled({"FENGARDE_LINEAGE": "0"})[0] is False, "FENGARDE_LINEAGE=0: off")

    # --- real Detector + make_alert -----------------------------------------------------------------------------------
    import main as ws4  # noqa: PLC0415
    det = ws4.Detector(plugin_rule_dirs=[])
    check(det.lineage is not None, f"Detector has a tracker by default ({det.lineage_status})")
    sys.path.insert(0, str(HERE.parent / "ws2-normalization"))
    import importlib.util  # noqa: PLC0415
    spec = importlib.util.spec_from_file_location("ws2_main_for_lineage", HERE.parent / "ws2-normalization" / "main.py")
    assert spec is not None and spec.loader is not None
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
    enc = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
    seq = [
        norm(rec4688(0x1a0, 0x10, T0 - 300 * S, explorer, r"C:\Windows\System32\userinit.exe", "explorer.exe"), "e0"),
        norm(rec4688(0x2b4, 0x1a0, T0, word, explorer, "WINWORD.EXE /n invoice.docm"), "e1"),
        norm(rec4688(0x3c8, 0x2b4, T0 + 4 * S, cmd, word, "cmd.exe /c powershell"), "e2"),
        norm(rec4688(0x4dc, 0x3c8, T0 + 6 * S, ps, cmd, "powershell.exe -nop -w hidden -e " + enc), "e3"),
    ]
    alerts: dict[str, list] = {}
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
    check(m.get("lineage_observed_start") == 4 and "lineage_hosts" in m,
          f"lineage metrics exported: {m.get('lineage_observed_start')}")

    if FAILS:
        for f in FAILS:
            print("FAIL:", f)
        print(f"{len(FAILS)} failure(s)")
        return 1
    print("PASS: ws4 lineage tracker + alert lineage (S13 WP-R3)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
