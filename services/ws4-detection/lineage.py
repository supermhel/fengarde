"""ADR-012 S13 / WP-R3: the lineage tracker behind the RECONSTRUCTED process-link tier.

Windows estates without Sysmon log process creation as Security 4688: the new process's pid, its creator's pid and
the record time, but no process GUID. A pid is reused, so ADR-012 never treats it as a key. This module rebuilds a
parent chain anyway, from (host, pid, process start time) while it watches the 4688 / 4689 stream, and hands the
chain to the alert as a separate ``lineage`` field. WS-8 turns matching chains into ``process_reconstructed`` links,
which are labelled ``reconstructed`` everywhere and are NEVER causal (a terminal tier: no scope trust, order or score
upgrades it). Design record: ``docs/proposals/2026-12-reconstructed-process-links.md`` (accepted 2026-12-02) and the
S13 amendment in ``docs/adr/012-causal-evidence-keys.md``.

INPUT. WS-2 stamps ``siem.lineage`` on a 4688 (``op: start``) or 4689 (``op: exit``) only when the record has its own
time, a host and a pid: ``{family, op, host, pid, ts_ms, image[, ppid, parent_image]}``. Every normalized event goes
through ``observe`` BEFORE rule evaluation; events without ``siem.lineage`` are ignored.

IDENTITY. One process instance = ``(tenant, sender, host, family, pid, start_ms)``, hashed by
``shared.causal_keys.rproc_hash`` (namespace ``rproc``, never a ``causal_keys`` entry). ``sender`` is ws4's S2 sender
identity (``causal_alert.sender_binding``): a key is ``observed`` only for an authenticated sender and ``asserted``
otherwise, and two senders never share state or hashes (a second sender replaying host A's stream under A's name
builds a separate, unlinkable tree).

ONE HOP (proposal 3.3). Child C on host h names its creator pid p at time t_C:
  1. candidates = recorded starts of (h, p) with start <= t_C; take the latest, S;
  2. hard reject when S has a recorded exit before t_C - EPS (a parent is alive when it creates a child); an exit
     within EPS still links, graded down;
  3. hard reject when C's ``parent_image`` (4688 ParentProcessName) differs from S's image (free PID-reuse check);
  4. hard reject behind a tombstone for (h, p) (eviction, pruning or a reuse signal lost what we knew);
  5. hard reject while the host is cold: t_C < warm_since + LAG_GUARD (a tracker restart, proposal 4.4);
  6. no start seen for (h, p) before t_C: NO link, never a bare-PID guess (ADR-012 Alternative D).

GRADES (proposal 3.4). ``lifetime_tracked``: the host sends exit records (a 4689 from h within HORIZON of t_C), S has
no exit before t_C, its lifetime end is known not to be missing, and the host's missed-exit rate is at most
MISSED_EXIT_RATE. Otherwise ``lifetime_untracked`` (still shown, with the sub-line "parent lifetime not tracked").
A multi-hop entry carries the WEAKEST grade of its hops.

ANCESTOR WALK (proposal 3.6). The alert carries the whole verified chain, up to ``MAX_HOPS`` (ADR-012's path cap) and
never past a failed hop; WS-8, which knows which ancestors are alerted, picks the nearest alerted one.

PID REUSE (4.1/4.2). A 4689 closes a lifetime; a new start for a pid whose previous lifetime is still open closes it
as "end unknown" and counts a missed exit (``missed_exit_total``); a 4689 whose image differs from the open lifetime
tombstones the pid. CLOCK STEP (4.3): a host record more than EPS earlier than that host's latest record opens a new
clock epoch for the host (``clock_step_total``); a hop never joins two lifetimes of different epochs, so no link
straddles the step. BOUNDS (5.3): exited lifetimes
older than HORIZON (event time) are pruned, at most HOST_CAP lifetimes per host and MAX_HOSTS hosts, evicted per
(host, pid) unit or per host, always behind a tombstone. Evicting the newer start alone could turn a reuse into a false
link, so it is never done.

STATE IS PER PROCESS (memory backend only). Two WS-4 replicas would each see part of a host's starts and could link
to a lifetime the other replica already saw closed: a false link, not only a miss. ``lineage_enabled`` therefore
turns emission OFF when the operator declares more than one replica (``FENGARDE_WS4_REPLICAS``, default 1), and ws4
logs why. The shared (Redis) backend the proposal names is NOT built.

Pure stdlib; deterministic (event time only, no wall clock).
"""
from __future__ import annotations

import os
from bisect import insort
from typing import Any, Optional

from shared.causal_keys import RPROC_FAMILIES, rproc_hash
from causal_alert import sender_binding

EPS_MS = 1_000                 # log-write-order tolerance for "parent exited just before the child"
HORIZON_MS = 15 * 60 * 1_000   # exited lifetimes kept this long (event time); exit-telemetry freshness window
LAG_GUARD_MS = 60_000          # a host is cold for this long after the tracker first sees it
HOST_CAP = 8_192               # lifetimes per host
MAX_HOSTS = 10_000             # hosts per tracker
MISSED_EXIT_RATE = 0.01        # above this per-host rate, every link on the host is lifetime_untracked
MAX_HOPS = 8                   # ADR-012 path cap
GRADES = ("lifetime_tracked", "lifetime_untracked")
_TRUE = ("1", "true", "yes", "on")


def lineage_enabled(env=None) -> tuple[bool, str]:
    """``(enabled, reason)`` for this process. Off when ``FENGARDE_LINEAGE`` is falsy, or when the operator declares
    more than one WS-4 replica (``FENGARDE_WS4_REPLICAS``): the memory backend is only correct with ONE replica."""
    env = os.environ if env is None else env
    if env.get("FENGARDE_LINEAGE", "1").strip().lower() not in _TRUE:
        return False, "FENGARDE_LINEAGE is off"
    raw = env.get("FENGARDE_WS4_REPLICAS", "1").strip() or "1"
    try:
        replicas = int(raw)
    except ValueError:
        return False, f"FENGARDE_WS4_REPLICAS={raw!r} is not an integer (fail closed: lineage off)"
    if replicas > 1:
        return False, (f"FENGARDE_WS4_REPLICAS={replicas}: the lineage tracker keeps per-process state and would build "
                       "false links across replicas; the shared backend is not built, so reconstructed lineage is off")
    return True, "on (memory backend, one replica)"


def _d(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def _int(x: Any) -> Optional[int]:
    return x if isinstance(x, int) and not isinstance(x, bool) else None


class _Life:
    """One recorded lifetime of (host, pid)."""
    __slots__ = ("start", "end", "end_unknown", "image", "ppid", "parent_image", "epoch")

    def __init__(self, start: int, image: str, ppid: Optional[int], parent_image: Optional[str], epoch: int):
        self.start, self.image, self.ppid, self.parent_image = start, image, ppid, parent_image
        self.epoch = epoch                      # the host's clock epoch when the start was recorded
        self.end: Optional[int] = None          # recorded exit (4689) time
        self.end_unknown: Optional[int] = None  # exit missed; it happened before this time (a later start of the pid)

    def __lt__(self, other: "_Life") -> bool:
        return self.start < other.start


class _Host:
    __slots__ = ("procs", "tomb", "warm_since", "max_ts", "last_exit", "buckets", "touched", "size", "epoch",
                 "last_prune")

    def __init__(self, ts: int):
        self.procs: dict[int, list[_Life]] = {}
        self.tomb: dict[int, int] = {}          # pid -> lookups at or before this time are blocked
        self.warm_since = ts
        self.max_ts = ts
        self.last_exit: Optional[int] = None
        self.buckets: dict[int, list[int]] = {}  # horizon bucket -> [starts, missed exits]
        self.touched = ts
        self.size = 0
        self.epoch = 0
        self.last_prune = ts


class LineageTracker:
    """In-memory lineage state for ONE WS-4 process. See the module docstring for the rules."""

    def __init__(self, *, eps_ms: int = EPS_MS, horizon_ms: int = HORIZON_MS, lag_guard_ms: int = LAG_GUARD_MS,
                 host_cap: int = HOST_CAP, max_hosts: int = MAX_HOSTS, missed_exit_rate: float = MISSED_EXIT_RATE,
                 max_hops: int = MAX_HOPS):
        self.eps_ms, self.horizon_ms, self.lag_guard_ms = eps_ms, horizon_ms, lag_guard_ms
        self.host_cap, self.max_hosts, self.missed_exit_rate = host_cap, max_hosts, missed_exit_rate
        self.max_hops = max_hops
        self._hosts: dict[tuple, _Host] = {}
        self.stats = {"observed_start": 0, "observed_exit": 0, "missed_exit_total": 0, "clock_step_total": 0,
                      "reuse_tombstone_total": 0, "evicted_pid_units_total": 0, "evicted_hosts_total": 0,
                      "pruned_lifetimes_total": 0, "chains_emitted": 0}
        self.reject_counts: dict[str, int] = {}

    # ------------------------------------------------------------------ input
    @staticmethod
    def _fact(event: dict) -> Optional[dict]:
        lin = _d(_d(event.get("siem")).get("lineage"))
        if lin.get("family") not in RPROC_FAMILIES or lin.get("op") not in ("start", "exit"):
            return None
        host, pid, ts = lin.get("host"), _int(lin.get("pid")), _int(lin.get("ts_ms"))
        if not isinstance(host, str) or not host.strip() or pid is None or not 0 < pid < 2 ** 32 or ts is None or ts <= 0:
            return None
        ppid = _int(lin.get("ppid"))
        image = lin.get("image") if isinstance(lin.get("image"), str) else ""
        pimg = lin.get("parent_image") if isinstance(lin.get("parent_image"), str) else None
        return {"family": lin["family"], "op": lin["op"], "host": host.strip(), "pid": pid, "ts": ts,
                "ppid": ppid if ppid is not None and 0 < ppid < 2 ** 32 else None,
                "image": image.lower(), "parent_image": pimg.lower() if pimg else None}

    @staticmethod
    def _host_key(event: dict, fact: dict) -> tuple:
        siem = _d(event.get("siem"))
        sender, bound = sender_binding(event)
        return (str(siem.get("tenant") or "default"), sender, bound, fact["host"], fact["family"])

    def _host(self, key: tuple, ts: int) -> _Host:
        h = self._hosts.get(key)
        if h is None:
            if len(self._hosts) >= self.max_hosts:
                victim = min(self._hosts, key=lambda k: (self._hosts[k].touched, k))
                del self._hosts[victim]          # its state is gone; if it returns it is cold again (warm_since)
                self.stats["evicted_hosts_total"] += 1
            h = self._hosts[key] = _Host(ts)
        return h

    def observe(self, event: dict) -> None:
        """Update the state from one normalized event (call BEFORE rule evaluation). Idempotent per record."""
        fact = self._fact(event)
        if fact is None:
            return
        h = self._host(self._host_key(event, fact), fact["ts"])
        ts = fact["ts"]
        if ts < h.max_ts - self.eps_ms:
            # The host's clock stepped back (NTP step, VM resume) or its records were reordered: a new epoch. Hops
            # never cross epochs, so no link straddles the step (recall loss only). The reference restarts here.
            self.stats["clock_step_total"] += 1
            h.epoch += 1
            h.max_ts = ts
            h.last_prune = ts
        h.max_ts = max(h.max_ts, ts)
        h.touched = max(h.touched, ts)
        if fact["op"] == "start":
            self._start(h, fact)
        else:
            self._exit(h, fact)
        if h.max_ts - h.last_prune >= 10_000:
            h.last_prune = h.max_ts
            self._prune(h)

    def _bucket(self, h: _Host, ts: int) -> list:
        b = ts // self.horizon_ms
        cur = h.buckets.setdefault(b, [0, 0])
        for old in [k for k in h.buckets if k < b - 1]:
            del h.buckets[old]
        return cur

    def _start(self, h: _Host, f: dict) -> None:
        lives = h.procs.setdefault(f["pid"], [])
        if any(lf.start == f["ts"] for lf in lives):
            return  # redelivery of the same start record
        new = _Life(f["ts"], f["image"], f["ppid"], f["parent_image"], h.epoch)
        insort(lives, new)
        h.size += 1
        self.stats["observed_start"] += 1
        bucket = self._bucket(h, f["ts"])
        bucket[0] += 1
        i = lives.index(new)
        if i > 0:
            prev = lives[i - 1]
            if prev.end is None and prev.end_unknown is None:
                prev.end_unknown = new.start      # the pid was reused: its previous holder exited, unlogged
                bucket[1] += 1
                self.stats["missed_exit_total"] += 1
        if i + 1 < len(lives) and new.end is None:
            new.end_unknown = lives[i + 1].start  # a late start record: it ended before the next start of the pid
        self._cap(h)

    def _exit(self, h: _Host, f: dict) -> None:
        self.stats["observed_exit"] += 1
        h.last_exit = f["ts"] if h.last_exit is None else max(h.last_exit, f["ts"])
        lives = h.procs.get(f["pid"]) or []
        cand = [lf for lf in lives if lf.start <= f["ts"]]
        if not cand:
            return
        lf = cand[-1]
        if lf.end is not None:
            return  # redelivery, or a second exit for one lifetime (the first one stands)
        if f["image"] and lf.image and f["image"] != lf.image:
            # The exiting process is not the one we hold for this pid: a reuse we did not see. The held one was dead
            # by then (end unknown before this exit) and nothing up to this exit is known: block the pid.
            if lf.end_unknown is None or lf.end_unknown > f["ts"]:
                lf.end_unknown = f["ts"]
            h.tomb[f["pid"]] = max(h.tomb.get(f["pid"], 0), f["ts"])
            self.stats["reuse_tombstone_total"] += 1
            return
        lf.end = f["ts"]

    def _drop_prefix(self, h: _Host, pid: int, upto: int) -> None:
        """Drop lifetimes [0, upto) of ``pid`` behind a tombstone (never a newer one alone)."""
        lives = h.procs[pid]
        dropped, h.procs[pid] = lives[:upto], lives[upto:]
        known = max(max(lf.start, lf.end or 0, lf.end_unknown or 0) for lf in dropped)
        h.tomb[pid] = max(h.tomb.get(pid, 0), known)
        h.size -= len(dropped)
        if not h.procs[pid]:
            del h.procs[pid]

    def _prune(self, h: _Host) -> None:
        cutoff = h.max_ts - self.horizon_ms
        for pid in list(h.procs):
            lives = h.procs[pid]
            k = 0
            while k < len(lives) and (lives[k].end is not None or lives[k].end_unknown is not None) \
                    and (lives[k].end or lives[k].end_unknown) < cutoff:
                k += 1
            if k:
                self.stats["pruned_lifetimes_total"] += k
                self._drop_prefix(h, pid, k)
        for pid in [p for p, t in h.tomb.items() if t < cutoff and p not in h.procs]:
            del h.tomb[pid]  # nothing older than the horizon is ever looked up again

    def _cap(self, h: _Host) -> None:
        while h.size > self.host_cap:
            victim = min(h.procs, key=lambda p: (max(lf.end or lf.end_unknown or lf.start for lf in h.procs[p]), p))
            self._drop_prefix(h, victim, len(h.procs[victim]))
            self.stats["evicted_pid_units_total"] += 1

    # ----------------------------------------------------------------- lookup
    def _reject(self, why: str) -> None:
        self.reject_counts[why] = self.reject_counts.get(why, 0) + 1

    def _tracked_host(self, h: _Host, t: int) -> bool:
        if h.last_exit is None or h.last_exit < t - self.horizon_ms:
            return False
        starts = sum(v[0] for v in h.buckets.values())
        missed = sum(v[1] for v in h.buckets.values())
        return not starts or missed / starts <= self.missed_exit_rate

    def _hop(self, h: _Host, ppid: Optional[int], t_child: int, child_pid: int,
             expected_image: Optional[str], child_epoch: int) -> Optional[tuple]:
        """One 3.3 lookup. ``(lifetime, grade, name_check)`` or None (and the reason counted)."""
        if ppid is None:
            self._reject("no_parent_pid")
            return None
        if t_child < h.warm_since + self.lag_guard_ms:
            self._reject("host_cold")
            return None
        if t_child <= h.tomb.get(ppid, 0):
            self._reject("tombstone")
            return None
        cand = [lf for lf in h.procs.get(ppid) or () if lf.start <= t_child]
        if not cand:
            self._reject("parent_start_unseen")
            return None
        s = cand[-1]
        if ppid == child_pid and s.start == t_child:
            self._reject("self")
            return None
        if s.epoch != child_epoch:
            self._reject("clock_step")
            return None
        grade = "lifetime_tracked"
        if s.end is not None and s.end < t_child:
            if s.end < t_child - self.eps_ms:
                self._reject("parent_exited")
                return None
            grade = "lifetime_untracked"            # exit within EPS: log write order, graded down
        if s.end is None and s.end_unknown is not None:
            if t_child >= s.end_unknown:
                self._reject("parent_dead")         # another holder of the pid was seen by then
                return None
            grade = "lifetime_untracked"            # its exit was missed: alive at t_child is not known
        name_check = None
        if expected_image and s.image:
            if expected_image != s.image:
                self._reject("parent_name_mismatch")
                return None
            name_check = True
        if not self._tracked_host(h, t_child):
            grade = "lifetime_untracked"
        return s, grade, name_check

    def alert_lineage(self, event: dict) -> Optional[dict]:
        """The alert's ``lineage`` field for a trigger event that is a process START, else None.

        ``{"family", "self", "ancestors": [{"h", "hops", "grade"}...], "trust"}``: ``self`` is the trigger process's
        own ``rproc`` identity; ``ancestors[k]`` is the process k+1 hops up, every hop verified, weakest grade so far.
        Present (with ``ancestors`` possibly empty) on every start trigger, so an alerted parent can be found."""
        fact = self._fact(event)
        if fact is None or fact["op"] != "start":
            return None
        key = self._host_key(event, fact)
        tenant, sender, bound, host, family = key
        me = rproc_hash(tenant, sender, host, family, fact["pid"], fact["ts"])
        if me is None:
            return None
        out = {"family": family, "self": me, "ancestors": [], "trust": "observed" if bound else "asserted"}
        h = self._hosts.get(key)
        if h is None:
            return out
        mine = [lf for lf in h.procs.get(fact["pid"]) or () if lf.start == fact["ts"]]
        if not mine:
            return out  # not (or no longer) held: no chain, never a guess
        ppid, t, cpid, pimg, epoch = fact["ppid"], fact["ts"], fact["pid"], fact["parent_image"], mine[0].epoch
        worst = "lifetime_tracked"
        for hops in range(1, self.max_hops + 1):
            got = self._hop(h, ppid, t, cpid, pimg, epoch)
            if got is None:
                break
            s, grade, _name_check = got
            if grade == "lifetime_untracked":
                worst = grade
            ah = rproc_hash(tenant, sender, host, family, ppid, s.start)
            if ah is None:
                break
            out["ancestors"].append({"h": ah, "hops": hops, "grade": worst})
            ppid, t, cpid, pimg, epoch = s.ppid, s.start, ppid, s.parent_image, s.epoch
        if out["ancestors"]:
            self.stats["chains_emitted"] += 1
        return out

    def metrics(self) -> dict:
        return {**self.stats, "hosts": len(self._hosts),
                "lifetimes": sum(h.size for h in self._hosts.values()),
                "rejects": dict(sorted(self.reject_counts.items()))}
