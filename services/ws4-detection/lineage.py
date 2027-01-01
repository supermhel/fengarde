"""ADR-012 S13 / WP-R3: the lineage tracker behind the RECONSTRUCTED process-link tier.

Windows estates without Sysmon log process creation as Security 4688: the new process's pid, its creator's pid and
the record time, but no process GUID. A pid is reused, so ADR-012 never treats it as a key. This module rebuilds a
parent chain anyway, from (host, pid, process start time) while it watches the 4688 / 4689 stream, and hands the
chain to the alert as a separate ``lineage`` field. WS-8 turns matching chains into ``process_reconstructed`` links,
which are labelled ``reconstructed`` everywhere and are NEVER causal (a terminal tier: no scope trust, order or score
upgrades it). Design record: ``docs/design/proposals/2026-12-reconstructed-process-links.md`` (accepted 2026-12-02) and the
S13 amendment in ``docs/design/adr/012-causal-evidence-keys.md``.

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
no exit before t_C, its lifetime end is known not to be missing, the child's 4688 names the parent image and it
matches (the reuse name check ran), and the host's missed-exit rate is at most MISSED_EXIT_RATE. Otherwise
``lifetime_untracked`` (still shown, with the sub-line "parent lifetime not tracked").
A multi-hop entry carries the WEAKEST grade of its hops.

ANCESTOR WALK (proposal 3.6). The alert carries the whole verified chain, up to ``MAX_HOPS`` (ADR-012's path cap) and
never past a failed hop; WS-8, which knows which ancestors are alerted, picks the nearest alerted one.

PID REUSE (4.1/4.2). A 4689 closes a lifetime; a new start for a pid whose previous lifetime is still open closes it
as "end unknown" and counts a missed exit (``missed_exit_total``); a 4689 whose image differs from the open lifetime
tombstones the pid. HELD EXITS (RD1 grade, PR #321 mirror finding): a 4689 that finds no open lifetime it can close
(no held start of the pid at or before it, or that start already has its exit) used to be dropped, so when its own
4688 arrived LATER (reordered delivery, or the mirror control) that lifetime stayed open and a later child could link
to it. Such an exit is now HELD for ``EXIT_HOLD_MS`` of the host's event time (at most ``EXIT_HOLD_CAP`` per host, oldest
arrival forgotten first; held exits count against MAX_LIFETIMES like tombstones) and REPLAYED, by the same rule as an
in-order exit, whenever a start of that pid arrives: it closes the latest start at or before it if that one is open
(``exit_held_applied_total``). A held exit is only ever applied within EXIT_HOLD_MS of the host's present: a clock step
back forgets the held exits dated past the new present, and expiry works on both sides (review of PR #325, F1: a held
exit from the clock left behind kept a dead lifetime alive). An exit EARLIER than the one a lifetime was closed with
ends it there instead, and the later exit is held again for its own holder (``exit_displaced_total``); an exit after a
lifetime's ``end_unknown`` (another image held the pid by then) is held, never applied (F6). So every exit only ends a
lifetime earlier, tombstones a pid or waits: it can remove or downgrade a link but never create one. Whole-second
4688/4689 times make a same-second pid reuse after an unseen holder's exit look like a late start: that start is
closed too (recall loss, never a false link). Cap overflow is counted apart (``exit_held_capped_total``).
CLOCK STEP (4.3): a host record more than EPS earlier than that host's latest record opens a new clock epoch for the
host (``clock_step_total``); a hop never joins two lifetimes of different epochs, so no link straddles the step.
A REDELIVERED record (at-least-once delivery: the same start or exit again) is dropped before the clock check, so it
never opens an epoch; a UNIQUE record more than EPS late still does (the disclosed jitter
limit). SECOND EXIT: 4689 times have whole seconds, so a dropped exit that only MATCHES an applied one (no
``ingest_id``, or another one) may be the exit of a second lifetime of the pid in that second. It is still not counted
and moves no clock, but every lifetime of the pid started by then ends "unknown" at that second (no later child links
to it). Only the same record under the same ``ingest_id`` is certainly a redelivery; an exit naming another image than
the lifetime ended at that second is not a repeat at all. DOUBT: for such an exit, and for a held exit pushed out at
EXIT_HOLD_CAP, the host keeps (pid, latest such time); a start of the pid at or before it is born ended "unknown",
whenever it arrives. One entry per pid, counted like a tombstone (memory guard; past TOMB_CAP the host is dropped) and
pruned like one. A repeat never takes a held-exit place.
BOUNDS (5.3): exited lifetimes older than HORIZON (event time) are pruned, at most HOST_CAP lifetimes per host,
MAX_HOSTS hosts and MAX_LIFETIMES lifetimes in all (``FENGARDE_LINEAGE_MAX_LIFETIMES``), evicted per (host, pid) unit
(least recently active first) or per host: the least recently ARRIVED host (a sender's clock never decides which host
stays, review S4) of the sender most past its reservation (fair share, reviews S6/S7; ``FENGARDE_LINEAGE_RESERVED_HOSTS``
reserves slots for collector tokens), always behind a tombstone or by making the host cold again. Both evictions use
lazy heaps: O(log n) per record, never a scan of every pid or host. Evicting the
newer start alone could turn a reuse into a false link, so it is never done. TOMBSTONES are bounded too (review S3 on
PR #311): a host holding more than TOMB_CAP tombstones is dropped whole and comes back cold (a tombstone is never
dropped alone before HORIZON, since it may be what blocks a false link), and every tombstone counts against
MAX_LIFETIMES like a lifetime, so the memory guard sees them. A host whose records all carry one timestamp never
prunes (pruning follows event time); the caps, not pruning, bound it. A host's tables are rebuilt once it holds less
than a quarter of its peak (Python dicts never shrink, review S5). A dropped host loses every lifetime it held, so a
child of a process started before the drop never links (no start is held: rule 6). A clock step back past a host's
first sight makes it cold from the step, not until that later first sight (review N16); a host that was DROPPED and
comes back rejects a link whose child or parent start is at or before the latest time its dropped state covered
(S8, N20, S10), so a clock step or a late older start cannot link over lost lifetimes. Capacity: ``INTERFACE.md``.

TWO LEVELS. A peer address or a source label can be made up, so shares per address let many addresses take the tables
away from everyone else. Senders are therefore shared out in two levels, in the host table, the MAX_LIFETIMES guard and
the dropped-host table alike. First level: every VERIFIED sender (a per-sender token or a client certificate ws1
checked, ``sender_binding``) is one sender, and all the others, called TOKEN-LESS here, are ONE sender together. Second
level: the token-less ones share what they hold among themselves by address or label, by the rule for all senders. A
token-less record never takes a place from a verified sender: when no token-less host can go, its own is refused
(``tokenless_refused_total``) or dropped. A verified sender that needs a place takes it from the token-less ones as
long as they hold at least as much as any other sender past its reservation and more than it does itself: past an equal
part its own oldest host goes, also when the token-less ones filled the table first (after a restart). The other side:
verified senders that fill the table first leave the token-less ones only what those hold by then, down to nothing.
``tokenless_lost_total`` counts every token-less host refused or pushed out while verified senders hold hosts; ws4 logs
it (``Detector._note_tokenless_loss``). There is no switch for a deployment without tokens and nothing to detect: with
no verified host held, the second level has the whole table and is the only one.

STATE IS PER PROCESS (memory backend only). Two WS-4 replicas would each see part of a host's starts and could link
to a lifetime the other replica already saw closed: a false link, not only a miss. ``lineage_enabled`` therefore
turns emission OFF when the operator declares more than one replica (``FENGARDE_WS4_REPLICAS``, default 1), and ws4
logs why. The shared (Redis) backend the proposal names is NOT built.

Pure stdlib; deterministic (event time only, no wall clock).
"""
from __future__ import annotations

import hashlib
import heapq
import json
import os
import re
from bisect import insort
from typing import Any, Optional

from shared.causal_keys import RPROC_FAMILIES, rproc_hash
from causal_alert import sender_binding

EPS_MS = 1_000                 # log-write-order tolerance for "parent exited just before the child"
HORIZON_MS = 15 * 60 * 1_000   # exited lifetimes kept this long (event time); exit-telemetry freshness window
LAG_GUARD_MS = 60_000          # a host is cold for this long after the tracker first sees it
HOST_CAP = 8_192               # lifetimes per host
MAX_HOSTS = 10_000             # hosts per tracker
TOMB_CAP = 4 * HOST_CAP        # tombstones per host; past it the host is dropped and comes back cold
MAX_LIFETIMES = 250_000        # lifetimes + tombstones per tracker, all hosts (memory guard; measured in INTERFACE.md)
COMPACT_MIN = 8                # tables rebuilt once a host holds < 1/4 of a peak of at least this many entries (a dict
                               # never has fewer than 8 slots, so below this there is nothing to give back)
SEEN_CAP = 32_768              # recent record identities kept to drop at-least-once redeliveries
EXIT_HOLD_MS = 10_000          # an exit that arrives before its own start is held this long (host event time)
EXIT_HOLD_CAP = 512            # held exits per host; past it the oldest arrival is forgotten (as before: dropped)
DROP_CAP = 32_768              # dropped hosts whose covered event time is remembered (review S8)
RESERVED_ENV = "FENGARDE_LINEAGE_RESERVED_HOSTS"   # "[<tenant>/]<sender id>=<hosts>,..." reserved shares (S7, S9)
_SENDER_ID = re.compile(r"[A-Za-z0-9._:@-]{1,31}")  # ws1's per-sender id grammar (tools/hardened_env.py)
_TENANT = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")  # shared.envelope's tenant_id grammar
MISSED_EXIT_RATE = 0.01        # above this per-host rate, every link on the host is lifetime_untracked
MAX_HOPS = 8                   # ADR-012 path cap
GRADES = ("lifetime_tracked", "lifetime_untracked")
_TRUE = ("1", "true", "yes", "on")


def _env_int(env, name: str, default: int, lo: int) -> int:
    """A positive integer knob; anything unparseable or below ``lo`` keeps the default."""
    try:
        v = int(str(env.get(name, "")).strip())
    except ValueError:
        return default
    return v if v >= lo else default


def parse_reserved(raw: str, max_hosts: int) -> tuple[dict[tuple[str, str], int], str]:
    """``FENGARDE_LINEAGE_RESERVED_HOSTS`` -> ({(tenant, sender id): reserved hosts}, note). ``[<tenant>/]<id>=<hosts>``
    pairs, comma separated: ``id`` is a ws1 per-sender token id and ``tenant`` the ``TENANT_ID`` of the ws1 that holds
    it (``default`` when left out). Token ids are chosen per ws1 instance, so the same id in two tenants is two
    senders (review S9): a reservation names exactly one of them. ``hosts`` is 1 to 9 ASCII digits. The reservations
    must add up to less than ``max_hosts`` (some room is always left for everyone else). Anything invalid reserves
    NOTHING and says why in the note, which ws4 logs at start: a typo must neither stop ws4 nor silently hand a sender
    a bigger share than the operator meant (review N21)."""
    raw = (raw or "").strip()
    if not raw:
        return {}, "no reserved host shares (every sender gets an equal share)"
    out: dict[tuple[str, str], int] = {}
    for i, pair in enumerate((p.strip() for p in raw.split(",") if p.strip()), 1):
        who, sep, n = pair.partition("=")
        tenant, slash, sid = who.rpartition("/")
        tenant = tenant if slash else "default"
        key = (tenant, sid)
        if (not sep or not _SENDER_ID.fullmatch(sid) or not _TENANT.fullmatch(tenant) or not n.isascii()
                or not n.isdigit() or len(n) > 9 or int(n) < 1 or key in out):
            return {}, (f"{RESERVED_ENV} pair #{i} is not [<tenant>/]<sender id>=<hosts> with 1-9 digits (or repeats "
                        "a sender): nothing reserved")
        out[key] = int(n)
    if sum(out.values()) >= max_hosts:
        return {}, f"{RESERVED_ENV} reserves {sum(out.values())} hosts, not fewer than MAX_HOSTS {max_hosts}: nothing reserved"
    return out, f"reserved host shares for {len(out)} sender(s), {sum(out.values())} of {max_hosts} hosts"


def _key_digest(key: tuple) -> int:
    """A host key as a fixed-size 128-bit digest (the dropped-host table holds no strings, review S8)."""
    return int.from_bytes(hashlib.blake2b(json.dumps(list(key)).encode("utf-8", "surrogatepass"),
                                          digest_size=16).digest(), "big")


def _units(h: "_Host") -> int:
    """What a host counts against MAX_LIFETIMES and its sender's share: lifetimes, tombstones and held exits."""
    return h.size + len(h.tomb) + len(h.held) + len(h.doubt)


def _act(lives: list) -> int:
    """A pid unit's last known activity: the latest end (recorded or inferred) or start over its lifetimes."""
    return max(lf.end or lf.end_unknown or lf.start for lf in lives)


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
    if replicas < 1:
        return False, f"FENGARDE_WS4_REPLICAS={replicas} is not a replica count (fail closed: lineage off)"
    if replicas > 1:
        return False, (f"FENGARDE_WS4_REPLICAS={replicas}: the lineage tracker keeps per-process state and would build "
                       "false links across replicas; the shared backend is not built, so reconstructed lineage is off")
    return True, "on (memory backend, one replica)"


def _img(x: Any) -> Optional[int]:
    """A process image path as a fixed-size 128-bit digest, case-folded; None when absent or empty. The tracker only
    tests images for equality, so it never holds the path itself: a lifetime costs the same with a 260-character
    path as with a short one (review S5 on PR #311). BLAKE2b-128: a second preimage is out of reach."""
    if not isinstance(x, str) or not x:
        return None
    return int.from_bytes(hashlib.blake2b(x.lower().encode("utf-8", "surrogatepass"), digest_size=16).digest(), "big")


def _same_start(lf: "_Life", f: dict) -> bool:
    """Whether lifetime ``lf`` is the start record ``f``. The second and the pid are not enough: a 4688 time has
    whole seconds, and after a clock step back a new process can reuse a pid at the very second an older holder
    started at. Taken for a redelivery, it would inherit the older epoch and link across the step."""
    return lf.start == f["ts"] and lf.image == f["image"] and lf.ppid == f["ppid"]


def _rec(x: Any) -> Optional[int]:
    """A record id (``siem.ingest_id``) as a fixed-size 128-bit digest; None when absent or empty."""
    if not isinstance(x, str) or not x:
        return None
    return int.from_bytes(hashlib.blake2b(x.encode("utf-8", "surrogatepass"), digest_size=16).digest(), "big")


def _d(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def _int(x: Any) -> Optional[int]:
    return x if isinstance(x, int) and not isinstance(x, bool) else None


class _Life:
    """One recorded lifetime of (host, pid)."""
    __slots__ = ("start", "end", "end_unknown", "image", "ppid", "parent_image", "epoch")

    def __init__(self, start: int, image: Optional[int], ppid: Optional[int], parent_image: Optional[int],
                 epoch: int):
        self.start, self.image, self.ppid, self.parent_image = start, image, ppid, parent_image
        self.epoch = epoch                      # the host's clock epoch when the start was recorded
        self.end: Optional[int] = None          # recorded exit (4689) time
        self.end_unknown: Optional[int] = None  # exit missed; it happened before this time (a later start of the pid)

    def __lt__(self, other: "_Life") -> bool:
        return self.start < other.start


class _Sender:
    """One fair-share identity (review S6): the hosts it holds, the lifetimes + tombstones they hold, and a lazy
    min-heap of (arrival, token, host key) so its least recently arrived host is found in O(log n)."""
    __slots__ = ("fid", "pool", "hosts", "units", "heap", "res", "ures")

    def __init__(self, fid: tuple, pool: "_Pool", res: int = 0, ures: int = 0):
        self.fid, self.pool, self.hosts, self.units = fid, pool, 0, 0
        self.res, self.ures = res, ures         # reserved hosts and lifetimes + tombstones (review S7; 0 = none)
        self.heap: list[tuple[int, int, tuple]] = []

    def over(self, by_units: bool) -> int:
        """How far past its reservation this sender is: hosts (or units) minus what is reserved for it. The sender
        most over is the eviction victim, so senders without a reservation share what is left equally."""
        return self.units - self.ures if by_units else self.hosts - self.res


class _Pool:
    """The verified senders, or all the token-less ones (TWO LEVELS in the module docstring): what they hold together,
    and two lazy max-heaps that rank them by how far each is past its reservation, in hosts and in units."""
    __slots__ = ("senders", "hosts", "units", "by_hosts", "by_units", "seq")

    def __init__(self) -> None:
        self.senders: dict[tuple, _Sender] = {}              # fair-share identity -> its hosts (review S6)
        self.hosts = self.units = 0                          # held by all of them together
        self.by_hosts: list[tuple[int, int, tuple]] = []     # (-hosts past the reservation, seq, fid)
        self.by_units: list[tuple[int, int, tuple]] = []     # (-units past the reservation, seq, fid)
        self.seq = 0

    def rank(self, s: _Sender) -> None:
        """Push how far ``s`` is past its host and unit reservations (stale entries are skipped on pop)."""
        for heap, v in ((self.by_hosts, s.over(False)), (self.by_units, s.over(True))):
            self.seq += 1
            heapq.heappush(heap, (-v, self.seq, s.fid))
        if len(self.by_units) > 2 * len(self.senders) + 64:      # drop stale entries; amortised O(1) per push
            for heap, units in ((self.by_hosts, False), (self.by_units, True)):
                heap.clear()
                for ss in self.senders.values():
                    self.seq += 1
                    heap.append((-ss.over(units), self.seq, ss.fid))
                heapq.heapify(heap)

    def most_over(self, by_units: bool, but: Optional[_Sender] = None) -> Optional[_Sender]:
        """The sender most past its reservation other than ``but``, or None. O(log n) amortised."""
        heap = self.by_units if by_units else self.by_hosts
        aside, found = [], None
        while heap:
            neg, _, fid = heap[0]
            s = self.senders.get(fid)
            if s is None or s.over(by_units) != -neg:
                heapq.heappop(heap)                              # stale entry
            elif s is but:
                aside.append(heapq.heappop(heap))
            else:
                found = s
                break
        for e in aside:
            heapq.heappush(heap, e)
        return found


class _DropShare:
    """The dropped-host entries of the verified senders, or of all the token-less ones: count buckets that find the
    sender most past its reserved entries in O(1), for one dict slot per sender."""
    __slots__ = ("held", "by_over", "top")

    def __init__(self) -> None:
        self.held = 0                                        # entries held by all of them together
        self.by_over: dict[int, dict[int, None]] = {}        # entries past the reservation (> 0) -> those senders
        self.top = 0                                         # the largest key of ``by_over``, 0 when it is empty


class _DropQ:
    """One sender's dropped hosts, oldest first (review of PR #311 at b91470ca): the dropped-host table is shared out
    per sender like hosts, reservations included. ``key`` is the sender's 128-bit digest (no strings held)."""
    __slots__ = ("key", "items", "share", "res")

    def __init__(self, key: int, share: _DropShare, res: int):
        self.key, self.share, self.res = key, share, res     # res: entries reserved for this sender (0 = none)
        self.items: dict[int, None] = {}


class _Host:
    __slots__ = ("procs", "tomb", "warm_since", "max_ts", "last_exit", "buckets", "touched", "size", "epoch",
                 "last_prune", "act", "heap", "tok", "peak", "snd", "floor", "hi", "held", "held_pid", "doubt")

    def __init__(self, ts: int):
        # Exits that found no open lifetime to close (HELD EXITS): (pid, ts, image) in arrival order, and per pid.
        self.held: dict[tuple[int, int, Optional[int]], None] = {}
        self.doubt: dict[int, int] = {}         # pid -> a start at or before this is born ended "unknown" (DOUBT)
        self.held_pid: dict[int, list[tuple[int, Optional[int]]]] = {}
        # act/heap: each pid unit's last activity and a lazy min-heap of (activity, pid), so evicting the least
        # recently active unit at HOST_CAP is O(log n) instead of a scan of every pid (review B1 on PR #311).
        self.act: dict[int, int] = {}
        self.heap: list[tuple[int, int]] = []
        self.tok = 0                            # this host's latest entry in its sender's host heap
        self.snd: Optional["_Sender"] = None    # the sender (fair-share identity) that holds this host
        self.procs: dict[int, list[_Life]] = {}
        self.tomb: dict[int, int] = {}          # pid -> lookups at or before this time are blocked
        self.warm_since = ts
        self.max_ts = ts
        self.floor = 0                          # lookups at or before this were covered by a dropped state (S8)
        self.hi = 0                             # latest time of earlier epochs reached by small steps back (S10)
        self.last_exit: Optional[int] = None
        self.buckets: dict[int, list[int]] = {}  # horizon bucket -> [starts, missed exits]
        self.touched = 0                        # tracker arrival counter at the last record (not event time)
        self.peak = 0                           # most pid + tombstone entries since the tables were last rebuilt
        self.size = 0
        self.epoch = 0
        self.last_prune = ts


class LineageTracker:
    """In-memory lineage state for ONE WS-4 process. See the module docstring for the rules."""

    def __init__(self, *, eps_ms: int = EPS_MS, horizon_ms: int = HORIZON_MS, lag_guard_ms: int = LAG_GUARD_MS,
                 host_cap: int = HOST_CAP, max_hosts: int = MAX_HOSTS, missed_exit_rate: float = MISSED_EXIT_RATE,
                 max_hops: int = MAX_HOPS, max_lifetimes: Optional[int] = None, seen_cap: int = SEEN_CAP,
                 tomb_cap: int = TOMB_CAP, reserved: Optional[str] = None, drop_cap: int = DROP_CAP,
                 exit_hold_ms: int = EXIT_HOLD_MS, exit_hold_cap: int = EXIT_HOLD_CAP):
        self.eps_ms, self.horizon_ms, self.lag_guard_ms = eps_ms, horizon_ms, lag_guard_ms
        self.exit_hold_ms, self.exit_hold_cap = exit_hold_ms, exit_hold_cap
        self.host_cap, self.max_hosts, self.missed_exit_rate = host_cap, max_hosts, missed_exit_rate
        self.max_hops = max_hops
        self.max_lifetimes = (max_lifetimes if max_lifetimes is not None
                              else _env_int(os.environ, "FENGARDE_LINEAGE_MAX_LIFETIMES", MAX_LIFETIMES, 1))
        self.seen_cap, self.tomb_cap, self.drop_cap = seen_cap, tomb_cap, drop_cap
        res, self.reserved_note = parse_reserved(os.environ.get(RESERVED_ENV, "") if reserved is None else reserved,
                                                 max_hosts)
        # (tenant, the S2 sender string ws4 builds for a token id) -> its reservation
        self._reserved = {(t, json.dumps(["token", sid], separators=(",", ":"))): n for (t, sid), n in res.items()}
        self._dropped: dict[int, int] = {}                   # host key digest -> latest event time it covered (S8)
        self._drop_owner: dict[int, _DropQ] = {}             # host key digest -> the queue of the sender that held it
        self._drop_q: dict[int, _DropQ] = {}                 # sender digest -> its dropped hosts, oldest first
        self._drop_verified, self._drop_tokenless = _DropShare(), _DropShare()
        self._reserved_seen: set[tuple] = set()              # reserved senders that have sent a host
        self._hosts: dict[tuple, _Host] = {}
        self._verified, self._tokenless = _Pool(), _Pool()   # who shares the hosts and units out (TWO LEVELS)
        self._tok = 0
        self._arrival = 0                                    # records applied: the host LRU clock (review S4)
        self._lifetimes = 0                                  # lifetimes held over all hosts
        self._tombs = 0                                      # tombstones held over all hosts
        self._held = 0                                       # held exits over all hosts (count like tombstones)
        self._doubts = 0                                     # DOUBT entries over all hosts (count like tombstones)
        self._seen: dict[tuple, Optional[int]] = {}          # recent record identities -> an exit's record id
        self.stats = {"observed_start": 0, "observed_exit": 0, "missed_exit_total": 0, "clock_step_total": 0,
                      "exit_held_total": 0, "exit_held_applied_total": 0, "exit_held_expired_total": 0,
                      "exit_held_capped_total": 0, "exit_displaced_total": 0,
                      "reuse_tombstone_total": 0, "evicted_pid_units_total": 0, "evicted_hosts_total": 0,
                      "evicted_hosts_lifetime_cap_total": 0, "evicted_hosts_tomb_cap_total": 0,
                      "compacted_hosts_total": 0, "pruned_lifetimes_total": 0, "redelivered_total": 0,
                      "dropped_floors_forgotten_total": 0, "tokenless_refused_total": 0, "tokenless_lost_total": 0,
                      "chains_emitted": 0}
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
        return {"family": lin["family"], "op": lin["op"], "host": host.strip(), "pid": pid, "ts": ts,
                "ppid": ppid if ppid is not None and 0 < ppid < 2 ** 32 else None,
                "image": _img(lin.get("image")), "parent_image": _img(lin.get("parent_image")),
                "rec": _rec(_d(event.get("siem")).get("ingest_id"))}

    @staticmethod
    def _host_key(event: dict, fact: dict) -> tuple:
        siem = _d(event.get("siem"))
        sender, bound = sender_binding(event)
        return (str(siem.get("tenant") or "default"), sender, bound, fact["host"], fact["family"])

    @staticmethod
    def _fair_id(event: dict, key: tuple) -> tuple:
        """The identity hosts are shared out by (review S6): the authenticated sender when bound, else the peer address,
        else the source label, always per tenant. Token ids are chosen per ws1 instance (one ``TENANT_ID`` each), so the
        same id in two tenants is two senders and never shares a share or a reservation (review S9). The second element
        is ``auth`` for a verified sender only: every other identity is token-less and counts towards ONE sender's part
        (TWO LEVELS). Eviction priority only: it never makes a link or a trust claim."""
        tenant, sender, bound = key[0], key[1], key[2]
        if bound:
            return (tenant, "auth", sender)
        snd = _d(_d(event.get("siem")).get("sender"))
        for kind in ("ip", "source"):
            v = snd.get(kind)
            if isinstance(v, str) and v.strip():
                return (tenant, kind, v.strip())
        return (tenant, "", "")

    def _pool(self, fid: tuple) -> _Pool:
        return self._verified if fid[1] == "auth" else self._tokenless

    def _reservation(self, fid: tuple) -> int:
        """Hosts reserved for ``fid``; only a sender verified by a token can hold a reservation."""
        return self._reserved.get((fid[0], fid[2]), 0) if fid[1] == "auth" else 0

    def _push_host(self, key: tuple, h: _Host) -> None:
        self._tok += 1
        h.tok = self._tok
        s = h.snd
        assert s is not None
        heapq.heappush(s.heap, (h.touched, h.tok, key))
        if len(s.heap) > 2 * s.hosts + 64:                       # drop stale entries; amortised O(1) per push
            s.heap = [e for e in s.heap if (hh := self._hosts.get(e[2])) is not None and hh.tok == e[1]]
            heapq.heapify(s.heap)

    def _lru_of(self, s: _Sender, keep: Optional[tuple]) -> Optional[tuple]:
        """``s``'s least recently arrived host other than ``keep``, or None."""
        spared, found = None, None
        while s.heap:
            _, tok, k = s.heap[0]
            hh = self._hosts.get(k)
            if hh is None or hh.tok != tok:
                heapq.heappop(s.heap)                            # stale entry
                continue
            if k == keep:
                spared = heapq.heappop(s.heap)
                continue
            found = k
            break
        if spared is not None:
            heapq.heappush(s.heap, spared)
        return found

    def _evict_host(self, by_units: bool, me: tuple, keep: Optional[tuple] = None) -> bool:
        """FAIR-SHARE eviction (reviews S6, S7): drop the least recently arrived host (never ``keep``) of the sender most
        past its reservation in hosts (``by_units`` False, the MAX_HOSTS rule) or in lifetimes + tombstones (True, the
        MAX_LIFETIMES guard). Without reservations that is the sender holding the most, so a sender at or below an
        equal share never loses a host to another sender's volume. ``me`` is the sender whose record forces the
        eviction: it takes the slot from the sender most past its reservation when that sender holds MORE than it (so a
        sender under its share is never thrashed by its own returning hosts), and gives up its own least recently
        arrived host on a tie or when it is the one most over (two senders at a tie would otherwise take hosts from
        each other in turn: review measurement, 2 499/5 000 links instead of 5 000/5 000). A dropped host is cold again
        if it returns. O(log n) amortised.

        TWO LEVELS: for a verified ``me`` all token-less senders are one rival that holds what they hold together, and
        that loses a tie against a verified one. For a token-less ``me`` only token-less hosts are candidates: False
        when there is none, never a verified sender's host."""
        pool, crowd = self._pool(me), self._tokenless
        mine = pool.senders.get(me)
        rival = pool.most_over(by_units, but=mine)
        over = rival.over(by_units) if rival is not None else 0
        if pool is not crowd:
            together = crowd.units if by_units else crowd.hosts
            if together and together >= over:
                rival, over = crowd.most_over(by_units), together
        victim: Optional[tuple] = None
        if mine is not None and mine.over(by_units) >= over:
            victim = self._lru_of(mine, keep)                    # as far over as anyone (or more): its own host
        if victim is None and rival is not None and over > 0:    # at or under its reservation: never a victim
            victim = self._lru_of(rival, keep)
        if victim is None and mine is not None:
            victim = self._lru_of(mine, keep)                    # no other sender holds a host past its reservation
        if victim is None:
            return False
        s = self._hosts[victim].snd
        if s is not None and s.pool is crowd and (pool is not crowd or self._verified.hosts):
            self.stats["tokenless_lost_total"] += 1              # not counted where no verified sender takes part
        self._drop_host(victim)
        return True

    def _drop_host(self, k: tuple) -> None:
        """Forget host ``k`` whole (lifetimes and tombstones). If it returns it is cold again (warm_since), and no
        lookup at or before the latest event time its state covered links (review S8: a clock step on the returning
        host could otherwise warm it over the time the dropped state covered and link a child to an older start)."""
        hh = self._hosts.pop(k)
        assert hh.snd is not None
        # The latest time of the current clock epoch and of earlier epochs left by a step back of at most HORIZON
        # (review S10: one record 110 s late used to lower the floor to its own time), but not the all-time high
        # (review N20: a host whose clock was an hour or ten years ahead and was corrected would stay blind).
        self._remember_drop(_key_digest(k), max(hh.max_ts, hh.hi, hh.floor), hh.snd.fid)
        self._lifetimes -= hh.size
        self._tombs -= len(hh.tomb)
        self._held -= len(hh.held)
        self._doubts -= len(hh.doubt)
        s, units = hh.snd, _units(hh)
        s.hosts -= 1
        s.units -= units
        s.pool.hosts -= 1
        s.pool.units -= units
        if s.hosts == 0:
            del s.pool.senders[s.fid]
        else:
            s.pool.rank(s)

    def _requeue(self, q: _DropQ, before: int) -> None:
        """``q`` held ``before`` entries and holds one more or one fewer now: move it to the bucket for how far past its
        reserved entries it is. A sender at or under its reservation is in no bucket, so it is never a victim."""
        share, after = q.share, len(q.items)
        share.held += after - before
        was = before - q.res if before > q.res else 0
        now = after - q.res if after > q.res else 0
        if was != now:
            if was:
                b = share.by_over[was]
                del b[q.key]
                if not b:
                    del share.by_over[was]
                    if share.top == was:
                        share.top = now         # sizes move by one: the next largest bucket is ``now``
            if now:
                share.by_over.setdefault(now, {})[q.key] = None
                if now > share.top:
                    share.top = now
        if not after:
            del self._drop_q[q.key]

    def _remember_drop(self, d: int, floor: int, fid: tuple) -> None:
        """Hold a dropped host's floor. Past ``drop_cap`` entries, the OLDEST entry of the sender most past its reserved
        entries is forgotten (fair share, like hosts: a reservation covers the same fraction of this table as of
        MAX_HOSTS). TWO LEVELS as in ``_evict_host``: a token-less sender's entry only ever pushes out a token-less
        one, itself if need be; for a verified sender's entry all token-less senders count as one, which loses a tie.
        O(1)."""
        fk = _key_digest(fid)
        q = self._drop_q.get(fk)
        if q is None:
            share = self._drop_verified if fid[1] == "auth" else self._drop_tokenless
            res = self._reservation(fid) * self.drop_cap // self.max_hosts
            q = self._drop_q[fk] = _DropQ(fk, share, res)
        self._dropped[d] = floor
        self._drop_owner[d] = q
        q.items[d] = None
        self._requeue(q, len(q.items) - 1)
        while len(self._dropped) > self.drop_cap:
            crowd = self._drop_tokenless
            share = crowd if q.share is crowd or crowd.held >= self._drop_verified.top else self._drop_verified
            victim = self._drop_q[next(iter(share.by_over[share.top]))]
            self._forget_drop(next(iter(victim.items)))
            self.stats["dropped_floors_forgotten_total"] += 1

    def _forget_drop(self, d: int) -> int:
        """Remove ``d`` from the dropped-host table (the host came back, or its sender's oldest entry is forgotten);
        returns its floor, 0 when it is not held."""
        floor = self._dropped.pop(d, 0)
        q = self._drop_owner.pop(d, None)
        if q is not None:
            del q.items[d]
            self._requeue(q, len(q.items) + 1)
        return floor

    def _tombstone(self, h: _Host, pid: int, t: int) -> None:
        """Block lookups of ``pid`` at or before ``t``; counts a new entry against the memory guard."""
        old = h.tomb.get(pid)
        if old is None:
            self._tombs += 1
            h.tomb[pid] = t
        elif t > old:
            h.tomb[pid] = t

    def _host(self, key: tuple, ts: int, fid: tuple) -> Optional[_Host]:
        """The state of host ``key``, created (and room made for it) on first sight. None when it is refused: a new
        token-less host while verified senders hold every slot. It counts as dropped at once, so its floor is kept."""
        h = self._hosts.get(key)
        if h is None:
            while len(self._hosts) >= self.max_hosts:
                if not self._evict_host(by_units=False, me=fid):
                    d = _key_digest(key)
                    self._remember_drop(d, max(ts, self._forget_drop(d)), fid)
                    self.stats["tokenless_refused_total"] += 1
                    self.stats["tokenless_lost_total"] += 1
                    return None
                self.stats["evicted_hosts_total"] += 1
            h = self._hosts[key] = _Host(ts)
            h.floor = self._forget_drop(_key_digest(key))
            pool = self._pool(fid)
            s = pool.senders.get(fid)
            if s is None:
                res = self._reservation(fid)
                if res:
                    self._reserved_seen.add((fid[0], fid[2]))
                s = pool.senders[fid] = _Sender(fid, pool, res, res * self.max_lifetimes // self.max_hosts)
            s.hosts += 1
            pool.hosts += 1
            h.snd = s
            pool.rank(s)
        return h

    def _redelivered(self, key: tuple, h: Optional[_Host], f: dict) -> Optional[str]:
        """None for a new record. Otherwise it was already applied or looks like one that was (at-least-once delivery)
        and must not move the clock reference, open an epoch or count twice: ``"same"``, or ``"second"`` for an exit
        that may also be another lifetime's (SECOND EXIT). Checked against the held state and a bounded set of recent
        record identities (which also covers a record whose lifetime was pruned or evicted since)."""
        pid, ts, image = f["pid"], f["ts"], f["image"]
        rid = (key, f["op"], pid, ts, image, f.get("ppid"))
        exit_ = f["op"] == "exit"
        if exit_ and f["rec"] is not None and self._seen.get(rid) == f["rec"]:
            return "same"                           # the very record, not just one that reads alike
        if h is not None:
            lives = h.procs.get(pid) or ()
            if not exit_:
                if any(_same_start(lf, f) for lf in lives):
                    return "same"
            # A process that exited with another image than this record's was not ended by it.
            elif ((pid, ts, image) in h.held
                  or any(lf.end == ts and (image is None or lf.image is None or lf.image == image) for lf in lives)):
                return "second"
        if rid in self._seen:
            return "second" if exit_ else "same"
        self._seen[rid] = f["rec"] if exit_ else None
        if len(self._seen) > self.seen_cap:
            del self._seen[next(iter(self._seen))]
        return None

    def _end_unknown(self, h: _Host, pid: int, ts: int) -> None:
        """Every lifetime of ``pid`` started by ``ts`` and not ended before it now ends "unknown" at ``ts``: no child
        from then on links to it. Not a missed exit: nothing is counted."""
        for lf in h.procs.get(pid) or ():
            if lf.start <= ts and (lf.end is None or lf.end > ts):
                lf.end = None
                lf.end_unknown = ts if lf.end_unknown is None else min(ts, lf.end_unknown)
        self._touch_pid(h, pid)

    def _doubt(self, h: _Host, pid: int, ts: int) -> None:
        """An exit of ``pid`` at ``ts`` that cannot be applied to one known lifetime (DOUBT): end what is held now, and
        remember it for a start that is late. Never a held exit: a repeat must not push out a real one."""
        self._end_unknown(h, pid, ts)
        old = h.doubt.get(pid)
        if old is None:
            self._doubts += 1
            h.doubt[pid] = ts
            h.peak = max(h.peak, len(h.procs) + len(h.tomb) + len(h.held) + len(h.doubt))
        elif ts > old:
            h.doubt[pid] = ts

    def observe(self, event: dict) -> None:
        """Update the state from one normalized event (call BEFORE rule evaluation). A redelivered record is
        dropped (``redelivered_total``) when it matches the held state or a recent record identity (ADR-012 limit 10)."""
        fact = self._fact(event)
        if fact is None:
            return
        key = self._host_key(event, fact)
        held = self._hosts.get(key)
        again = self._redelivered(key, held, fact)
        if again is not None:
            self.stats["redelivered_total"] += 1
            if again == "second" and held is not None:
                units_before = _units(held)
                self._doubt(held, fact["pid"], fact["ts"])
                self._account(key, held, units_before)
            return
        h = self._host(key, fact["ts"], self._fair_id(event, key))
        if h is None:
            return                                               # refused: no state, so no link either
        units_before = _units(h)
        ts = fact["ts"]
        if ts < h.max_ts - self.eps_ms:
            # The host's clock stepped back (NTP step, VM resume) or its records were reordered: a new epoch. Hops
            # never cross epochs, so no link straddles the step (recall loss only). The reference restarts here.
            self.stats["clock_step_total"] += 1
            h.epoch += 1
            # A step back of at most HORIZON is a late record or a small correction: what the earlier epoch held
            # still counts for the dropped-host floor (S10). A larger step is a clock correction: the earlier times
            # were on a wrong clock and would only blind the host after a drop (N20).
            h.hi = max(h.hi, h.max_ts) if h.max_ts - ts <= self.horizon_ms else 0
            h.max_ts = ts
            h.last_prune = ts
            # A held exit dated more than EXIT_HOLD_MS past the new present belongs to the clock just left (or was
            # future-dated): replayed into this epoch it would close a start far too late (review of PR #325, F1).
            for hk in [hk for hk in h.held if hk[1] > ts + self.exit_hold_ms]:
                self._unhold(h, hk)
                self.stats["exit_held_expired_total"] += 1
            if h.warm_since > ts:
                # The host was first seen at a LATER time than this epoch starts (a future-dated first record, or a
                # step back past first sight): it is cold from here as if first seen now, not until that later time
                # (review N16). Nothing older than this record is held for the new epoch, so this is first sight.
                h.warm_since = ts
        h.max_ts = max(h.max_ts, ts)
        # Host LRU by ARRIVAL, never by the sender's clock (review S4): a sender that dates records years ahead used
        # to pin its hosts at the top of the heap, so every real host fought over the slots left.
        self._arrival += 1
        h.touched = self._arrival
        self._push_host(key, h)
        if fact["op"] == "start":
            self._start(h, fact)
        else:
            self._exit(h, fact)
        h.peak = max(h.peak, len(h.procs) + len(h.tomb) + len(h.held) + len(h.doubt))
        if h.max_ts - h.last_prune >= 10_000:
            h.last_prune = h.max_ts
            self._prune(h)
        self._account(key, h, units_before)

    def _account(self, key: tuple, h: _Host, units_before: int) -> None:
        """Book what host ``key`` gained or lost on its sender, then apply the tombstone cap and the memory guard."""
        snd = h.snd
        assert snd is not None
        more = _units(h) - units_before
        if more:                                                # only this host changed during this record
            snd.units += more
            snd.pool.units += more
            snd.pool.rank(snd)
        # Tombstone cap (review S3): a host past TOMB_CAP is dropped whole and comes back cold. Dropping one tombstone
        # alone could unblock a false link; dropping the host cannot (nothing it held links, and it is cold again).
        if len(h.tomb) > self.tomb_cap or len(h.doubt) > self.tomb_cap:
            self._drop_host(key)
            self.stats["evicted_hosts_tomb_cap_total"] += 1
        # Memory guard: past MAX_LIFETIMES (lifetimes + tombstones) over all hosts, the least recently arrived host of
        # the sender holding the most units goes (never this one; this one is bounded by HOST_CAP and TOMB_CAP).
        while self._lifetimes + self._tombs + self._held + self._doubts > self.max_lifetimes:
            if not self._evict_host(by_units=True, me=snd.fid, keep=key):
                # The last token-less host would push the table past the guard, and the next verified record would
                # pay for it: it goes itself. With no verified host held there is nobody to protect: it stays.
                if snd.pool is not self._tokenless or not self._verified.hosts or key not in self._hosts:
                    break
                self._drop_host(key)
                self.stats["tokenless_lost_total"] += 1
            self.stats["evicted_hosts_lifetime_cap_total"] += 1

    def _bucket(self, h: _Host, ts: int) -> list:
        b = ts // self.horizon_ms
        cur = h.buckets.setdefault(b, [0, 0])
        for old in [k for k in h.buckets if k < b - 1]:
            del h.buckets[old]
        return cur

    def _start(self, h: _Host, f: dict) -> None:
        lives = h.procs.setdefault(f["pid"], [])
        if any(_same_start(lf, f) for lf in lives):
            return  # redelivery of the same start record
        new = _Life(f["ts"], f["image"], f["ppid"], f["parent_image"], h.epoch)
        insort(lives, new)
        h.size += 1
        self._lifetimes += 1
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
        doubted = h.doubt.get(f["pid"])
        if doubted is not None and new.start <= doubted:
            new.end_unknown = doubted if new.end_unknown is None else min(doubted, new.end_unknown)
        self._replay_held(h, f["pid"], new.start)
        self._touch_pid(h, f["pid"])
        self._cap(h)

    def _exit(self, h: _Host, f: dict) -> None:
        self.stats["observed_exit"] += 1
        h.last_exit = f["ts"] if h.last_exit is None else max(h.last_exit, f["ts"])
        if not self._close(h, f["pid"], f["ts"], f["image"]):
            self._hold(h, f["pid"], f["ts"], f["image"])

    def _close(self, h: _Host, pid: int, ts: int, image: Optional[int]) -> bool:
        """Apply one exit of ``pid`` at ``ts`` to the latest start at or before it. False (nothing changed) when there
        is no such start, it ended at or before ``ts``, or it was dead by then (``end_unknown`` before ``ts``): the
        exit belongs to a holder whose start was not seen and is held (HELD EXITS) for a start that comes late.
        Every branch only ends a lifetime earlier, tombstones or holds: none makes a parent alive longer."""
        cand = [lf for lf in h.procs.get(pid) or () if lf.start <= ts]
        if not cand:
            return False
        lf = cand[-1]
        if lf.end is not None and ts >= lf.end:
            return False
        if image is not None and lf.image is not None and image != lf.image:
            # The exiting process is not the one we hold for this pid: a reuse we did not see. The held one was dead
            # by then (end unknown before this exit) and nothing up to this exit, or up to the exit it was closed
            # with, is known: block the pid.
            if lf.end_unknown is None or lf.end_unknown > ts:
                lf.end_unknown = ts
            self._tombstone(h, pid, ts if lf.end is None else lf.end)
            self.stats["reuse_tombstone_total"] += 1
            self._touch_pid(h, pid)
            return True
        if lf.end is not None:
            # An exit EARLIER than the one this lifetime was closed with (a replayed held exit, or reordered
            # delivery): a process exits once, so the later exit was an unseen later holder's. This lifetime ends at
            # the earlier one, and the later exit is held again for that holder's late start (review of PR #325).
            later, lf.end = lf.end, ts
            self.stats["exit_displaced_total"] += 1
            self._hold(h, pid, later, None)
            self._touch_pid(h, pid)
            return True
        if lf.end_unknown is not None and ts > lf.end_unknown:
            # Dead by end_unknown (another image held the pid then): this exit is a later unseen holder's, and
            # closing this lifetime with it would make it alive until then (review of PR #325, F6).
            return False
        lf.end = ts
        self._touch_pid(h, pid)
        return True

    def _hold(self, h: _Host, pid: int, ts: int, image: Optional[int]) -> None:
        """Keep an exit that closed nothing, for a start of its pid that may still arrive (HELD EXITS). Past
        EXIT_HOLD_CAP on the host, the oldest held exit is forgotten (what the tracker did with every such exit before)."""
        k = (pid, ts, image)
        if k in h.held:
            return
        h.held[k] = None
        h.held_pid.setdefault(pid, []).append((ts, image))
        self._held += 1
        self.stats["exit_held_total"] += 1
        while len(h.held) > self.exit_hold_cap:
            old_pid, old_ts, old_image = next(iter(h.held))
            self._unhold(h, (old_pid, old_ts, old_image))
            self._doubt(h, old_pid, old_ts)             # it was needed and cannot wait: its start must not link
            self.stats["exit_held_capped_total"] += 1

    def _unhold(self, h: _Host, k: tuple) -> None:
        pid, ts, image = k
        del h.held[k]
        rest = h.held_pid[pid]
        rest.remove((ts, image))
        if not rest:
            del h.held_pid[pid]
        self._held -= 1

    def _replay_held(self, h: _Host, pid: int, start: int) -> None:
        """A start of ``pid`` arrived: replay each held exit of the pid at or after it, oldest first, exactly as if it
        arrived now (an exit before the start cannot be its exit: it stays held). ``_prune`` forgets a held exit once
        the host's clock is EXIT_HOLD_MS past it."""
        held = h.held_pid.get(pid)
        if not held:
            return
        due = sorted((x for x in held if start <= x[0] <= h.max_ts + self.exit_hold_ms), key=lambda x: x[0])
        for ts, image in due:
            if (pid, ts, image) not in h.held:
                continue                            # forgotten at EXIT_HOLD_CAP by a re-hold during this replay
            if self._close(h, pid, ts, image):
                self._unhold(h, (pid, ts, image))
                self.stats["exit_held_applied_total"] += 1

    def _touch_pid(self, h: _Host, pid: int) -> None:
        """Refresh ``pid``'s activity after its lifetimes changed; push a heap entry when it moved."""
        lives = h.procs.get(pid)
        if not lives:
            h.act.pop(pid, None)
            return
        a = _act(lives)
        if h.act.get(pid) != a:
            h.act[pid] = a
            heapq.heappush(h.heap, (a, pid))
            if len(h.heap) > 2 * len(h.act) + 64:   # drop stale entries; amortised O(1) per push
                h.heap = [(v, p) for p, v in h.act.items()]
                heapq.heapify(h.heap)

    def _drop_prefix(self, h: _Host, pid: int, upto: int) -> None:
        """Drop lifetimes [0, upto) of ``pid`` behind a tombstone (never a newer one alone)."""
        lives = h.procs[pid]
        dropped, h.procs[pid] = lives[:upto], lives[upto:]
        known = max(max(lf.start, lf.end or 0, lf.end_unknown or 0) for lf in dropped)
        self._tombstone(h, pid, known)
        h.size -= len(dropped)
        self._lifetimes -= len(dropped)
        if not h.procs[pid]:
            del h.procs[pid]
        self._touch_pid(h, pid)

    def _prune(self, h: _Host) -> None:
        cutoff = h.max_ts - self.horizon_ms
        for pid in list(h.procs):
            lives = h.procs[pid]
            k = 0
            while k < len(lives):
                ended = lives[k].end if lives[k].end is not None else lives[k].end_unknown
                if ended is None or not ended < cutoff:
                    break
                k += 1
            if k:
                self.stats["pruned_lifetimes_total"] += k
                self._drop_prefix(h, pid, k)
        # h.floor never ages out (re-review S11): an exit-less lifetime is never pruned, so a parent start can be
        # arbitrarily old, and a late older start inside the covered time must stay rejected however late it comes.
        # O(len(h.tomb)) every 10 s of event time; bounded by TOMB_CAP (review N14).
        for pid in [p for p, t in h.tomb.items() if t < cutoff and p not in h.procs]:
            del h.tomb[pid]  # nothing older than the horizon is ever looked up again
            self._tombs -= 1
        # Held exits more than EXIT_HOLD_MS from the host's present (either side) are forgotten; O(len(h.held)) every
        # 10 s of event time, bounded by EXIT_HOLD_CAP.
        for hk in [hk for hk in h.held if abs(hk[1] - h.max_ts) > self.exit_hold_ms]:
            self._unhold(h, hk)
            self.stats["exit_held_expired_total"] += 1
        # Python dicts never shrink on delete: a host that filled and then emptied kept its peak-sized tables (about
        # 2.4 MiB) while the guard counted only what it holds (review S5). Rebuild them once the host holds less than
        # a quarter of its peak; amortised O(1) per deleted entry.
        for pid in [p for p, t in h.doubt.items() if t < cutoff and p not in h.procs]:
            del h.doubt[pid]
            self._doubts -= 1
        live = len(h.procs) + len(h.tomb) + len(h.held) + len(h.doubt)
        if h.peak >= COMPACT_MIN and 4 * live < h.peak:
            h.procs, h.act, h.tomb, h.doubt = dict(h.procs), dict(h.act), dict(h.tomb), dict(h.doubt)
            h.held, h.held_pid = dict(h.held), dict(h.held_pid)
            h.heap = [(v, p) for p, v in h.act.items()]
            heapq.heapify(h.heap)
            h.peak = live
            self.stats["compacted_hosts_total"] += 1

    def _cap(self, h: _Host) -> None:
        """Past HOST_CAP, drop whole pid units, least recently active first (ties: lower pid), behind a tombstone.
        Same victim as a full scan of min((activity, pid)), in O(log n) amortised via the lazy heap."""
        while h.size > self.host_cap and h.heap:
            a, victim = heapq.heappop(h.heap)
            if h.act.get(victim) != a:
                continue                             # stale entry: the unit moved or is gone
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
             expected_image: Optional[int], child_epoch: int) -> Optional[tuple]:
        """One 3.3 lookup. ``(lifetime, grade, name_check)`` or None (and the reason counted)."""
        if ppid is None:
            self._reject("no_parent_pid")
            return None
        if t_child < h.warm_since + self.lag_guard_ms:
            self._reject("host_cold")
            return None
        if t_child <= h.floor:
            self._reject("host_dropped")        # the time a dropped state covered (S8): what it held is gone
            return None
        if t_child <= h.tomb.get(ppid, 0):
            self._reject("tombstone")
            return None
        cand = [lf for lf in h.procs.get(ppid) or () if lf.start <= t_child]
        if not cand:
            self._reject("parent_start_unseen")
            return None
        s = cand[-1]
        if s.start <= h.floor:
            # The parent start falls in the time a dropped state covered (S10): a later start of the same pid may have
            # been held there and lost, so this older one is not known to be the parent, even for a later child.
            self._reject("host_dropped")
            return None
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
        if expected_image is not None and s.image is not None:
            if expected_image != s.image:
                self._reject("parent_name_mismatch")
                return None
            name_check = True
        else:
            grade = "lifetime_untracked"            # no ParentProcessName (pre-2016 builds): no reuse name check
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
        mine = [lf for lf in h.procs.get(fact["pid"]) or () if _same_start(lf, fact)]
        if not mine:
            return out  # not (or no longer) held: no chain, never a guess
        ppid, t, cpid, pimg, epoch = fact["ppid"], fact["ts"], fact["pid"], fact["parent_image"], mine[-1].epoch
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
        return {**self.stats, "hosts": len(self._hosts), "tokenless_hosts": self._tokenless.hosts,
                "lifetimes": self._lifetimes, "tombstones": self._tombs, "exits_held": self._held,
                "exit_doubts": self._doubts,
                "dropped_hosts_held": len(self._dropped),
                # configured reservations no host has been seen for: a typo reserves for nobody and shrinks the
                # unreserved slots (ws4 exports it as lineage_reserved_unseen)
                "reserved_unseen": len(self._reserved) - len(self._reserved_seen),
                "rejects": dict(sorted(self.reject_counts.items()))}
