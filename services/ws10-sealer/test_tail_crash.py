"""WS-10 signed tail, crashes (ADR-013 Amendment 3, "Test plan"): the product's
own code on the fault layer (`fault_disk.py`), stopped or failed at every call.

What must hold after each: the next start opens the log; every acked leaf is
there, at the index its receipt named, with its input; every published
checkpoint is there; a redelivery gives each leaf once; and a full open then
finds nothing to repair.

  1. Every write, truncation, fsync, creation, rename and directory fsync of a
     batch, the first batch of a log, a catch-up, a checkpoint, a reopen, a
     start and a creation: killed before it, or after half of a write; then the
     page cache stays, or the power goes (unsynced writes and names lost, half
     written, or there as zeros).
  2. A start that is itself stopped at every call, then a power cut.
  3. An error at each write and fsync, and at one more call of the reopen, then
     a power cut.
  4. Random runs with a fixed seed (--runs N; the gate runs `RUNS`).
What a start cuts is in a `*.torn-*` file, also after a power cut at any call.

`--part steps|errors` runs 1 and 2, or 3 and 4 (two processes in the gate).
`--every` tries every way to stop at every call, and every second error; without
it each call gets the ones that matter there, and one error.

Run: python services/ws10-sealer/test_tail_crash.py [--part steps|errors] [--runs N] [--every]
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
import random
import shutil
import sys
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import seal_tiles as st  # noqa: E402
from shared import sealing, tail_record  # noqa: E402
from shared.log import Logger  # noqa: E402

import copy_command  # noqa: E402
import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import sealer as sl  # noqa: E402
import service as svc  # noqa: E402
import tail_copy  # noqa: E402
from fault_disk import FaultDisk, Stop, accept, snapshot, temp_store  # noqa: E402

FAILS: list[str] = []
T0 = 1_750_000_000_000
K1 = its.InsecureTestSigner(b"deployment-key")
KEYS = sl.KeyMap(K1, its.verifier(K1))
RUNS = 20


def check(cond: Any, msg: str) -> bool:
    if not cond:
        FAILS.append(msg)
        if len(FAILS) <= 25:
            print(f"  [FAIL] {msg}")
    return bool(cond)


def msg(doc_id: str, version: int = 1, **kw: Any) -> dict:
    return {"v": 1, "tenant_id": "t1", "doc_type": "event", "doc_id": doc_id, "recorded_at_ms": T0,
            "doc_sha256": hashlib.sha256(f"{doc_id}/{version}".encode()).hexdigest(), **kw}


def leaf_of(m: dict) -> bytes:
    return sealing.doc_leaf_input("t1", m["doc_type"], m["doc_id"], m["doc_sha256"])


def copy_of(root: Path) -> Path:
    """Where the second copy of a test's store is."""
    return root.with_name(root.name + "-copy")


def newest_of(slots: bytes) -> tail_record.TailRecord | None:
    recs = [r for i in range(0, len(slots), tail_record.SLOT_SIZE)
            if (r := tail_record.parse_slot(slots[i:i + tail_record.SLOT_SIZE]).record)]
    return max(recs, key=lambda r: r.seq, default=None)


class World:
    """A store, the sealer processes that run on it one after the other, and what
    the outside was promised: it outlives them. With `disk` the store has a second
    copy (ADR-013 Amendment 4), and nothing may be promised before it is on disk
    there too, unless the tenant is `behind`."""

    def __init__(self, root: Path, sent: dict[str, dict] | None = None, disk: FaultDisk | None = None):
        self.root = root
        self.disk = disk
        self.copy = copy_of(root) if disk is not None else None
        self.now = T0
        self.sent: dict[str, dict] = dict(sent or {})              # every message ever sent, to be delivered again
        self.receipts: dict[bytes, int] = {}                       # leaf hash -> index
        self.published: dict[int, str] = {}                        # tree size -> root
        self.older: list[dict] = []                                # leaves from before the index, for the catch-up
        self.files: dict[str, bytes] = {}                          # what the files held before the step

    def on_disk(self, place: Path) -> log_store.Held:
        """What the newest record on disk in one place says."""
        assert self.disk is not None
        path = log_store.tenant_dir(place, "t1") / "tail.sig"
        inode = self.disk.entries.get(str(path))
        if str(path.parent) in self.disk.new_dirs or inode is None and str(path) in self.disk.seen:
            return log_store.EMPTY_LOG           # its name, or its directory's, is not on disk yet
        rec = newest_of(inode.disk if inode is not None else path.read_bytes() if path.exists() else b"")
        return rec.held if rec is not None else log_store.EMPTY_LOG

    def in_both(self, who: str) -> None:
        """The record of what the open log holds is on disk in both places."""
        if self.copy is None or self.fatal or self.service.sealer.open_log("t1") is None:
            return
        for place in (self.root, self.copy):
            if place == self.root or self.service.sealer.copy_info()["copy"] == "ok":
                check(self.on_disk(place) == self.log.held, f"{who}: the record is not on disk in {place.name[-12:]}")

    def produce(self, topic: str, key: str = "", payload: Any = None) -> None:
        if self.copy is not None and self.service.sealer.copy_info()["copy"] == "ok":
            has = self.on_disk(self.copy)
            check(has.size >= payload["tree_size"], f"{topic} for {payload['tree_size']} leaves, the copy has {has.size}")
            check(topic != svc.TOPIC_CHECKPOINTS or has.checkpoints > len(self.published) - (payload["tree_size"] in self.published),
                  f"a checkpoint is published that the copy does not count ({has.checkpoints})")
        if topic == svc.TOPIC_RECEIPTS:
            for x in payload["leaves"]:
                h = sealing.leaf_hash(sealing.doc_leaf_input("t1", x["doc_type"], x["id"], x["sha256"]))
                check(self.receipts.setdefault(h, x["leaf_index"]) == x["leaf_index"], f"{x['id']}: one leaf, two indexes")
        elif topic == svc.TOPIC_CHECKPOINTS:
            check(self.published.setdefault(payload["tree_size"], payload["root_hash"]) == payload["root_hash"],
                  "two roots for one size")

    def start(self, fast: bool = True) -> None:
        self.fatal: list[str] = []
        self.service = svc.SealerService(
            sl.Sealer(self.root, KEYS, allow_test_signer=True, defer_verify=fast, copy=self.copy, copy_threaded=False), self,
            clock=lambda: self.now, on_fatal=self.fatal.append)
        self.service.verify_all()
        self.service.sealer.copy_wait(["t1"])    # the verify can reopen a log, which writes a record; the thread copies it

    @property
    def log(self) -> log_store.TenantLog:
        return self.service.sealer.tenant("t1")

    def send(self, *msgs: dict) -> list[Exception | None]:
        for m in msgs:
            self.sent[f"{m['doc_id']}/{m['doc_sha256']}"] = m
        acks = self.service.handle_batch(list(msgs))
        if acks == [None] * len(acks):
            self.in_both("after a batch")
        return acks

    def catch_up(self, *indexes: int) -> list[Exception | None]:
        acks = svc.CatchupHandler(self.service).handle_batch([{**self.older[i], "leaf_index": i} for i in indexes])
        if acks == [None] * len(acks):
            self.in_both("after a catch-up")
        return acks

    def tick(self) -> dict:
        self.now += 61_000
        return self.service.tick()

    def promises_kept(self, who: str, disk: FaultDisk) -> None:
        """After a start: everything promised is there. Then everything is
        delivered again and sealed, the power goes (so what the start read from
        the page cache must be on disk by now), and a start in full finds it all."""
        if not check(not self.fatal, f"{who}: {self.fatal}"):
            return
        self.check_log(who)
        acks = self.service.handle_batch(list(self.sent.values()))
        check(acks == [None] * len(acks), f"{who}: a redelivery is acked ({[a for a in acks if a][:1]})")
        self.tick()
        leaves = self.log.log.leaf_hashes(0, self.log.size)
        check(len(set(leaves)) == len(leaves) and {sealing.leaf_hash(leaf_of(m)) for m in self.sent.values()} <= set(leaves),
              f"{who}: each leaf once")
        check(not self.fatal and self.published.get(self.log.size) == self.log.log.root().hex(),
              f"{who}: and a checkpoint covers them ({self.fatal})")
        disk.power_cut()
        try:
            self.start(fast=False)
        except Exception as exc:  # noqa: BLE001 -- a failure of the test
            check(False, f"{who}: a start in full after it: {exc!r}")
            return
        check(self.log.tail_cut_leaves == 0, f"{who}: no leaf is set aside by it ({self.log.repairs})")
        self.check_log(who)
        self.service.sealer.close()

    def check_log(self, who: str) -> None:
        log = self.log
        leaves = log.log.leaf_hashes(0, log.size)
        gone = [i for h, i in self.receipts.items() if leaves[i:i + 1] != [h]]
        check(not gone, f"{who}: acked leaves {gone} are gone ({log.size}, {log.repairs})")
        lines = [ln for ln in (log.dir / st.INPUTS).read_bytes().splitlines(True)[1:]]
        check(len(lines) == log.size - (log.index.N or 0), f"{who}: every leaf has its input ({len(lines)}, {log.size})")
        have = {c["tree_size"]: c["root_hash"] for c in log.checkpoints}
        check(self.published.items() <= have.items(), f"{who}: published checkpoints are gone")


def crashed(w: World, step: Callable[[World], Any]) -> str:
    """Run a step until the fault layer stops it."""
    try:
        step(w)
    except Stop:
        return "stopped"
    except (OSError, log_store.LogIntegrityError) as exc:
        return repr(exc)
    return "done"


def set_up(w: World) -> None:
    """A new store, and the copy that the command makes for it."""
    if w.copy is not None:
        w.root.mkdir(exist_ok=True)
        w.copy.mkdir(exist_ok=True)
        run_command(copy_command.set_up, w)


def run_command(command: Callable[..., int], w: World, code: int = 0) -> str:
    """`--copy set-up` or `--copy stop` with `--yes`; what it printed."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        got = command(w.root, w.copy, KEYS, yes=True)
    check(got == code, f"{command.__name__}: {got}: {out.getvalue()}")
    return out.getvalue()


# --- the stores the steps begin with ----------------------------------------------------------------

def new_store(w: World) -> None:
    w.start()


def in_use(w: World) -> None:
    """Two checkpoints, three waiting leaves."""
    w.start()
    w.send(msg("a"), msg("b"), msg("c"))
    w.tick()
    w.send(msg("a", 2), msg("d"))
    w.tick()
    w.send(msg("e"), msg("b", 2))


def no_checkpoint(w: World) -> None:
    w.start()
    w.send(msg("a"), msg("b"), msg("c"))


def older_leaves(w: World) -> None:
    """Five leaves from before the index and before the records, then two in use."""
    w.start()
    w.older = [msg(f"o{i}") for i in range(5)]
    w.send(*w.older)
    (w.log.dir / st.INPUTS).unlink()
    if w.copy is not None:                       # as in an upgrade: accepted first, then `--copy set-up`
        w.service.sealer.close()
        for f in [*w.copy.rglob("*.*"), w.root / tail_copy.MARK]:
            f.unlink()
    accept(w.root, KEYS)
    set_up(w)
    w.start()
    w.send(msg("a"), msg("b"))


def caught_up(w: World) -> None:
    older_leaves(w)
    w.tick()
    w.catch_up(4, 3)


def leaf_batch(w: World) -> None:
    w.send(msg("x"), msg("y"), msg("a", 3))


def catch_up(w: World) -> None:
    n = w.log.index.frontier or 0
    acks = w.catch_up(n - 1, n - 2)
    if acks == [None, None] and not w.fatal:
        w.caught = n - 2                         # type: ignore[attr-defined]


def tick(w: World) -> None:
    w.tick()


def first_message(w: World) -> None:
    w.send(msg("a"), msg("b"))


def reopen(w: World) -> None:
    """An unfinished batch in the files, then the reopen and the redelivery."""
    w.service.sealer.append("t1", [leaf_of(msg("x")), leaf_of(msg("y"))], w.now)
    w.log._poisoned = "test"
    w.send(msg("x"), msg("y"))
    w.send(msg("x"), msg("y"))


def restart(w: World) -> None:
    w.service.sealer.close()
    w.start()


def restart_full(w: World) -> None:
    w.service.sealer.close()
    w.start(fast=False)


# What a crash leaves for the next start: a step, and the words of the call it stops at.
def left_by(base: Callable[[World], None], step: Callable[[World], None], call: str) -> Callable[[World, FaultDisk], None]:
    def build(w: World, disk: FaultDisk) -> None:
        base(w)
        probe = probe_calls(w, disk, step, base)
        at = max(i for i, c in enumerate(probe, 1) if c == call)
        disk.arm(stop_at=at)
        assert crashed(w, step) == "stopped"
        disk.kill()
    return build


def probe_calls(w: World, disk: FaultDisk, step: Callable[[World], None], base: Callable[[World], None]) -> list[str]:
    """The calls of a step, from a run on a second store."""
    other = World(w.root.with_name(w.root.name + "-probe"), disk=w.disk)
    set_up(other)
    base(other)
    disk.arm()
    step(other)
    calls = disk.calls
    other.service.sealer.close()
    disk.arm()
    return calls


STEPS: list[tuple[str, Callable[[World], None], Callable[[World], None], str]] = [
    ("creation", new_store, first_message, ""),
    ("batch", in_use, leaf_batch, ""),
    ("catch-up, first lines", older_leaves, catch_up, ""),
    ("catch-up", caught_up, catch_up, ""),
    ("first checkpoint", no_checkpoint, tick, ""),
    ("checkpoint", in_use, tick, ""),
    ("reopen", in_use, reopen, ""),
    ("start", in_use, restart, ""),
    ("start in full after half a batch", in_use, restart_full, "batch"),
    ("start after half a batch", in_use, restart, "batch"),
    ("start after an uncounted checkpoint", in_use, restart, "line"),
    ("start after half a catch-up", caught_up, restart, "catch-up"),
]
LEFT = {"batch": (leaf_batch, f"fsync {log_store.LEAVES}"), "line": (tick, "write tail.sig"),
        "catch-up": (catch_up, f"fsync {st.CATCHUP}")}
MODES: list[tuple[str, bool, tuple[str, str] | None]] = [
    ("power cut", False, ("lost", "lost")), ("killed", False, None), ("killed in half a write", True, None),
    ("power cut, half on disk", True, ("lost", "half")), ("power cut, zeros", False, ("kept", "zeros"))]


def modes_for(at: int, call: str, every: bool) -> list[tuple[str, bool, tuple[str, str] | None]]:
    """What to do at a call. With `--every` all of it, without it what can matter
    there: a write is torn; before an fsync the data is in the page cache only,
    which a kill keeps for the next start and a power cut loses."""
    power, killed, killed_half, power_half, zeros = MODES
    if every:
        return [m for m in MODES if m is not killed_half or call.startswith("write")]
    if call.startswith("write"):
        return [power_half, killed_half]
    if call.startswith("fsync ") and call != "fsync the directory":
        return [power, killed] + [zeros] * (at % 2)
    return [power]


def prepare(tmp: Path, name: str, base: Callable[[World], None], left: str, copied: bool = False) -> Callable[..., World]:
    """Build the store once, with `copied` also its second copy; the result copies
    it for each case, with what the outside was promised."""
    origin = tmp / f"{name.replace(' ', '-').replace(',', '')}-origin"
    with FaultDisk() as disk:
        w0 = World(origin, disk=disk if copied else None)
        set_up(w0)
        if left:
            left_by(base, *LEFT[left])(w0, disk)
        else:
            base(w0)
        w0.service.sealer.close()
    files = {os.path.relpath(p, origin): data for p, data in snapshot(origin).items()}
    n = [0]

    def case(disk: FaultDisk | None = None) -> World:
        n[0] += 1
        root = origin.with_name(f"{origin.name}-{n[0]}")
        shutil.copytree(origin, root)
        if disk is not None:
            shutil.copytree(copy_of(origin), copy_of(root))
        w = World(root, w0.sent, disk)
        w.now, w.receipts, w.published, w.older = w0.now, dict(w0.receipts), dict(w0.published), w0.older
        w.files = files
        return w
    return case


def nothing_lost(w: World, who: str) -> None:
    """What a stopped start has cut from a file is in a copy beside it."""
    for name, data in w.files.items():
        path = w.root / name
        size = path.stat().st_size
        if size < len(data) and path.name != log_store.NODES:
            check(data[size:] in [p.read_bytes() for p in path.parent.glob(f"{path.name}.torn-*")],
                  f"{who}: {path.name} was cut by {len(data) - size} bytes, and no copy holds them")


def run_case(case: Callable[[], World], started: bool, step: Callable[[World], None], who: str,
             stop_at: int, half: bool, cut: tuple[str, str] | None, second: int | None = None) -> tuple[bool, list[str]]:
    """One crash. (whether the step got as far as `stop_at`, the calls)"""
    w = case()                                   # copied before the layer: all of it is on disk
    with FaultDisk() as disk:
        if started:
            w.start()
        disk.arm(stop_at=stop_at or None, half=half)
        how = crashed(w, step)
        calls = disk.calls
        if stop_at and how != "stopped":
            disk.kill()
            shutil.rmtree(w.root)
            return False, calls
        if not stop_at:
            check(how == "done", f"{who}: without a crash: {how}")
        disk.power_cut(*cut) if cut else disk.kill()
        if not started:
            nothing_lost(w, who)
        if second is not None:                   # the start after it is stopped too, and the power goes
            disk.arm(stop_at=second)
            how = crashed(w, World.start)
            disk.power_cut()
            if how != "stopped":
                check(how == "done", f"{who}: the start: {how}")
        how = crashed(w, World.start)
        if check(how == "done", f"{who}: the next start: {how}"):
            w.promises_kept(who, disk)
        disk.kill()
        shutil.rmtree(w.root)
    return True, calls


def test_steps(tmp: Path, every: bool) -> None:
    n = Counter[str]()
    for name, base, step, left in STEPS:
        case = prepare(tmp, name, base, left)
        started = step not in (restart, restart_full)
        do = step if started else (lambda w, fast=step is restart: w.start(fast))
        _, calls = run_case(case, started, do, name, 0, False, None)
        run_case(case, started, do, f"{name}, a power cut after it", 0, False, ("lost", "lost"))
        n[name] += 1
        for at, call in enumerate(calls, 1):
            for mode, half, cut in modes_for(at, call, every):
                reached, _ = run_case(case, started, do, f"{name}, {mode} at call {at} ({call})", at, half, cut)
                check(reached, f"{name}: call {at} ({call}) is reached")
                n[name] += 1
    # a start stopped at each call, after a crash that left something to repair, then a power cut
    for name, base, _, left in STEPS[-4:]:
        case = prepare(tmp, f"twice {name}", base, left)
        for second in range(1, 40, 1 if every else 2):
            w = case()
            with FaultDisk() as disk:
                disk.arm(stop_at=second)
                if crashed(w, World.start) != "stopped":
                    disk.kill()
                    break
                disk.kill()
                disk.arm(stop_at=second + 1)     # the page cache stays, the next start gets one call further
                crashed(w, World.start)
                disk.power_cut()
                who = f"{name}, stopped at call {second} and again one later, then a power cut"
                how = crashed(w, World.start)
                if check(how == "done", f"{who}: {how}"):
                    w.promises_kept(who, disk)
            n["starts stopped twice"] += 1
    print(f"  crashes: {sum(n.values())} ({', '.join(f'{k} {v}' for k, v in n.items())})")


def one_error(at: int, call: str) -> tuple[int | None, ...]:
    """What follows an error at a call: nothing (None), the end of the process (0),
    or a second error this many calls later. After a failed fsync of a record
    the next start finds in the page cache what is not on disk."""
    if call == "fsync tail.sig":
        return (0,)
    return (None,) if call.startswith("write") else ((2, None, 1, 4)[at % 4],)


def test_errors(tmp: Path, every: bool) -> None:
    """An error at each call; then the service goes on as in operation (the
    message comes again, the reopen is retried), or is killed. Then a power cut."""
    n = 0
    halted = Counter[str]()
    for name, base, step, left in STEPS[:8]:
        case = prepare(tmp, f"error {name}", base, left)
        started = step is not restart
        do = step if started else World.start
        _, calls = run_case(case, started, do, name, 0, False, None)
        for at in range(1, len(calls) + 1):
            for more in (None, 0, 1, 2, 4, 7) if every else one_error(at, calls[at - 1]):
                who = f"{name}, an error at call {at} ({calls[at - 1]})" + (
                    "" if more is None else f" and {more} later" if more else ", killed after it")
                w = case()
                with FaultDisk() as disk:
                    if started:
                        w.start()
                    disk.arm(fail_at={at} | ({at + more} if more else set()), stop_at=at + 1 if more == 0 else None)
                    how = crashed(w, do)
                    if how == "stopped":
                        disk.kill()              # the next start reads from the page cache what is not on disk
                        w.start()
                    disk.arm()
                    if not started and how != "done":
                        check("OSError" in how, f"{who}: a start says it is an I/O error ({how})")
                        w.start()
                    halt = w.root / log_store.tenant_dir(w.root, "t1").name / log_store.HALT
                    if halt.exists():            # the only halt: a cut-back that failed too
                        check("cutting" in halt.read_text(), f"{who}: {halt.read_text()}")
                        halted[name] += 1
                        continue
                    check(not w.fatal, f"{who}: no verdict ({w.fatal})")
                    crashed(w, do) if started else None
                    disk.power_cut()
                    how = crashed(w, World.start)
                    if check(how == "done", f"{who}, a power cut, the next start: {how}"):
                        w.promises_kept(who, disk)
                    disk.kill()
                    shutil.rmtree(w.root)
                n += 1
    # The fsync of a record fails although the record gets to disk: it says more than the last ack. Then a stop at each
    # call of the reopen, which must not cut the files before a newer record says less.
    for name, base, step in (("batch", in_use, leaf_batch), ("catch-up", caught_up, catch_up), ("checkpoint", in_use, tick)):
        case = prepare(tmp, f"kept {name}", base, "")
        _, calls = run_case(case, True, step, name, 0, False, None)
        at = max(i for i, call in enumerate(calls, 1) if call == "fsync tail.sig")
        for later in range(1, 40):
            who = f"{name}, the record on disk although its fsync failed, stopped {later} call(s) later, a power cut"
            w = case()
            with FaultDisk() as disk:
                w.start()
                disk.arm(fail_at={at}, stop_at=at + later, keep_failed=True)
                how = crashed(w, step)
                if how != "stopped":
                    how = crashed(w, step)       # the reopen may come with the next message
                disk.power_cut(names="lost", data="kept")
                if check(crashed(w, World.start) == "done", f"{who}: the next start opens"):
                    w.promises_kept(who, disk)
                disk.kill()
            shutil.rmtree(w.root)
            n += 1
            if how != "stopped":
                break
    # The fsync of a checkpoint line fails and the process ends: the line is in the page cache only. The next start is
    # stopped at each call, then the power goes: the line must be on disk before a record counts it.
    case = prepare(tmp, "lost line", in_use, "")
    _, calls = run_case(case, True, tick, "checkpoint", 0, False, None)
    at = calls.index(f"fsync {st.CHECKPOINTS}") + 1
    for later in range(1, 40):
        who = f"a checkpoint line in the page cache only, the start stopped at call {later}, a power cut"
        w = case()
        with FaultDisk() as disk:
            w.start()
            disk.arm(fail_at={at}, stop_at=at + 1)
            crashed(w, tick)
            disk.kill()
            disk.arm(stop_at=later)
            how = crashed(w, World.start)
            disk.power_cut()
            if check(crashed(w, World.start) == "done", f"{who}: the next start opens"):
                w.promises_kept(who, disk)
            disk.kill()
        shutil.rmtree(w.root)
        n += 1
        if how != "stopped":
            break
    print(f"  errors: {n} (and {sum(halted.values())} halts after a cut-back that failed too)")


def test_random(tmp: Path, runs: int) -> None:
    rng = random.Random(20261223)
    starts = steps = 0
    for run in range(runs):
        trace: list[str] = []
        with FaultDisk() as disk:
            w = World(tmp / f"run-{run}")
            (older_leaves if run % 3 == 0 else new_store)(w)
            doc = 0
            try:
                for _ in range(12):
                    what = rng.choice(["batch", "batch", "batch", "catch-up", "tick", "tick", "poison", "restart"])
                    disk.arm(stop_at=rng.randrange(1, 22) if rng.random() < 0.3 else None, half=rng.random() < 0.5,
                             fail_at={rng.randrange(1, 16) for _ in range(rng.choice([0, 0, 1, 2]))},
                             keep_failed=rng.random() < 0.4)
                    trace.append(f"{what} stop={disk.stop_at} fail={sorted(disk.fail_at)}")
                    steps += 1
                    new = [msg(f"r{run}-{doc + i}") if rng.random() < 0.7 else msg(f"d{rng.randrange(6)}", 100 * run + doc + i)
                           for i in range(rng.randrange(1, 5))]
                    doc += len(new)

                    def step(w: World, what: str = what, new: list[dict] = new, fast: bool = rng.random() < 0.7) -> None:
                        if what == "batch":
                            w.send(*new)
                        elif what == "tick":
                            w.tick()
                        elif what == "poison" and w.service.sealer.open_log("t1"):
                            w.log._poisoned = "test"
                            w.send(*new)
                        elif what == "catch-up" and w.older and w.service.sealer.open_log("t1") and w.log.index.frontier:
                            w.catch_up(w.log.index.frontier - 1)
                        elif what == "restart":
                            w.service.sealer.close()
                            w.start(fast)
                    how = crashed(w, step)
                    disk.fail_at = set()
                    if (log_store.tenant_dir(w.root, "t1") / log_store.HALT).exists():
                        reason = (log_store.tenant_dir(w.root, "t1") / log_store.HALT).read_text()
                        check(not reason or "cutting" in reason, f"run {run} {trace}: {reason}")     # empty: stopped before the write
                        break
                    if w.fatal:                  # an I/O error in a checkpoint's reads stops the service, or HALT failed
                        disk.kill()
                    if how != "done" or w.fatal or rng.random() < 0.15:
                        if rng.random() < 0.6:
                            cut = rng.choice([("lost", "lost"), ("lost", "half"), ("kept", "zeros"), ("kept", "half")])
                            trace.append(f"power cut {cut}")
                            disk.power_cut(*cut)
                        else:
                            trace.append("killed")
                            disk.kill()
                        how = crashed(w, World.start)
                        starts += 1
                        if not check(how == "done" and not w.fatal, f"run {run} {trace}: {how} {w.fatal}"):
                            break
                        w.check_log(f"run {run} {trace}")
                else:
                    disk.kill()
                    how = crashed(w, World.start)
                    starts += 1
                    if check(how == "done", f"run {run} {trace}: {how}"):
                        w.promises_kept(f"run {run} {trace}", disk)
            finally:
                disk.kill()
        shutil.rmtree(w.root)
    print(f"  random: {runs} runs, {steps} steps, {starts} starts")


def test_the_layer(tmp: Path) -> None:
    """A write past the layer is noticed: here one from inside `log_store`."""
    try:
        with FaultDisk():
            exec("Path(p).write_bytes(b'')", vars(log_store), {"p": tmp / "past"})      # noqa: S102 -- the test's own text
        check(False, "a write past the fault layer fails the test")
    except AssertionError as exc:
        check("log_store.<module>: open" in str(exc), f"a write past the fault layer is named ({exc})")


def main() -> int:
    part = sys.argv[sys.argv.index("--part") + 1] if "--part" in sys.argv else ""
    runs = int(sys.argv[sys.argv.index("--runs") + 1]) if "--runs" in sys.argv else RUNS
    Logger.error = Logger.warn = Logger.info = lambda *a, **kw: None     # type: ignore[method-assign,assignment]
    every = "--every" in sys.argv
    with temp_store() as tmp:
        test_the_layer(Path(tmp))
        for name, test in (("steps", lambda p: test_steps(p, every)), ("errors", lambda p: test_errors(p, every)),
                           ("random", lambda p: test_random(p, runs))):
            if part and part != ("errors" if name == "random" else name):
                continue
            t = time.perf_counter()
            (Path(tmp) / name).mkdir()
            test(Path(tmp) / name)
            print(f"  {name}: {time.perf_counter() - t:.1f} s")
    if FAILS:
        print(f"[FAIL] ws10 signed tail, crashes: {len(FAILS)} check(s) failed")
        return 1
    print("[OK] ws10 signed tail, crashes: stopped or failed at every write, fsync, rename and directory fsync of a "
          "batch, a catch-up, a checkpoint, a reopen, a start and a creation, with the page cache kept or lost: the next "
          "start opens, every acked leaf and every published checkpoint is there, a redelivery gives each leaf once")
    return 0


if __name__ == "__main__":
    sys.exit(main())
