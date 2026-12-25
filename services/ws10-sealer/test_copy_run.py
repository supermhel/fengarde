"""WS-10 with a second copy of the tail records, while it runs and when it
crashes (ADR-013 Amendment 4, A2 and A8).

  1. Killed, or an error, at every call of a batch, a catch-up, a checkpoint, a
     first message, a reopen and a start, in both places; then the page cache
     stays, or the power goes, also with one drive ahead of the other. Nothing is
     promised before the copy has it on disk (checked at each receipt, ack and
     checkpoint message), no honest case gets a verdict, and the next start
     opens and holds everything promised.
  2. The copy fails while WS-10 runs: full, read-only, I/O errors, unmounted,
     exchanged for an older one. Sealing goes on, `behind` shows, and after the
     repair both places hold the same record. A file that holds something else is
     left alone and keeps only its own tenant behind.
  3. With the real thread: a copy that hangs costs one wait of 2 s, not one for
     each batch or tenant, and nothing else waits for it. One that is slow costs a
     batch 2 s, however many tenants it has, and that shows.
  4. `seq` starts again below, at and above that of the copy.
  5. Random runs against a model that knows only what each place was given: a start
     opens exactly the stores that hold all that the copy names, and a refused one
     changes nothing.
  6. A known limit, pinned: what was acknowledged while the copy was behind has no
     second copy.

`--part crashes|failures|random` runs 1, or 2 to 4 and 6, or 5. The gate runs the
first two, with a thinned 1: one way to stop at every call to the copy, and at every
second one to the store. `.github/workflows/nightly-sealer.yml` runs 1 with
`--every`, which tries every way at every call, and 5 with more `--runs N` and
another `--seed N` each night (`today`: the date in UTC, which it prints).

Run: python services/ws10-sealer/test_copy_run.py [--part crashes|failures|random] [--every] [--runs N] [--seed N|today]
"""
from __future__ import annotations

import io
import random
import shutil
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared.log import Logger  # noqa: E402

from shared import tail_record  # noqa: E402

import accept_unsigned  # noqa: E402
import log_store  # noqa: E402
import sealer as sl  # noqa: E402
import service as svc  # noqa: E402
import tail_copy  # noqa: E402
import tail_file  # noqa: E402
import test_tail_crash as crash  # noqa: E402
from fault_disk import FaultDisk, close_logs, every_log, make_link, snapshot, temp_store  # noqa: E402
from test_tail_crash import FAILS, KEYS, T0, World, check, copy_of, crashed, msg, prepare  # noqa: E402

RUNS = 60
TAIL = tail_file.TAIL
MARK = tail_copy.MARK


class Clock:
    """The writer's clock, moved by the test."""

    def __init__(self) -> None:
        self.t = 1000.0

    def monotonic(self) -> float:
        return self.t


@contextmanager
def clock() -> Iterator[Clock]:
    c = Clock()
    with mock.patch.object(tail_copy, "time", c):
        yield c


def raw_of(place: Path, tenant: str = "t1") -> bytes | None:
    """The newest record that a place holds."""
    path = log_store.tenant_dir(place, tenant) / TAIL
    rec = crash.newest_of(path.read_bytes()) if path.exists() else None
    return rec and repr((rec.seq, rec.held)).encode()


def same(w: World, who: str, *tenants: str) -> None:
    assert w.copy is not None
    for t in tenants or ("t1",):
        check(raw_of(w.root, t) == raw_of(w.copy, t) is not None, f"{who}: both places hold the newest record of {t}")


# --- 1. crashes -------------------------------------------------------------------------------------

STEPS = [s for s in crash.STEPS if s[0] not in ("catch-up, first lines", "start in full after half a batch")]
CUTS: dict[str, tuple[tuple[str, str], tuple[str, str]] | None] = {
    "killed": None, "power cut": (("lost", "lost"), ("lost", "lost")),
    "power cut, the copy's drive kept everything": (("lost", "lost"), ("kept", "kept")),
    "power cut, the store's drive kept everything": (("kept", "kept"), ("lost", "lost")),
    "power cut, half on disk": (("lost", "half"), ("lost", "half")),
    "power cut, zeros": (("kept", "zeros"), ("kept", "zeros"))}


def cuts_for(at: int, call: str, in_copy: bool, every: bool, turn: int = 0) -> list[tuple[str, bool]]:
    """What to do at a call: (how it ends, whether half of the write was done). `turn`
    is the number of the step, so that the same call of another step gets another."""
    if every:
        return [(c, half) for c in CUTS for half in ((False, True) if call.startswith("write") else (False,))]
    if not in_copy:                              # `test_tail_crash.py` has all of these without a copy
        return [(list(CUTS)[(at // 2 + turn) % len(CUTS)], call.startswith("write"))] if (at + turn) % 2 else []
    if call.startswith("write"):
        ways = [("power cut, half on disk", True), ("killed", True), ("power cut, the copy's drive kept everything", False)]
    elif call.startswith("fsync ") and call != "fsync the directory":
        ways = [("power cut", False), ("killed", False), ("power cut, zeros", False)]
    else:
        ways = [("power cut", False), ("power cut, the store's drive kept everything", False), ("killed", False)]
    return [ways[(at + turn) % len(ways)]]


def after_a_crash(w: World, who: str, disk: FaultDisk) -> None:
    how = crashed(w, World.start)
    if check(how == "done", f"{who}: the next start: {how}"):
        check(w.service.sealer.copy_info()["copy"] == "ok", f"{who}: the copy is up to date ({w.service.sealer.copy_info()})")
        same_records(w, who)
        w.promises_kept(who, disk)


def same_records(w: World, who: str) -> None:
    if w.service.sealer.open_log("t1") is not None:
        same(w, who)


def one_crash(case: Callable[..., World], started: bool, step: Callable[[World], None], who: str, stop_at: int, half: bool,
              cut: str) -> tuple[bool, list[tuple[str, bool]]]:
    """(whether the step got as far as `stop_at`, each call and whether it went to the copy)"""
    disk = FaultDisk()
    w = case(disk)                               # copied before the layer is there: all of it is on disk
    with disk:
        if started:
            w.start()
        assert w.copy is not None
        before = w.on_disk(w.copy)
        disk.arm(stop_at=stop_at or None, half=half)
        how = crashed(w, step)
        calls = [(c, str(w.copy) in p) for c, p in zip(disk.calls, disk.paths)]
        reached = not stop_at or how == "stopped"
        if not stop_at:
            check(how == "done", f"{who}: without a crash: {how}")
        if reached:
            two = CUTS[cut]
            disk.kill() if two is None else disk.power_cut(*two[0], other=(w.copy, *two[1]))
            now = w.on_disk(w.copy)              # no crash costs the copy what it had: a new record goes into the other slot
            check(now.size >= before.size and now.checkpoints >= before.checkpoints, f"{who}: the copy still has {before}: {now}")
            after_a_crash(w, who, disk)
        disk.kill()
    for d in (w.root, copy_of(w.root)):
        shutil.rmtree(d)
    return reached, calls


def test_crashes(tmp: Path, every: bool) -> None:
    n = Counter[str]()
    for turn, (name, base, step, left) in enumerate(STEPS):
        case = prepare(tmp, name, base, left, copied=True)
        started = step is not crash.restart
        do = step if started else World.start
        _, calls = one_crash(case, started, do, name, 0, False, "power cut")
        check(any(c for _, c in calls) or left == "" and name == "start", f"{name}: writes to the copy ({calls})")
        n[name] += 1
        for at, (call, in_copy) in enumerate(calls, 1):
            for cut, half in cuts_for(at, call, in_copy, every, turn):
                where = "the copy" if in_copy else "the store"
                reached, _ = one_crash(case, started, do, f"{name}, {cut} at call {at} ({call}, {where})", at, half, cut)
                check(reached, f"{name}: call {at} ({call}) is reached")
                n[name] += 1
    print(f"  crashes: {sum(n.values())} ({', '.join(f'{k} {v}' for k, v in n.items())})")


def test_store_first(tmp: Path) -> None:
    """The writer gets a record only when it is on disk in the store: with the thread, a
    copy that is ahead of the store would otherwise be possible after a crash. And
    each step waits for the copy before it returns, which is before the acks."""
    submit = tail_copy.CopyWriter.submit
    for name, base, step, left in STEPS:
        disk = FaultDisk()
        w = prepare(tmp, f"order {name}", base, left, copied=True)(disk)
        on_disk: list[bool] = []

        def watched(self: tail_copy.CopyWriter, tenant: str, raw: bytes, w: World = w, disk: FaultDisk = disk,
                    on_disk: list[bool] = on_disk) -> None:
            path = str(log_store.tenant_dir(w.root, tenant) / TAIL)
            inode = disk.seen.get(path)          # None: not written since the layer is there
            on_disk.append(raw in (Path(path).read_bytes() if inode is None else inode.disk)
                           and disk.entries.get(path) is inode)
            submit(self, tenant, raw)
        with disk, mock.patch.object(tail_copy.CopyWriter, "submit", watched):
            if step is not crash.restart:
                w.start()
            check(crashed(w, step if step is not crash.restart else World.start) == "done", f"store first: {name}")
            check(all(on_disk) and (on_disk or name == "start" and not left),
                  f"store first: {name}: every record is on disk there before the copy gets it ({on_disk})")
            same_records(w, f"store first: {name}, when the step returns")
            disk.kill()


def test_errors(tmp: Path, every: bool) -> None:
    """An error at each call to the copy: the step goes on, the tenant is behind, and
    five seconds later the copy is up to date. Then a power cut."""
    n = 0
    for name, base, step, left in STEPS:
        case = prepare(tmp, f"error {name}", base, left, copied=True)
        started = step is not crash.restart
        do = step if started else World.start
        _, calls = one_crash(case, started, do, name, 0, False, "killed")
        for at, (call, in_copy) in enumerate(calls, 1):
            if not in_copy:
                continue
            for more in (set(), {at + 1}, {at + 2}) if every else (({at + 1 + at // 2 % 2}, set())[at % 2],):
                who = f"{name}, an error at call {at} ({call}, the copy){' and one more' if more else ''}"
                disk = FaultDisk()
                w = case(disk)
                with disk, clock() as c:
                    if started:
                        w.start()
                    disk.arm(fail_at={at} | more)
                    how = crashed(w, do)
                    if check(how == "done" and not w.fatal, f"{who}: the step goes on ({how}, {w.fatal})"):
                        disk.arm()
                        info = w.service.sealer.copy_info()
                        check(info["copy_errors"] >= 1, f"{who}: counted ({info})")
                        c.t += tail_copy.RETRY_S + 1
                        w.service.sealer.copy_wait(["t1"])
                        check(w.service.sealer.copy_info()["copy"] == "ok", f"{who}: up to date after the retry")
                        same_records(w, who)
                        disk.power_cut()
                        after_a_crash(w, who, disk)
                    disk.kill()
                for d in (w.root, copy_of(w.root)):
                    shutil.rmtree(d)
                n += 1
    print(f"  errors in the copy: {n}")


# --- 2. the copy fails while WS-10 runs -------------------------------------------------------------

class Bus:
    """What went out, in order."""

    def __init__(self) -> None:
        self.out: list[tuple[str, str, int]] = []
        self.at_send: Callable[[], None] = lambda: None

    def produce(self, topic: str, key: str = "", payload: Any = None) -> None:
        self.at_send()
        self.out.append((topic, payload["tenant_id"], payload["tree_size"]))


def of(tenant: str, *docs: str) -> list[dict]:
    return [{**msg(d), "tenant_id": tenant} for d in docs]


def open_service(root: Path, copy: Path | None, threaded: bool = False, fast: bool = True) -> tuple[svc.SealerService, Bus, list]:
    bus, now = Bus(), [T0]
    fatal: list[str] = []
    service = svc.SealerService(
        sl.Sealer(root, KEYS, allow_test_signer=True, defer_verify=fast, copy=copy, copy_threaded=threaded), bus,
        clock=lambda: now[0], on_fatal=fatal.append)
    service.verify_all()
    service.now = now                            # type: ignore[attr-defined]
    return service, bus, fatal


def new_pair(tmp: Path, name: str, *tenants: str) -> tuple[Path, Path]:
    """A store with one batch and a checkpoint of each tenant, and its copy."""
    w = World(tmp / name, disk=FaultDisk())
    assert w.copy is not None
    crash.set_up(w)
    service, _, _ = open_service(w.root, w.copy)
    for t in tenants:
        check(service.handle_batch(of(t, "a", "b")) == [None, None], f"{name}: a batch of {t}")
    service.now[0] += 61_000                     # type: ignore[attr-defined]
    service.tick()
    service.sealer.close()
    return w.root, w.copy


def swap(copy: Path, content: Path) -> None:
    shutil.rmtree(copy)
    shutil.copytree(content, copy)


def test_trouble(tmp: Path) -> None:
    for kind in ("gone", "read-only", "full", "error"):
        for opened in (True, False):             # whether the tenant's file in the copy was open before
            who = f"the copy turns {kind}, its file {'open' if opened else 'not open yet'}"
            root, copy = new_pair(tmp, f"{kind}-{opened}", "t1", "t2")
            with FaultDisk() as disk, clock() as c:
                service, bus, fatal = open_service(root, copy)
                sealer = service.sealer
                check(service.health_info() == {"ingesting": True, "vouching": True, "tenants_halted": 0,
                                                  "tenants_unreadable": 0, "copy": "ok", "copy_behind_tenants": 0},
                      f"{who}: /health before ({service.health_info()})")
                if not opened:
                    for t in ("t1", "t2"):
                        sealer._writer._close_file(sealer._writer._tenants[t])      # type: ignore[union-attr]
                before = snapshot(copy)
                disk.trouble(copy, kind)
                acks = service.handle_batch(of("t1", "c") + of("t2", "c"))
                check(acks == [None, None] and not fatal, f"{who}: sealing goes on ({acks}, {fatal})")
                check([o[:2] for o in bus.out[-2:]] == [(svc.TOPIC_RECEIPTS, "t1"), (svc.TOPIC_RECEIPTS, "t2")],
                      f"{who}: and the receipts go out ({bus.out})")
                service.now[0] += 61_000         # type: ignore[attr-defined]
                service.tick()
                check([o[0] for o in bus.out[-2:]] == [svc.TOPIC_CHECKPOINTS] * 2, f"{who}: and the checkpoints ({bus.out})")
                check(service.handle_batch(of("t3", "a")) == [None], f"{who}: a new tenant is sealed too")
                info = sealer.copy_info()
                check((info["copy"], info["copy_behind_tenants"], service.health(60.0)) == ("behind", 3, None),
                      f"{who}: three tenants behind, and /health stays 200 ({info}, {service.health(60.0)})")
                m = service.metrics()
                check(m["copy_errors"] >= 3 and m["copy_repairs"] == 0 and "copy" not in m, f"{who}: /metrics ({m})")
                check(not disk.into_the_mount_point, f"{who}: nothing is written where nothing is mounted "
                                                     f"({disk.into_the_mount_point})")
                c.t += 100
                sealer.copy_wait([])             # tried again, in vain
                check(sealer.copy_info()["copy_behind_s"] == 100.0, f"{who}: for how long ({sealer.copy_info()})")
                disk.trouble(None)
                if kind != "gone":               # there the file that was open went on, unseen
                    check(all(snapshot(copy).get(p) == d for p, d in before.items() if TAIL not in p or not opened),
                          f"{who}: the copy is unchanged")
                sealer.copy_wait(["t1", "t2", "t3"])
                check(sealer.copy_info()["copy"] == "behind", f"{who}: not before five seconds are over")
                c.t += tail_copy.RETRY_S
                sealer.copy_wait([])
                info = sealer.copy_info()
                check((info["copy"], info["copy_behind_tenants"], info["copy_repairs"], info["copy_behind_s"]) == ("ok", 0, 3, 0.0),
                      f"{who}: up to date again ({info})")
                for t in ("t1", "t2", "t3"):
                    check(raw_of(root, t) == raw_of(copy, t) is not None, f"{who}: both places hold the same record of {t}")
                sealer.close()
                check(isinstance(open_again(root, copy, who), svc.SealerService), f"{who}: the next start opens")


def open_again(root: Path, copy: Path | None, who: str) -> Any:
    try:
        service, _, _ = open_service(root, copy)
        every_log(service.sealer)
    except Exception as exc:  # noqa: BLE001 -- the caller looks at it
        return exc
    service.sealer.close()
    return service


def test_exchanged(tmp: Path) -> None:
    """Another directory comes back in place of the copy, after an error closed the
    files: an earlier state of it, one of another history (as the newest record of a
    file, or only as the older one), one without a mark."""
    root, copy = new_pair(tmp, "exchange", "t1", "t2")
    older = Path(shutil.copytree(copy, tmp / "older"))
    other_root, other = new_pair(tmp, "exchange-other", "t2")       # t2 with another history
    service, _, _ = open_service(other_root, other)
    service.handle_batch(of("t2", "z", "y", "x"))
    service.sealer.close()
    newer = tmp / "newer"
    for what in ("an older one", "another history of one tenant", "another history in the older slot", "an unmounted one",
                 "a newer one"):
        case = tmp / what.replace(" ", "-")
        r, cp = Path(shutil.copytree(root, case / "store")), Path(shutil.copytree(copy, case / "copy"))
        errors: list[tuple[str, dict]] = []
        with FaultDisk() as disk, clock() as c, mock.patch.object(
                Logger, "error", lambda self, text, **kw: errors.append((text, kw))):
            service, _, fatal = open_service(r, cp)
            service.handle_batch(of("t1", "c") + of("t2", "c"))
            service.handle_batch(of("t2", "c2"))
            disk.trouble(cp, "error")
            service.handle_batch(of("t1", "d") + of("t2", "d"))
            disk.trouble(None)
            if what == "an unmounted one":
                shutil.rmtree(cp)
                cp.mkdir()
            elif what == "a newer one":          # another WS-10 went on from the same state, and shared the copy
                shutil.copytree(r, newer / "store")
                shutil.copytree(older, newer / "copy")
                s2, _, _ = open_service(newer / "store", newer / "copy")
                s2.handle_batch(of("t2", "e", "f"))
                s2.sealer.close()
                swap(cp, newer / "copy")
            else:
                in_slot = what.endswith("older slot")
                if not in_slot:
                    swap(cp, older)
                if what != "an older one":
                    name = log_store.tenant_dir(cp, "t2").name
                    theirs = (other / name / TAIL).read_bytes()
                    if in_slot:                  # the honest newest record, and beside it an older one that is not
                        ours, size = (cp / name / TAIL).read_bytes(), tail_record.SLOT_SIZE
                        new, old = (max((x[i:i + size] for i in (0, size)), key=lambda x: getattr(crash.newest_of(x), "seq", 0))
                                    for x in (ours, theirs))
                        seqs = [rec.seq for x in (old, new) if (rec := crash.newest_of(x))]
                        check(seqs == sorted(set(seqs)) and len(seqs) == 2, f"exchanged: theirs is the older record ({seqs})")
                        theirs = new + old
                    (cp / name / TAIL).write_bytes(theirs)
            left = snapshot(cp)
            c.t += tail_copy.RETRY_S
            service.sealer.copy_wait([])
            info = service.sealer.copy_info()
            now = snapshot(cp)
            if what == "an older one":
                check(info["copy"] == "ok", f"exchanged for {what}: brought up to date ({info})")
                same_two(r, cp, what, "t1", "t2")
            elif what == "an unmounted one":
                check(info["copy_behind_tenants"] == 2 and not now, f"exchanged for {what}: both behind, nothing written ({info})")
            else:
                check(info["copy_behind_tenants"] == 1, f"exchanged for {what}: only that tenant is behind ({info})")
                same_two(r, cp, what, "t1")
                t2 = str(log_store.tenant_dir(cp, "t2"))
                check({p: d for p, d in now.items() if t2 in p} == {p: d for p, d in left.items() if t2 in p},
                      f"exchanged for {what}: that tenant's file is left alone")
                alone = [kw for text, kw in errors if "left alone" in text]
                for _ in range(3):               # said once, not every five seconds
                    c.t += tail_copy.RETRY_S
                    service.sealer.copy_wait([])
                check([kw["tenant"] for kw in alone] == ["t2"], f"exchanged for {what}: and the log says so ({errors})")
                check(len([1 for text, _ in errors if "left alone" in text]) == 1, f"exchanged for {what}: once")
                check(service.handle_batch(of("t1", "e") + of("t2", "e")) == [None, None] and not fatal,
                      f"exchanged for {what}: sealing goes on")
            service.sealer.close()
        got = open_again(r, cp, what)
        if what == "an older one" or what.endswith("older slot"):       # at a start the newest record decides
            check(isinstance(got, svc.SealerService), f"exchanged for {what}: the next start opens ({got})")
        elif what == "an unmounted one":
            check(isinstance(got, tail_copy.CopyNotAvailable), f"exchanged for {what}: the next start is refused ({got})")
        else:
            check(isinstance(got, log_store.CopyMismatch) and "'t2'" in str(got) and "'t1'" not in str(got),
                  f"exchanged for {what}: the next start says what is wrong ({got})")


def test_unmounted_between(tmp: Path) -> None:
    """The copy is unmounted after its mark was checked and before a new tenant's file is
    there: the file goes into the empty mount point, and that must not count. (Here only
    the mark goes: Windows moves no directory with an open file.)"""
    root, copy = new_pair(tmp, "between", "t1")
    real = tail_copy.check_mark
    with clock() as c:
        service, _, fatal = open_service(root, copy)
        checks: list[Path] = []

        def checked(place: Path) -> None:
            real(place)
            checks.append(place)
            if len(checks) == 2:                 # the last look before the tenant's directory is made
                (copy / MARK).unlink()
        with mock.patch.object(tail_copy, "check_mark", checked):
            check(service.handle_batch(of("t2", "a")) == [None], "unmounted in between: sealing goes on")
        check(len(checks) == 2 and raw_of(copy, "t2") is not None, "unmounted in between: the record went into the mount point")
        info = service.sealer.copy_info()
        check(info["copy"] == "behind" and info["copy_behind_tenants"] == 1, f"unmounted in between: that does not count ({info})")
        shutil.rmtree(log_store.tenant_dir(copy, "t2"))
        (copy / MARK).write_bytes(tail_copy.MARK_LINE)
        c.t += tail_copy.RETRY_S
        service.sealer.copy_wait([])
        check(service.sealer.copy_info()["copy"] == "ok" and not fatal, "unmounted in between: up to date once it is back")
        same_two(root, copy, "unmounted in between", "t1", "t2")
        service.sealer.close()


def test_link(tmp: Path) -> None:
    """A tenant's directory in the copy becomes a link into the store while WS-10 runs, for a
    tenant whose file has to be opened again and for a new one: not written through."""
    root, copy = new_pair(tmp, "link", "t1", "t2")
    with FaultDisk() as disk, clock() as c:
        service, _, fatal = open_service(root, copy)
        disk.trouble(copy, "error")
        service.handle_batch(of("t1", "c"))
        disk.trouble(None)
        d = log_store.tenant_dir(copy, "t1")
        d.rename(tmp / "away")
        for t in ("t1", "t3"):
            make_link(log_store.tenant_dir(copy, t), log_store.tenant_dir(root, "t1"))
        c.t += tail_copy.RETRY_S
        acks = service.handle_batch(of("t1", "d") + of("t2", "d") + of("t3", "d"))
        check(acks == [None] * 3 and not fatal, f"a link: sealing goes on ({acks})")
        info = service.sealer.copy_info()
        check(info["copy_behind_tenants"] == 2, f"a link: only the tenants that have one are behind ({info})")
        same_two(root, copy, "a link", "t2")
        for t in ("t1", "t3"):
            log_store.tenant_dir(copy, t).rename(tmp / f"no-link-{t}")
        (tmp / "away").rename(d)
        c.t += tail_copy.RETRY_S
        service.sealer.copy_wait([])
        check(service.sealer.copy_info()["copy"] == "ok", f"a link: up to date once it is gone ({service.sealer.copy_info()})")
        same_two(root, copy, "a link that is gone", "t1", "t2", "t3")
        service.sealer.close()


def same_two(root: Path, copy: Path, who: str, *tenants: str) -> None:
    for t in tenants:
        check(raw_of(root, t) == raw_of(copy, t) is not None, f"{who}: both places hold the same record of {t}")


def test_log_lines(tmp: Path) -> None:
    """One error when the first tenant falls behind, one an hour, one line at the end."""
    root, copy = new_pair(tmp, "lines", "t1", "t2")
    said: list[str] = []

    def note(level: str) -> Any:
        return lambda self, text, **kw: said.append(f"{level} {text}") if "second copy" in text else None
    with FaultDisk() as disk, clock() as c, mock.patch.object(Logger, "error", note("error")), \
            mock.patch.object(Logger, "info", note("info")):
        service, _, _ = open_service(root, copy)
        disk.trouble(copy, "error")
        for i in range(4):
            service.handle_batch(of("t1", f"n{i}") + of("t2", f"n{i}"))
        check([s.split(":")[0] for s in said] == ["error the second copy of the tail records is behind"], f"one line: {said}")
        for _ in range(130):
            c.t += 60
            service.sealer.copy_wait([])
            service.tick()
        check(len(said) == 3 and "still behind" in said[1], f"and one an hour: {said}")
        disk.trouble(None)
        c.t += 6
        service.sealer.copy_wait([])
        check(len(said) == 4 and said[3].startswith("info") and "up to date" in said[3], f"and one at the end: {said}")
        service.sealer.close()


# --- 3. the real thread ------------------------------------------------------------------------------

def test_thread(tmp: Path) -> None:
    check((tail_copy.WAIT_S, tail_copy.RETRY_S, tail_copy.ANSWER_S) == (2.0, 5.0, 30.0), "the limits of A2 and A3")
    root, copy = new_pair(tmp, "thread", "t1", "t2", "t3")
    with FaultDisk() as disk, mock.patch.object(tail_copy, "RETRY_S", 0.3):
        service, bus, fatal = open_service(root, copy, threaded=True)
        sealer = service.sealer
        order: list[tuple[int, int]] = []
        bus.at_send = lambda: order.append((sealer.tenant("t1").size, crash.newest_of(
            (log_store.tenant_dir(copy, "t1") / TAIL).read_bytes()).held.size))      # type: ignore[union-attr]
        for i in range(20):
            check(service.handle_batch(of("t1", f"n{i}")) == [None], f"thread: batch {i}")
        check(all(a == b for a, b in order) and len(order) == 20, f"thread: the copy has it before the receipt goes out ({order})")
        check(sealer.copy_info()["copy"] == "ok", f"thread: ok ({sealer.copy_info()})")
        bus.at_send = lambda: None
        disk.trouble(copy, "hang")
        took = []
        for t, d in (("t1", "h1"), ("t1", "h2"), ("t2", "h1"), ("t3", "h1"), ("t2", "h2")):
            s = time.monotonic()
            check(service.handle_batch(of(t, d)) == [None], f"thread, hanging: {t} is acked")
            took.append(round(time.monotonic() - s, 2))
        check(1.9 <= took[0] < 3.5 and max(took[1:]) < 1.0, f"thread, hanging: one wait of 2 s, then none ({took})")
        time.sleep(0.2)
        info = sealer.copy_info()
        check(info["copy_behind_tenants"] == 3 and info["copy_behind_s"] > 0, f"thread, hanging: all three are behind ({info})")
        check(not service.lock.locked(), "thread, hanging: the service lock is free")
        s = time.monotonic()
        service.now[0] += 61_000                 # type: ignore[attr-defined]
        service.tick()
        check(time.monotonic() - s < 1.5, "thread, hanging: a tick does not wait either")
        said: list[str] = []
        with mock.patch.object(tail_copy, "REMIND_S", 0.2), mock.patch.object(
                Logger, "error", lambda self, text, **kw: said.append(text)):
            time.sleep(0.3)
            service.tick()
            service.tick()
        check(len(said) == 1 and "still behind" in said[0] and sealer._writer._busy is not None,      # type: ignore[union-attr]
              f"thread, hanging: the reminder comes all the same, once per interval ({said})")
        disk.trouble(None)                       # the call returns
        until = time.monotonic() + 20
        while sealer.copy_info()["copy"] != "ok" and time.monotonic() < until:
            time.sleep(0.05)
        check(sealer.copy_info()["copy"] == "ok" and not fatal, f"thread: up to date again by itself ({sealer.copy_info()})")
        same_two(root, copy, "thread, after the hang", "t1", "t2", "t3")
        # a file that must be compared again takes the lock, in the writer's thread
        disk.trouble(copy, "error")
        with mock.patch.object(tail_copy, "RETRY_S", 60):
            service.handle_batch(of("t1", "i0"))
        s = time.monotonic()
        service.handle_batch(of("t1", "i1"))     # its next try is far away, and the thread is idle
        check(time.monotonic() - s < 1.5, "thread, an error: a tenant that is behind is not waited for")
        with sealer._writer._cv:                 # type: ignore[union-attr]
            sealer._writer._late["t1"] = time.monotonic()        # type: ignore[union-attr]
            sealer._writer._cv.notify_all()      # type: ignore[union-attr]
        disk.trouble(None)
        s = time.monotonic()
        while sealer.copy_info()["copy"] != "ok" and time.monotonic() - s < 20:
            service.handle_batch(of("t1", f"j{int(time.monotonic() * 1000)}"))
        check(sealer.copy_info()["copy"] == "ok", "thread: it catches up while batches go on")
        check(service.handle_batch(of("t1", "k")) == [None], "thread: a batch after it")
        same_two(root, copy, "thread, after an error", "t1")
        sealer.close()
        check(not any(t.name == "seal-copy" and t.is_alive() for t in threading.enumerate()), "thread: it ends with close()")
        # closed while a call hangs: `close` does not wait for ever
        service, _, _ = open_service(root, copy, threaded=True)
        disk.trouble(copy, "hang")
        service.handle_batch(of("t1", "l"))
        s = time.monotonic()
        service.sealer.close()
        check(time.monotonic() - s < 4, "thread, hanging: close() returns")
        disk.trouble(None)
        time.sleep(0.2)
    # a start that gets no answer
    real = tail_copy._read_mark
    with mock.patch.object(tail_copy, "ANSWER_S", 0.5), mock.patch.object(
            tail_copy, "_read_mark", lambda d: time.sleep(3) if d == copy else real(d)):
        s = time.monotonic()
        got = open_again(root, copy, "no answer")
        check(isinstance(got, tail_copy.CopyNotAvailable) and "no answer" in str(got) and time.monotonic() - s < 2.5,
              f"thread: a start without an answer from the copy ({got!r})")


def test_batch_limit(tmp: Path) -> None:
    """Ten tenants in a batch, and a copy that takes 0.6 s for each: 6 s without a limit
    for all of them together."""
    names = [f"t{i}" for i in range(10)]
    root, copy = new_pair(tmp, "limit", *names)
    write, slow = tail_file.TailFile.write, [0.0]

    def slowly(self: tail_file.TailFile, *a: Any) -> Any:
        if copy in self.path.parents:
            time.sleep(slow[0])
        return write(self, *a)
    service, bus, fatal = open_service(root, copy, threaded=True)
    sealer = service.sealer
    waited: list[float] = []
    wait = sealer.copy_wait

    def timed(tenants: Any, spent_s: float = 0.0) -> float:
        s = time.monotonic()
        try:
            return wait(tenants, spent_s)
        finally:
            waited.append(time.monotonic() - s)
    with mock.patch.object(tail_file.TailFile, "write", slowly), mock.patch.object(sealer, "copy_wait", timed):
        batch = [m for t in names for m in of(t, "slow")]
        check(service.handle_batch([m for t in names for m in of(t, "quick")]) == [None] * 10 and sealer.copy_info()["copy"] == "ok",
              f"batch limit, a quick copy: ok ({sealer.copy_info()})")
        waited.clear()
        slow[0] = 0.6
        check(service.handle_batch(batch) == [None] * 10 and not fatal, "batch limit: every message is acked")
        info = sealer.copy_info()
        check(len(waited) == 10 and 1.0 < sum(waited) < 4.0, f"batch limit: 2 s for all ten tenants together ({waited})")
        check(info["copy"] == "behind" and info["copy_behind_tenants"] >= 3, f"batch limit: a slow copy shows ({info})")
        slow[0] = 0.0
        until = time.monotonic() + 30
        while sealer.copy_info()["copy"] != "ok" and time.monotonic() < until:
            time.sleep(0.05)
        check(sealer.copy_info()["copy"] == "ok", f"batch limit: up to date again by itself ({sealer.copy_info()})")
        service.handle_batch([m for t in names for m in of(t, "after")])
    sealer.close()
    same_two(root, copy, "batch limit, at the end", *names)


# --- 4. `seq` starts again ----------------------------------------------------------------------------

def test_seq_again(tmp: Path) -> None:
    """The copy and its mark were away while the store was accepted, so the store's
    `seq` began at 1 again. The copy comes back, with the higher, the same and the
    lower number; which record counts is decided by what they say."""
    for batches, want in ((1, "lower"), (3, "equal"), (6, "higher")):
        root, copy = new_pair(tmp, f"seq-{want}", "t1")
        away = Path(shutil.copytree(copy, tmp / f"seq-{want}-away"))
        in_copy = crash.newest_of((log_store.tenant_dir(copy, "t1") / TAIL).read_bytes())
        assert in_copy is not None
        (root / MARK).unlink()
        (log_store.tenant_dir(root, "t1") / TAIL).unlink()
        with redirect_stdout(io.StringIO()):
            check(accept_unsigned.run(root, KEYS, yes=True, tenant="t1") == 0, f"seq starts again, {want}: accepted")
        service, _, _ = open_service(root, None)
        seq = 0
        for i in range(12):
            now = crash.newest_of((log_store.tenant_dir(root, "t1") / TAIL).read_bytes())
            assert now is not None
            seq = now.seq
            if i and (want == "lower" or want == "equal" and seq == in_copy.seq - 1 or want == "higher" and seq > in_copy.seq):
                break
            service.handle_batch(of("t1", f"s{i}"))
        service.sealer.close()
        got = open_again(root, away, want)
        check(isinstance(got, svc.SealerService), f"seq starts again, {want} (stopped at {seq}, the copy has {in_copy.seq}): "
                                                  f"opens ({got})")
        same_two(root, away, f"seq starts again, {want}", "t1")
        check(isinstance(open_again(root, away, want), svc.SealerService), f"seq starts again, {want}: and once more")


# --- 5. random runs against a model -------------------------------------------------------------------

class Model:
    """What the two places were given, as plain lists: the leaves of `t1` and the
    sizes of its checkpoints. No product code decides here what a start must do."""

    def __init__(self) -> None:
        self.store: tuple[tuple[str, ...], tuple[int, ...]] = ((), ())
        self.copy: tuple[tuple[str, ...], tuple[int, ...]] = ((), ())
        self.kept: list[tuple[Path, Path, Any, Any]] = []        # states put away: (store, copy) and what they hold

    def keep(self, at: Path, root: Path, copy: Path) -> None:
        self.kept.append((Path(shutil.copytree(root, at / "store")), Path(shutil.copytree(copy, at / "copy")),
                          self.store, self.copy))

    @staticmethod
    def contains(a: tuple, b: tuple) -> bool:
        """Whether `a` still holds everything that `b` has."""
        return all(x[:len(y)] == y for x, y in zip(a, b))


def state(service: svc.SealerService, names: dict[bytes, str]) -> tuple[tuple[str, ...], tuple[int, ...]]:
    log = service.sealer.open_log("t1")
    if log is None:
        return (), ()
    return (tuple(names[h] for h in log.log.leaf_hashes(0, log.size)), tuple(c["tree_size"] for c in log.checkpoints))


def test_random(tmp: Path, runs: int, seed: int) -> None:
    print(f"  random: --runs {runs} --seed {seed}")
    rng = random.Random(seed)
    n = Counter[str]()
    for run in range(runs):
        n["runs"] += 1
        trace: list[str] = []
        root, copy = new_pair(tmp, f"run-{run}")
        model, names, doc = Model(), {}, 0
        model.keep(tmp / f"keep-{run}-0", root, copy)
        with FaultDisk() as disk, clock() as c:
            service, _, fatal = open_service(root, copy, fast=rng.random() < 0.7)
            trouble = ""
            for _ in range(14):
                who = f"run {run} {trace}"
                file_open = service.sealer.copy_info()["copy"] == "ok" and service.sealer.open_log("t1") is not None
                what = rng.choice(["batch", "batch", "batch", "tick", "tick", "trouble", "over", "stop", "stop", "keep"])
                trace.append(what)
                if what == "batch":
                    ds = [f"r{doc + i}" for i in range(rng.randrange(1, 4))]
                    doc += len(ds)
                    ms = of("t1", *ds)
                    names.update({log_store.sealing.leaf_hash(crash.leaf_of(m)): m["doc_id"] for m in ms})
                    acks = service.handle_batch(ms)
                    if not check(acks == [None] * len(ms) and not fatal, f"{who}: a batch is acked ({acks}, {fatal})"):
                        break
                elif what == "tick":
                    service.now[0] += 61_000     # type: ignore[attr-defined]
                    service.tick()
                elif what == "trouble":
                    trouble = trace[-1] = rng.choice(["gone", "read-only", "full", "error"])
                    disk.trouble(copy, trouble)
                elif what == "over":
                    trouble = ""
                    disk.trouble(None)
                    c.t += 6
                    service.sealer.copy_wait([])
                model.store = state(service, names)
                if service.sealer.copy_info()["copy"] == "ok" or trouble == "gone" and file_open:
                    model.copy = model.store     # a file that was open when its drive went still got one write
                elif not trouble:
                    check(False, f"{who}: behind without a cause")
                if what not in ("stop", "keep"):
                    continue
                service.sealer.close()
                if what == "stop" and rng.random() < 0.3:
                    disk.power_cut()
                else:
                    disk.kill()
                disk.trouble(None)
                trouble = ""
                close_logs()
                if what == "keep":
                    model.keep(tmp / f"keep-{run}-{len(model.kept)}", root, copy)
                else:
                    old = rng.choice(model.kept)
                    which = rng.choice(["store", "store", "copy", "both", "both apart", "nothing", "nothing"])
                    trace.append(f"put back: {which}")
                    if which in ("store", "both", "both apart"):
                        shutil.rmtree(root)
                        shutil.copytree(old[0], root)
                        model.store = old[2]
                    if which == "both apart":
                        old = rng.choice(model.kept)
                    if which in ("copy", "both", "both apart"):
                        shutil.rmtree(copy)
                        shutil.copytree(old[1], copy)
                        model.copy = old[3]
                disk.seen, disk.entries, disk.new_dirs = {}, {}, set()       # the test's own copying is on disk
                want = model.contains(model.store, model.copy)
                before = (snapshot(root), snapshot(copy))
                try:
                    service, _, fatal = open_service(root, copy, fast=rng.random() < 0.7)
                    got = True
                except log_store.CopyMismatch:
                    got = False
                except Exception as exc:  # noqa: BLE001 -- a failure of the test
                    check(False, f"run {run} {trace}: {exc!r}")
                    break
                n["starts"] += 1
                if not check(got == want, f"run {run} {trace}: opened {got}, but the store holds {model.store}, the copy names "
                                          f"{model.copy}"):
                    break
                if not got:
                    n["refused"] += 1
                    check(before == (snapshot(root), snapshot(copy)), f"run {run} {trace}: a refused start changes nothing")
                    break
                check(state(service, names) == model.store,
                      f"run {run} {trace}: nothing is gone ({state(service, names)}, not {model.store})")
                model.copy = model.store
            disk.trouble(None)
            service.sealer.close()
            disk.kill()
        close_logs()
        for d in (root, copy, *tmp.glob(f"keep-{run}-*")):
            shutil.rmtree(d, ignore_errors=True)
    check(n["refused"] >= n["runs"] // 10 and n["starts"] > 2 * n["runs"], f"the runs reach both answers ({dict(n)})")
    print(f"  random: {dict(n)}")


# --- 6. a known limit ----------------------------------------------------------------------------------

def test_behind_limit(tmp: Path) -> None:
    root, copy = new_pair(tmp, "limit", "t1")
    with FaultDisk() as disk:
        service, _, _ = open_service(root, copy)
        earlier = {p: d for p, d in snapshot(root).items()}
        disk.trouble(copy, "error")
        service.handle_batch(of("t1", "x", "y"))
        service.sealer.close()
        disk.trouble(None)
        disk.kill()
    for p, d in earlier.items():
        Path(p).write_bytes(d)
    check(isinstance(open_again(root, copy, "limit"), svc.SealerService),
          "a known limit: entries acknowledged while the copy was behind are in no copy, so nothing misses them")


def main() -> int:
    part = sys.argv[sys.argv.index("--part") + 1] if "--part" in sys.argv else ""
    runs = int(sys.argv[sys.argv.index("--runs") + 1]) if "--runs" in sys.argv else RUNS
    seed = sys.argv[sys.argv.index("--seed") + 1] if "--seed" in sys.argv else "20261224"
    if seed == "today":
        seed = time.strftime("%Y%m%d", time.gmtime())
    every = "--every" in sys.argv
    Logger.error = Logger.warn = Logger.info = lambda *a, **kw: None     # type: ignore[method-assign,assignment]
    tests: list[tuple[str, str, Callable[[Path], None]]] = [
        ("crashes", "crashes", lambda p: test_crashes(p, every)), ("crashes", "errors", lambda p: test_errors(p, every)),
        ("failures", "store first", test_store_first),
        ("failures", "trouble", test_trouble), ("failures", "exchanged", test_exchanged),
        ("failures", "unmounted", test_unmounted_between), ("failures", "link", test_link),
        ("failures", "log lines", test_log_lines),
        ("failures", "thread", test_thread), ("failures", "batch limit", test_batch_limit),
        ("failures", "seq again", test_seq_again), ("failures", "limit", test_behind_limit),
        ("random", "random", lambda p: test_random(p, runs, int(seed)))]
    if part and part not in {belongs for belongs, _, _ in tests}:
        raise SystemExit(f"unknown --part {part}")
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else ""
    with temp_store() as tmp:
        for i, (belongs, name, test) in enumerate(tests):
            if part and part != belongs or only and only != name:
                continue
            t = time.perf_counter()
            (Path(tmp) / str(i)).mkdir()
            test(Path(tmp) / str(i))
            close_logs()
            print(f"  {name}: {time.perf_counter() - t:.1f} s")
    if FAILS:
        print(f"[FAIL] ws10 second copy, running: {len(FAILS)} check(s) failed")
        return 1
    print("[OK] ws10 second copy, running: nothing is promised before the copy has it on disk, a copy that fails or hangs does "
          "not stop sealing, every honest crash opens, and a start opens exactly the stores that hold what the copy names")
    return 0


if __name__ == "__main__":
    sys.exit(main())
