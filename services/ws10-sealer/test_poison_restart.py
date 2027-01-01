"""WS-10 service: poisoned logs, fatal integrity failures, restart, one writer,
the production allow-list and the key file (ADR-013 WP-2b), zero infra.

Covers:
- a failed fsync in a batch poisons the tenant's log: that message is NOT acked
  and gets NO receipt; `leaves.bin` is cut back to its fsynced leaves and the
  log is reopened (re-verified) at once; the redelivery appends the leaf again
  and fsyncs it before its receipt (review B1); a cut-back that fails too is
  fatal and never reopened;
- a poisoned log in the checkpoint tick is reported, reopened, and checkpointed
  on the next tick; a reopen that fails with an I/O error stays inside the
  batch and the tenant's next message retries (N2);
- a log that no longer verifies when reopened is fatal: `on_fatal` runs, every
  later message fails (never acked), the tick does nothing, /health says why;
- restart: nothing already published goes out again, keeps deduping
  redelivered messages, and refuses a tampered log;
- checkpoints go out in order per tenant, a failed publish never lets a later
  one jump it, and the `published` watermark survives a restart; a missing one
  republishes all (S1);
- a duplicate of an evicted leaf next to a new leaf in one batch (N1);
- an fsync that fails at open refuses to start; the runner never dead-letters
  a sealer message (N3, fail closed);
- one writer: a second store lock is refused, also through `main.open_sealer`,
  and a refused start releases the lock;
- the DN-7 allow-list refuses a test signer, a foreign verify function, another
  TrustedKeys instance, and a signer whose key is not trusted;
- keygen writes the key once (mode 0400 on POSIX), never overwrites it, never
  prints it; `main` refuses a key file with group/other bits, OpenSearch
  settings in prod, and a key file that is not an Ed25519 key (exit 2);
- the tick loop survives a failing tick and stops on shutdown;
- a failed first write of the `tenant` file does not block later starts, and a
  wrong tenant file is still refused;
- an exception inside `sync` followed by a failed fsync leaves no difference
  between what counts as durable and what a reopen keeps;
- a checkpoint line whose fsync failed is written again at a reopen and at a
  start, so a later power cut leaves no hole (`fault_disk.py`);
- a log whose reopen failed is reported as not vouched for, and the verify
  thread opens it again with a back-off; a failing `open()` there is no verdict;
  a halted directory is not changed;
- the first message for a tenant without an open log may only create one: files
  placed while the service runs are refused with `HALT`; a creation that failed
  halfway, and a reopen or its retry, go on.

Run: python services/ws10-sealer/test_poison_restart.py
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from unittest import mock

os.environ["BUS_BACKEND"] = "memory"
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import sealing  # noqa: E402
from shared.bus import Bus  # noqa: E402
from shared.dependency import DependencyUnavailable  # noqa: E402

import fault_disk  # noqa: E402
import insecure_test_signer  # noqa: E402
import keygen  # noqa: E402
import log_store  # noqa: E402
import main as ws10  # noqa: E402
import seal_index  # noqa: E402
import sealer as sl  # noqa: E402
import tail_file  # noqa: E402
import service as svc  # noqa: E402
from ed25519_signer import Ed25519Signer, TrustedKeys  # noqa: E402
from sealer import KeyMap, LogStopped  # noqa: E402
from store_lock import StoreLock, StoreLocked  # noqa: E402

FAILS: list[str] = []
T0 = 1_760_000_000_000
POSIX = os.name != "nt"


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def leaf_msg(tenant: str, doc_id: str) -> dict:
    return {"v": 1, "tenant_id": tenant, "doc_type": "event", "doc_id": doc_id,
            "doc_sha256": hashlib.sha256(f"{tenant}/{doc_id}".encode()).hexdigest(), "recorded_at_ms": T0}


def unread(bus, topic: str) -> list[dict]:
    msgs = list(bus.consume(topic, group="test-reader"))
    for m in msgs:
        bus.ack(m, group="test-reader")
    return [m.payload for m in msgs]


class Proc:
    """One sealer process: lock + Sealer + SealerService on its own bus."""

    def __init__(self, store: Path, signer: Ed25519Signer, now: list[int], verify: bool = True, **kw: Any):
        trusted = ws10.load_trusted(signer)
        self.keys = KeyMap(signer, trusted.verify)
        ws10.check_production_keys(self.keys, trusted)
        self.lock, self.sealer = ws10.open_sealer(store, self.keys)
        self.bus = Bus()
        self.fatal: list[str] = []
        self.service = svc.SealerService(self.sealer, self.bus, clock=lambda: now[0], on_fatal=self.fatal.append,
                                         **kw)
        # main.py opens fast and its verify thread checks every log in full before anything is signed
        self.verified = self.service.verify_all() if verify else {}

    def stop(self) -> None:
        self.lock.release()


class FlakyBus:
    """Fails the next `fail` produces to seal.checkpoints; everything else goes through."""

    def __init__(self, bus: Bus):
        self.bus = bus
        self.fail = 0

    def produce(self, topic: str, **kw: Any) -> Any:
        if topic == svc.TOPIC_CHECKPOINTS and self.fail:
            self.fail -= 1
            raise ConnectionError("test: the bus is down")
        return self.bus.produce(topic, **kw)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.bus, name)


def failing_fsync(*calls: int):
    real = os.fsync
    count = [0]

    def fake(fd):
        count[0] += 1
        if count[0] in calls:
            raise OSError(5, "Input/output error")
        return real(fd)
    return real, fake


def flip_byte(path: Path, offset: int) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


def run_main(env: dict[str, str]) -> subprocess.CompletedProcess:
    full = {k: v for k, v in os.environ.items() if not k.startswith(("SEAL_", "FENGARDE_", "OPENSEARCH"))}
    full.update(env)
    return subprocess.run([sys.executable, str(HERE / "main.py")], cwd=str(HERE), env=full,
                          capture_output=True, text=True, timeout=60)


def send(p: Proc, tenant: str, doc_id: str = "e0") -> Any:
    return p.service.handle_batch([leaf_msg(tenant, doc_id)])[0]


def tenant_file_checks(tmp: Path, signer: Ed25519Signer, now: list[int]) -> None:
    # --- 16. a first write of the tenant file that fails does not block later starts
    real_open = open
    for name, part in (("no-space", b""), ("torn", b"ga")):
        def failing(path: Any, mode: str = "r", *a: Any, part: bytes = part, **kw: Any) -> Any:
            if Path(path).name.lstrip(".").startswith(log_store.TENANT_FILE) and mode in ("wb", "xb"):
                with real_open(path, mode) as f:
                    f.write(part)
                raise OSError(28, "No space left on device")
            return real_open(path, mode, *a, **kw)
        p = Proc(tmp / name, signer, now)
        with mock.patch.object(tail_file, "open", failing, create=True):
            err = send(p, "gamma")
        check(isinstance(getattr(err, "__cause__", None), OSError),
              f"{name}: the tenant file is not written, the message not acked ({err!r})")
        p.stop()
        p = Proc(tmp / name, signer, now)
        check(send(p, "gamma") is None and not p.fatal, f"{name}: after a restart the tenant is sealed ({p.fatal})")
        p.stop()
    empty = tmp / "empty"                           # what a crash, or the code before this, left behind
    d = log_store.tenant_dir(empty, "gamma")
    d.mkdir(parents=True)
    (d / log_store.TENANT_FILE).write_bytes(b"")
    p = Proc(empty, signer, now)
    check(send(p, "gamma") is None and (d / log_store.TENANT_FILE).read_bytes() == b"gamma",
          f"an empty tenant file without a log: replaced ({p.fatal})")
    p.stop()
    for bad, with_log in ((b"", True), (b"other", True), (b"other", False)):
        root = tmp / f"bad-{bad!r:.3}{with_log}"
        d = log_store.tenant_dir(root, "gamma")
        d.mkdir(parents=True)
        if with_log:
            (d / log_store.LEAVES).write_bytes(bytes(32))
        (d / log_store.TENANT_FILE).write_bytes(bad)
        refused = False
        try:
            log_store.TenantLog(root, "gamma", ws10.load_trusted(signer).verify, lambda: signer)
        except log_store.LogIntegrityError:
            refused = True
        check(refused and (d / log_store.TENANT_FILE).read_bytes() == bad,
              f"tenant file {bad!r}, log {with_log}: refused as before, left as it is")



def held_checks(tmp: Path, signer: Ed25519Signer, now: list[int]) -> None:
    # --- 17. an exception inside sync, then a failed fsync: nothing counts as
    # durable that the reopen would cut, and no HALT
    real_set = log_store.TenantLog.__setattr__

    def no_durable(log: Any, name: str, value: Any) -> None:
        if name == "durable_size":
            raise MemoryError()
        real_set(log, name, value)
    between: tuple[tuple[str, Any], ...] = (("noting held fails", lambda: mock.patch.object(log_store.TenantLog, "_holding",
                                                              side_effect=MemoryError())),
               ("a second value fails", lambda: mock.patch.object(log_store.TenantLog, "__setattr__", no_durable)))
    for n, (what, broken) in enumerate(between):
        p = Proc(tmp / f"held{n}", signer, now)
        check(send(p, "gamma") is None, "sealed")
        tl = p.sealer.tenant("gamma")
        p.sealer.append("gamma", [sealing.doc_leaf_input("gamma", "event", "i1", "0" * 64)], T0)
        with broken():
            try:
                tl.sync()
            except MemoryError:
                pass
        check(tl.durable_size == tl.held.size, f"{what}: one value ({tl.durable_size}, {tl.held.size})")
        held = tl.held.size
        real, fake = failing_fsync(2)               # inputs.log, then leaves.bin
        with mock.patch.object(log_store.os, "fsync", fake):        # type: ignore[attr-defined]
            try:
                tl.sync()
            except log_store.LogPoisoned:
                pass
        check(tl.poisoned is not None, f"{what}: the second fsync fails")
        try:
            size = p.sealer.reopen("gamma").size
        except log_store.LogIntegrityError as exc:
            size = -1
            check(False, f"{what}: the reopen does not refuse the log ({exc})")
        check(size == held and not (log_store.tenant_dir(tmp / f"held{n}", "gamma") / log_store.HALT).exists(),
              f"{what}: no HALT, and the log holds what counted as durable ({size}, {held})")
        p.stop()


def checkpoint_line_checks(tmp: Path, signer: Ed25519Signer, now: list[int]) -> None:
    # --- 19. a checkpoint line whose fsync failed is written again at the next open
    def add(s: Any, doc_id: str) -> None:
        s.append("gamma", [sealing.doc_leaf_input("gamma", "event", doc_id, "0" * 64)], T0)

    def open_store(root: Path, **kw: Any) -> Any:
        return sl.Sealer(root, KeyMap(signer, ws10.load_trusted(signer).verify), **kw)
    for how in ("reopen", "restart", "fast restart", "reopen, its own fsync fails once"):
        root = tmp / how.replace(" ", "-").replace(",", "")
        with fault_disk.FaultDisk() as disk:
            s = open_store(root)
            add(s, "a")
            s.checkpoint("gamma", T0)
            add(s, "b")
            disk.fail_fsync(log_store.CHECKPOINTS)
            try:
                s.checkpoint("gamma", T0 + 1)
                check(False, f"{how}: the fsync fails")
            except log_store.LogPoisoned:
                pass
            if how.startswith("reopen"):
                if "once" in how:
                    disk.fail_fsync(log_store.CHECKPOINTS)
                    try:
                        s.reopen("gamma")
                        check(False, f"{how}: the open fails")
                    except OSError:
                        pass                        # no verdict: retried
                    disk._fail.clear()
                s.reopen("gamma")
            else:                                   # the process dies, the page cache stays
                s = open_store(root, defer_verify=how == "fast restart")
                tl = s.tenant("gamma")
                check(tl.verify_files(tl.verify_job()).ok, f"{how}: verifies")
                tl.vouched = True
            add(s, "c")
            s.checkpoint("gamma", T0 + 2)
            disk.power_cut()
        try:
            n = len(open_store(root).tenant("gamma").checkpoints)
        except log_store.LogIntegrityError as exc:
            n = 0
            check(False, f"{how}: the start after a power cut is not refused ({exc})")
        check(n == 3, f"{how}: all three checkpoints are on disk ({n})")
    # a good file is not changed by either open
    f = log_store.tenant_dir(root, "gamma") / log_store.CHECKPOINTS
    good = f.read_bytes()
    for defer in (False, True):
        open_store(root, defer_verify=defer)
        check(f.read_bytes() == good, f"an open changes no byte of a good {log_store.CHECKPOINTS} (defer={defer})")



def first_message_checks(tmp: Path, signer: Ed25519Signer, now: list[int]) -> None:
    # --- 18. a first message may only create a log -------------------------------
    donor = tmp / "donor"
    d_from = log_store.tenant_dir(donor, "delta")
    p = Proc(donor, signer, now)
    check(send(p, "delta") is None, "a log to copy")
    p.service.tick()
    now[0] += 60_000
    p.service.tick()
    p.stop()
    for names in ((log_store.LEAVES,), (log_store.CHECKPOINTS,), (log_store.LEAVES, log_store.CHECKPOINTS)):
        root = tmp / f"placed-{'-'.join(names)}"
        p = Proc(root, signer, now)
        d = log_store.tenant_dir(root, "delta")
        d.mkdir(parents=True)
        for name in (log_store.TENANT_FILE, *names):
            shutil.copy(d_from / name, d / name)
        before = {f.name: f.read_bytes() for f in d.iterdir()}
        err = send(p, "delta", "e1")
        halt = d / log_store.HALT
        check(isinstance(getattr(err, "__cause__", None), log_store.LogIntegrityError) and len(p.fatal) == 1 and halt.exists()
              and "only create" in halt.read_text() and p.service.tick()["written"] == 0
              and before == {f.name: f.read_bytes() for f in d.iterdir() if f != halt},
              f"{names} placed while running: refused with HALT, nothing else changed ({err!r}, {p.fatal})")
        p.stop()
        try:
            Proc(root, signer, now)
            check(False, f"{names}: the next start refuses")
        except ws10.StartupRefused:
            pass
    halted = tmp / "halted"                         # a HALT already there keeps its reason
    p = Proc(halted, signer, now)
    shutil.copytree(d_from, log_store.tenant_dir(halted, "delta"))
    (log_store.tenant_dir(halted, "delta") / log_store.HALT).write_text("the first reason")
    err = send(p, "delta", "e1")
    why = str(getattr(err, "__cause__", None))
    check("is halted" in why and "the first reason" in why, f"an existing HALT keeps its reason ({why})")
    p.stop()
    # a creation that failed halfway (no leaf, no checkpoint) goes on, also with its empty files
    half = tmp / "half"
    p = Proc(half, signer, now)
    d = log_store.tenant_dir(half, "delta")
    with mock.patch.object(seal_index, "create", side_effect=OSError(28, "No space left on device")):
        check(isinstance(send(p, "delta").__cause__, OSError), "creating the index fails: not acked")
    (d / log_store.LEAVES).write_bytes(b"")
    (d / log_store.CHECKPOINTS).write_bytes(b"")
    check(send(p, "delta") is None and not p.fatal, f"and the next message creates the log ({p.fatal})")
    # a reopen, and its retry after one that failed, is no first message
    p.sealer.tenant("delta")._poisoned = "test"
    with mock.patch.object(log_store.TenantLog, "_open_dir", side_effect=OSError(5, "Input/output error")):
        check(isinstance(send(p, "delta", "e1").__cause__, log_store.LogPoisoned), "poisoned, and the reopen fails")
    over(p, "delta")
    check(send(p, "delta", "e1") is None and not p.fatal, f"the retry opens the log again ({p.fatal})")
    p.stop()


def failing_open_of(tenant: str, real: Any) -> Any:
    def open_dir(log: log_store.TenantLog) -> None:
        if log.tenant_id == tenant:
            raise OSError(5, "Input/output error")
        real(log)
    return open_dir


def over(p: Proc, tenant: str) -> None:
    """The back-off of this tenant has run out; its length is kept."""
    p.service._backoff[tenant] = (p.service._backoff.get(tenant, (0.0, 0.0))[0], 0.0)


def calm(p: Proc, tenant: str) -> None:
    """The tenant's writes have worked for `CALM_S`."""
    p.service._recovered[tenant] = {what: (wait, at - svc.CALM_S) for what, (wait, at) in p.service._recovered[tenant].items()}


def now_and_then_checks(tmp: Path, signer: Ed25519Signer, now: list[int]) -> None:
    """A write that fails now and then and works in between: the pause grows all the same, up to a limit."""
    p = Proc(tmp / "flaky", signer, now)
    send(p, "gamma")

    def fail(doc_id: str) -> float:
        p.sealer.tenant("gamma")._poisoned = "test: a failed write"
        check(isinstance(send(p, "gamma", doc_id), Exception), f"{doc_id} fails")
        return p.service._backoff.get("gamma", (0.0, 0.0))[0]
    waits = []
    for i in range(10):
        waits.append(fail(f"f{i}"))
        if waits[-1]:
            check(isinstance(send(p, "gamma", f"f{i}"), LogStopped), f"f{i} waits")
        over(p, "gamma")
        check(send(p, "gamma", f"f{i}") is None and send(p, "gamma", f"g{i}") is None, f"f{i} is sealed after the pause")
        check(p.service.verify_all(reverify_s=60.0) == {"gamma": "not-due"} and p.service.metrics()["verify_backoff_s"] == 0.0,
              f"f{i}: nothing is said to wait while the write works")
    check(waits == [0.0, 5.0, 10.0, 20.0, 40.0, 80.0, 160.0, 300.0, 300.0, 300.0], f"the pause grows to 300 s ({waits})")
    # failing without a break goes past that, and one write that works leads back to it
    more = [fail("h")]
    for _ in range(5):
        over(p, "gamma")
        more.append(fail("h"))
    over(p, "gamma")
    check(send(p, "gamma", "h") is None and more == [300.0, 600.0, 1200.0, 2400.0, 3600.0, 3600.0] and fail("i") == 300.0,
          f"at most an hour while nothing works, 300 s once something did ({more})")
    over(p, "gamma")
    check(send(p, "gamma", "i") is None, "sealed")
    calm(p, "gamma")
    check([fail("j"), send(p, "gamma", "j"), fail("k")] == [0.0, None, 5.0], "after ten good minutes a failure starts anew")
    p.stop()

    # a verify that passes, or a reopen by the verify thread, says nothing about the write: the pause goes on
    p = Proc(tmp / "passed", signer, now)
    send(p, "gamma")
    fail("e1")
    fail("e2")
    for _ in range(2):
        res = [p.service.verify_all(periodic=True), p.service.verify_all(reverify_s=0.0)]
        check(res == [{"gamma": "ok"}] * 2 and p.service._backoff.get("gamma", (0.0, 0.0))[0] == 5.0
              and isinstance(send(p, "gamma", "e2"), LogStopped), f"a passed verify leaves the pause ({res}, {p.service._backoff})")
    p.sealer.drop("gamma")
    res = [p.service.verify_all()]
    check(res == [{"gamma": "reopened"}] and isinstance(send(p, "gamma", "e2"), LogStopped),
          f"and so does a reopen that works ({res}, {p.service._backoff})")
    p.stop()

    # the verify thread's reopen fails, and a message gets the lock the moment it is free: it waits, no second open
    p = Proc(tmp / "race", signer, now)
    send(p, "gamma")
    opens: list[str] = []

    def broken(log: log_store.TenantLog) -> None:
        opens.append(log.tenant_id)
        raise OSError(5, "Input/output error")
    with mock.patch.object(log_store.TenantLog, "_open_dir", broken):
        fail("e1")
        over(p, "gamma")
        opens.clear()
        got: list[Any] = []

        class Lock:
            """The service lock; the first time it is free after an open, a message comes."""
            real, depth = p.service.lock, 0

            def __enter__(self) -> None:
                self.real.acquire()
                self.depth += 1

            def __exit__(self, *_: Any) -> None:
                self.depth -= 1
                self.real.release()
                if opens and not got and not self.depth:
                    got.append(None)
                    got.append(send(p, "gamma", "e1"))
        p.service.lock = Lock()                              # type: ignore[assignment]
        res = [p.service.verify_all(reverify_s=60.0)]
        check(res == [{"gamma": "error"}] and len(got) == 2 and isinstance(got[1], LogStopped) and opens == ["gamma"]
              and p.service._backoff["gamma"][0] == 10.0, f"one open, not two ({res}, {got}, {opens}, {p.service._backoff})")
    p.stop()


def in_turn_checks(tmp: Path, signer: Ed25519Signer, now: list[int]) -> None:
    """The writes of one tenant share its pause, but each has its own memory."""
    p = Proc(tmp / "in-turn", signer, now)
    for t in ("gamma", "alpha"):
        send(p, t)

    def fail(what: str) -> float:
        with p.service.lock:
            p.service._poisoned("gamma", log_store.LogPoisoned("test"), what)
        return p.service._backoff.get("gamma", (0.0, 0.0))[0]

    def works(*writes: str) -> None:
        for what in writes:
            p.service._worked("gamma", what)

    def ago(seconds: float) -> None:
        p.service._recovered["gamma"] = {k: (w, at - seconds) for k, (w, at) in p.service._recovered["gamma"].items()}
    # each works again only after the next one has failed, so one is always failing, but none twice in a row
    for kinds in (svc.WRITES[:2], svc.WRITES):
        waits = []
        for i in range(30):
            waits.append(fail(kinds[i % len(kinds)]))
            works(kinds[(i - 1) % len(kinds)])
        check(max(waits) == waits[-1] == 300.0, f"{kinds} fail in turn: at most 300 s ({waits})")
        works(*svc.WRITES)
        p.service._recovered.clear()
    # ten minutes, not less and not more
    for seconds, wait in ((590.0, 5.0), (610.0, 0.0)):
        fail(svc.LEAVES)
        works(svc.LEAVES)
        ago(seconds)
        check(fail(svc.LEAVES) == wait, f"a failure {seconds} s after the write worked: a pause of {wait} s")
        works(svc.LEAVES)
        p.service._recovered.clear()
    # the memory of one write does not shorten the pause that another one has reached
    check([fail(svc.CATCHUP), fail(svc.CATCHUP)] == [0.0, 5.0], "a memory of 5 s")
    works(svc.CATCHUP)
    waits = [fail(svc.LEAVES) for _ in range(5)]
    check((waits, fail(svc.CATCHUP)) == ([0.0, 5.0, 10.0, 20.0, 40.0], 80.0), f"the pause of another write goes on ({waits})")
    # used once, and a success of a write that did not fail is no memory: its first failure is tried again at once
    check(svc.CATCHUP not in p.service._recovered["gamma"], f"the memory is used once ({p.service._recovered})")
    works(svc.CHECKPOINT)
    check(fail(svc.CHECKPOINT) == 80.0, f"a first failure adds no pause ({p.service._backoff})")
    # a halted log is done with: nothing is remembered
    works(svc.LEAVES)
    with p.service.lock:
        p.service._stop_tenant("gamma", "test")
    check(all("gamma" not in d for d in (p.service._recovered, p.service._failing, p.service._backoff)),
          f"nothing is kept after a halt ({p.service._recovered})")
    p.stop()


def failing_write_checks(tmp: Path, signer: Ed25519Signer, now: list[int]) -> None:
    """A write that keeps failing reads the whole log again only as often as the
    back-off allows, whether the reopen works or not."""
    real_open, real_fsync = log_store.TenantLog._open_dir, os.fsync
    opens: list[str] = []

    def counted(log: log_store.TenantLog) -> None:
        opens.append(log.tenant_id)
        real_open(log)
    # not leaves.bin: if none of its fsyncs works, the cut-back fails too, and the log is halted
    for name in (seal_index.st.INPUTS, log_store.CHECKPOINTS):
        for reopen_works in (False, True):
            who = f"every fsync of {name} fails, reopen {'works' if reopen_works else 'fails'}"
            p = Proc(tmp / f"{name}-{reopen_works}", signer, now)
            send(p, "gamma")
            send(p, "alpha")
            path = log_store.tenant_dir(p.sealer.root, "gamma") / name
            opening = [False]

            def fsync(fd: Any) -> None:
                n = fd if isinstance(fd, int) else fd.fileno()
                if path.exists() and os.path.samestat(os.fstat(n), path.stat()) and not (reopen_works and opening[0]):
                    raise OSError(5, "Input/output error")
                real_fsync(fd)
            real_reopen = p.sealer.reopen

            def reopen(tenant: str) -> Any:
                opening[0] = True
                try:
                    return real_reopen(tenant)
                finally:
                    opening[0] = False

            def attempt(i: int) -> Any:
                now[0] += 3_600_000                              # a checkpoint is due
                if name == log_store.CHECKPOINTS:
                    send(p, "gamma", f"c{i}")
                    return p.service.tick()["errors"].get("gamma")
                return send(p, "gamma", f"w{i}")
            opens.clear()
            with mock.patch.object(log_store.TenantLog, "_open_dir", counted), mock.patch.object(p.sealer, "reopen", reopen):
                os.fsync = fsync
                try:
                    for i in range(12):
                        attempt(i)
                        p.service.verify_all(reverify_s=60.0)
                        check(send(p, "alpha", f"a{i}") is None, f"{who}: another tenant is sealed")
                    check(1 <= opens.count("gamma") <= 2, f"{who}: 12 tries read the log again {opens.count('gamma')} times")
                    waits = []
                    for i in range(12, 16):
                        over(p, "gamma")
                        attempt(i)
                        attempt(i)
                        waits.append(p.service._backoff.get("gamma", (0.0, 0.0))[0])
                    check(waits == [10.0, 20.0, 40.0, 80.0] and not p.fatal and not p.sealer.stopped(),
                          f"{who}: the pause doubles ({waits}, {p.fatal})")
                finally:
                    os.fsync = real_fsync
            over(p, "gamma")
            check(send(p, "gamma", "good") is None, f"{who}: sealed once the disk works")
            p.service.verify_all(reverify_s=60.0)
            if name == log_store.CHECKPOINTS:
                now[0] += 3_600_000
                check(p.service.tick()["errors"] == {}, f"{who}: signed once the disk works")
            check("gamma" not in p.service._backoff and "gamma" not in p.service._failing, f"{who}: a new failure starts anew")
            p.service.verify_all(reverify_s=60.0)
            check(p.service.metrics()["verify_backoff_s"] == 0.0 and p.service.vouching(), f"{who}: and nothing is said to wait")
            p.stop()

    # catch-up records whose write fails wait as well, but not the leaves, whose write works
    p = Proc(tmp / "catch-up", signer, now)
    send(p, "gamma")
    rec = {**leaf_msg("gamma", "e0"), "leaf_index": 0}
    with mock.patch.object(p.sealer, "add_catchup", side_effect=log_store.LogPoisoned("test")) as adds:
        acks = [p.service.handle_catchup_batch([rec])[0] for _ in range(6)]
        check(all(isinstance(e, Exception) for e in acks) and adds.call_count == 2 == p.service.counters["poison_reopens"],
              f"six failing catch-up batches read the log again twice ({adds.call_count}, {acks})")
        check(send(p, "gamma", "e1") is None and p.service._backoff.get("gamma", (0.0, 0.0))[0] == 5.0, "leaves are sealed meanwhile")
    over(p, "gamma")
    with mock.patch.object(p.sealer, "add_catchup", return_value=["accepted"]):
        check(p.service.handle_catchup_batch([rec]) == [None] and not p.service._backoff and not p.service._failing,
              "the back-off ends when one is taken")
    p.stop()

    # a verify that ran meanwhile and is overtaken by the reopen ("stale") does not end the back-off
    p = Proc(tmp / "stale", signer, now)
    send(p, "gamma")
    p.sealer.tenant("gamma")._poisoned = "test"
    with mock.patch.object(log_store.TenantLog, "_open_dir", side_effect=OSError(5, "Input/output error")):
        send(p, "gamma", "e1")
        with mock.patch.object(p.sealer, "awaiting_reopen", return_value=[]), \
                mock.patch.object(p.sealer, "tenants", return_value=["gamma"]):
            res = p.service.verify_all()
    check(res == {"gamma": "stale"} and p.service._backoff.get("gamma", (0.0, 0.0))[0] == 5.0,
          f"a stale verify leaves the back-off ({res}, {p.service._backoff})")
    p.stop()


def reopen_retry_checks(tmp: Path, signer: Ed25519Signer, now: list[int]) -> None:
    """A log whose reopen failed is not open: reported, and retried by the
    verify thread."""
    eio = OSError(5, "Input/output error")

    def poisoned(p: Proc, doc_id: str, broken: Any) -> Any:
        p.sealer.tenant("gamma")._poisoned = "test: a failed write"
        with broken:
            return send(p, "gamma", doc_id)

    def read_error(**how: Any) -> Any:
        return mock.patch.object(seal_index.DocIndex, "read_header", autospec=True, **(how or {"side_effect": eio}))

    def read_error_once() -> Any:
        real, calls = seal_index.DocIndex.read_header, []

        def once(index: seal_index.DocIndex) -> Any:
            calls.append(index)
            if len(calls) == 1:
                raise eio
            return real(index)
        return read_error(side_effect=once)

    def wait_for(done: Any) -> bool:
        end = time.monotonic() + 10
        while not done() and time.monotonic() < end:
            time.sleep(0.02)
        return bool(done())

    # --- 20. a read error that stays: /health and /metrics say so, backing off
    p = Proc(tmp / "permanent", signer, now)
    send(p, "gamma")
    poisoned(p, "e1", read_error())
    over(p, "gamma")                                          # the 5 s that the failed reopen started
    with read_error():
        first = p.service.verify_all(reverify_s=60.0, retry_s=5.0)
        second = p.service.verify_all(reverify_s=60.0, retry_s=5.0)
    m = p.service.metrics()
    check(p.service.health_info() == {"ingesting": True, "vouching": False, "tenants_halted": 0,
                                       "tenants_unreadable": 0} and not m["vouching"]
          and (m["tenants_unvouched"], m.get("tenants_awaiting_reopen")) == (1, 1) and not p.fatal,
          f"a log that is not open is not vouched for ({p.service.health_info()}, {m['tenants_unvouched']})")
    check((first, second, m["verify_backoff_s"]) == ({"gamma": "error"}, {"gamma": "backing-off"}, 10.0),
          f"the verify thread's retry backs off ({first}, {second}, {m['verify_backoff_s']})")
    # a message does not open the log again while that runs, and after it one does; each failed one makes the wait longer
    opens: list[str] = []
    real_open = log_store.TenantLog._open_dir

    def counted(log: log_store.TenantLog) -> None:
        opens.extend(t for t in ("gamma",) if t == log.tenant_id)
        real_open(log)
    send(p, "alpha", "b")
    with mock.patch.object(log_store.TenantLog, "_open_dir", counted):
        with read_error():
            waits = [send(p, "gamma", f"w{i}") for i in range(3)]
            check(all(isinstance(e, LogStopped) for e in waits) and opens == [] and send(p, "alpha", "a") is None,
                  f"no open of the whole log while the back-off runs, and another tenant is sealed ({waits}, {opens})")
            opens.clear()
            p.service._backoff["gamma"] = (5.0, 0.0)
            waits = [send(p, "gamma", f"w{i}") for i in range(3)]
            check(all(isinstance(e, LogStopped) for e in waits) and opens == ["gamma"] and p.service._backoff["gamma"][0] == 10.0,
                  f"one message tries when it has ended, the next ones wait longer ({opens}, {p.service._backoff})")
        p.service._backoff["gamma"] = (10.0, 0.0)
        check(send(p, "gamma", "e1") is None and "gamma" not in p.service._backoff and p.service.vouching(),
              "and a message opens it once the error is gone")
    p.stop()

    # --- 21. the verify thread reopens by itself, and the leaves get signed ------
    root = tmp / "thread"
    p = Proc(root, signer, now)
    for i in range(4):
        send(p, "gamma", f"e{i}")
    p.stop()
    d = log_store.tenant_dir(root, "gamma")
    flip_byte(d / log_store.NODES, 0)
    p = Proc(root, signer, now, verify=False)
    stop = threading.Event()
    with mock.patch.object(ws10, "START_RETRY_S", 0.05):
        th = threading.Thread(target=ws10.verify_loop, args=(p.service, stop, 60.0, 0.0), daemon=True)
        with read_error_once():                               # one error, in the rebuild of nodes.bin
            th.start()
            check(wait_for(lambda: p.service.counters["verify_errors"] and p.sealer.open_log("gamma") and p.service.vouching()),
                  "a failed nodes.bin rebuild: the thread reopens the log without a message")
        written = p.service.tick()["written"]
        check(written == 1 and (p.sealer.tenant("gamma").last_checkpoint or {}).get("tree_size") == 4,
              f"and the acked leaves are signed ({written})")
        time.sleep(0.2)                                       # the thread now sleeps until the next re-check
        send_result = poisoned(p, "e4", read_error())
        check(isinstance(send_result.__cause__, log_store.LogPoisoned)
              and wait_for(lambda: p.sealer.open_log("gamma") and p.service.vouching()),
              "a message's failed reopen wakes the sleeping thread")
        stop.set()
        th.join(timeout=5)
    check(not p.fatal, f"no verdict ({p.fatal})")
    p.stop()

    # --- 22. the retry finds a changed file: HALT --------------------------------
    p = Proc(tmp / "changed", signer, now)
    send(p, "gamma")
    poisoned(p, "e1", read_error())
    d = log_store.tenant_dir(tmp / "changed", "gamma")
    (d / log_store.LEAVES).write_bytes(b"")
    inputs = d / seal_index.st.INPUTS
    inputs.write_bytes(inputs.read_bytes().splitlines(True)[0])
    res = p.service.verify_all()
    check(res == {"gamma": "halted"} and (d / log_store.HALT).exists() and len(p.fatal) == 1
          and p.service.counters["verify_failures"] == 1, f"the retry halts on a changed log ({res}, {p.fatal})")
    p.stop()

    # --- 23. a failing open() at a reopen is no failed fsync ---------------------
    p = Proc(tmp / "open", signer, now)
    send(p, "gamma")
    poisoned(p, "e1", mock.patch.object(tail_file, "open", side_effect=eio, create=True))
    over(p, "gamma")
    check(not p.fatal and p.service.counters["reopen_errors"] == 1 and send(p, "gamma", "e1") is None,
          f"a failing open() at a reopen is retried ({p.fatal})")
    p.stop()

    # --- 23a. a waiting tenant's catch-up records are not acked, so they come again
    p = Proc(tmp / "catchup", signer, now)
    send(p, "gamma")
    poisoned(p, "e1", read_error())
    catchup = svc.CatchupHandler(p.service)
    rec = {"v": 1, "tenant_id": "gamma", "doc_type": "event", "doc_id": "e0", "doc_sha256": "0" * 64,
           "recorded_at_ms": T0, "leaf_index": 0}
    acks = catchup.handle_batch([rec])
    check(isinstance(acks[0], RuntimeError) and p.service.counters["catchup_no_log"] == 0,
          f"catch-up records of a log that waits for its reopen are not acked ({acks})")
    over(p, "gamma")
    send(p, "gamma", "e1")
    check(catchup.handle_batch([rec]) == [None] and p.service.counters["catchup_no_log"] == 0, "they are once it is open")

    # --- 23b. a log healed by a message goes on with its back-off if it fails soon again, later it starts anew
    for doc_id, wait in (("e2", 10.0), ("e3", 20.0), ("e4", 5.0)):
        if wait == 5.0:
            calm(p, "gamma")
        poisoned(p, doc_id, read_error())
        with read_error():
            res = p.service.verify_all(reverify_s=60.0, retry_s=5.0)
        check((res, p.service.metrics()["verify_backoff_s"]) == ({"gamma": "backing-off"}, wait),
              f"{doc_id}: a back-off of {wait} s ({res}, {p.service.metrics()['verify_backoff_s']})")
        over(p, "gamma")
        check(send(p, "gamma", doc_id) is None, "a message opens the log again")

    # --- 23c. an unverified log dropped between the reads of vouching() ----------
    p.sealer.tenant("gamma").vouched = False
    real_tenants = p.sealer.tenants

    def dropped_first() -> list[str]:
        log = p.sealer.open_log("gamma")
        if log is not None:
            p.sealer._held["gamma"] = log.kept()
            del p.sealer._logs["gamma"]
        return real_tenants()
    with mock.patch.object(p.sealer, "tenants", dropped_first):
        check(p.service.vouching() is False, "a log dropped while the flags are read is not vouched for")
    p.stop()

    # --- 24. a halted directory without a tenant file is not changed -------------
    d = log_store.tenant_dir(tmp / "halted-bare", "gamma")
    d.mkdir(parents=True)
    (d / log_store.HALT).write_text("why")
    try:
        log_store.TenantLog(tmp / "halted-bare", "gamma", ws10.load_trusted(signer).verify, lambda: signer)
    except log_store.LogIntegrityError:
        pass
    check(sorted(f.name for f in d.iterdir()) == [log_store.HALT], f"HALT is checked first ({list(d.iterdir())})")


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="ws10-poison-"))
    store = tmp / "store"
    signer = Ed25519Signer.generate()
    now = [T0]

    # --- 1. a failed fsync in a batch: not acked, no receipt, reopened -------
    p = Proc(store, signer, now)
    check(p.service.handle_batch([leaf_msg("acme", "e0")]) == [None], "the tenant's first leaf is sealed")
    unread(p.bus, svc.TOPIC_RECEIPTS)
    real, fake = failing_fsync(1)                   # the batch's sync of leaves.bin
    os.fsync = fake
    try:
        err = p.service.handle_batch([leaf_msg("acme", "e1")])[0]
    finally:
        os.fsync = real
    check(isinstance(getattr(err, "__cause__", None), log_store.LogPoisoned),
          f"a failed fsync fails the message, so it is not acked ({err!r})")
    check(unread(p.bus, svc.TOPIC_RECEIPTS) == [], "no receipt for a leaf whose fsync failed")
    acme_leaves = log_store.tenant_dir(store, "acme") / log_store.LEAVES
    check(acme_leaves.stat().st_size == 32,
          f"the failed fsync cut leaves.bin back to its one fsynced leaf, so the reopen cannot read the unsynced "
          f"leaf back from the page cache ({acme_leaves.stat().st_size} bytes)")
    check(p.service.counters["poison_reopens"] == 1 and p.sealer.tenant("acme").poisoned is None
          and p.sealer.tenant("acme").size == 1 and not p.fatal,
          "the poisoned log is reopened (re-verified) at once, holds only fsynced leaves, and the service keeps running")
    appended = p.service.counters["leaves_appended"]
    fsyncs: list[int] = []

    def counting_fsync(fd: Any) -> None:
        fsyncs.append(fd)
        real(fd)
    os.fsync = counting_fsync
    try:
        redelivered = p.service.handle_batch([leaf_msg("acme", "e1")])
    finally:
        os.fsync = real
    check(redelivered == [None] and p.service.counters["leaves_appended"] == appended + 1 and fsyncs,
          f"the redelivery appends the leaf again and fsyncs it before its receipt ({redelivered}, {len(fsyncs)})")
    receipts = unread(p.bus, svc.TOPIC_RECEIPTS)
    check(p.sealer.tenant("acme").size == 2 and [r["leaves"][0]["leaf_index"] for r in receipts] == [1],
          f"its receipt names the new, fsynced leaf ({p.sealer.tenant('acme').size}, {receipts})")
    real, fake = failing_fsync(1)                   # a brand-new tenant: its first file write fails
    os.fsync = fake
    try:
        err = p.service.handle_batch([leaf_msg("beta", "b1")])[0]
    finally:
        os.fsync = real
    check(isinstance(getattr(err, "__cause__", None), OSError),
          f"a new tenant whose first write fails: the message is not acked ({err!r})")
    check(p.service.handle_batch([leaf_msg("beta", "b1")]) == [None], "and its redelivery is sealed")
    unread(p.bus, svc.TOPIC_RECEIPTS)

    # --- 2. a poisoned log in the tick: reported, reopened, checkpointed next tick
    now[0] = T0 + 60_000
    p.sealer.tenant("beta")._poisoned = "test: beta's disk failed"
    out = p.service.tick()
    check(out["written"] == 1 and list(out["errors"]) == ["beta"] and p.service.counters["poison_reopens"] == 2,
          f"acme is checkpointed, beta's poisoned log is reported and reopened ({out})")
    out = p.service.tick()
    check(out["written"] == 1 and not out["errors"] and not p.fatal,
          f"the reopened beta log is checkpointed on the next tick ({out})")
    first = {c["tenant_id"]: c for c in unread(p.bus, svc.TOPIC_CHECKPOINTS)}
    check(set(first) == {"acme", "beta"}, f"both checkpoints were published ({sorted(first)})")

    # --- 3. restart: nothing already published goes out again; dedupe survives
    p.service.handle_batch([leaf_msg("acme", "e3")])
    now[0] = T0 + 120_000
    p.service.tick()
    last_acme = unread(p.bus, svc.TOPIC_CHECKPOINTS)
    check([c["tree_size"] for c in last_acme] == [3], "acme's second checkpoint (3 leaves) was published")
    p.stop()
    q = Proc(store, signer, now)
    out = q.service.tick()
    again = unread(q.bus, svc.TOPIC_CHECKPOINTS)
    check(out["written"] == 0 and again == [],
          f"after a restart no checkpoint already published goes out again: the publish watermark survives ({again})")
    check(q.service.handle_batch([leaf_msg("acme", "e1")]) == [None] and q.sealer.tenant("acme").size == 3,
          "a message redelivered after the restart is not appended again")
    check([leaf["leaf_index"] for r in unread(q.bus, svc.TOPIC_RECEIPTS) for leaf in r["leaves"]] == [1],
          "and its receipt names the original leaf index")
    check(q.service.tick()["published"] == 0, "the next tick publishes nothing new")

    # --- 4. one writer per store ------------------------------------------------
    try:
        StoreLock(store)
        locked = None
    except StoreLocked as exc:
        locked = str(exc)
    check(locked is not None and ".lock" in locked, f"a second lock on a held store is refused ({locked})")
    try:
        ws10.open_sealer(store, q.keys)
        refused = None
    except ws10.StartupRefused as exc:
        refused = str(exc)
    check(refused is not None and "one writer" in refused, f"a second sealer on the store refuses to start ({refused})")

    # --- 5. a log that fails verification on reopen stops, the others go on; without another the service stops
    acme_dir = log_store.tenant_dir(store, "acme")
    flip_byte(acme_dir / log_store.LEAVES, 5)                  # a covered leaf, changed behind the sealer's back
    q.sealer.tenant("acme")._poisoned = "test: acme's write failed"
    err = q.service.handle_batch([leaf_msg("acme", "e9")])[0]
    why = q.sealer.stopped()
    check(isinstance(getattr(err, "__cause__", None), log_store.LogPoisoned) and not q.fatal
          and [(x.tenant_id, x.halted) for x in why] == [("acme", True)]
          and "does not verify" in why[0].reason, f"a reopen that finds a changed log halts it ({q.fatal}, {why})")
    check(q.service.handle_batch([leaf_msg("beta", "b2"), leaf_msg("gamma", "g1")]) == [None, None]
          and isinstance(q.service.handle_batch([leaf_msg("acme", "e9")])[0], DependencyUnavailable),
          "the other tenants are sealed, and the messages of this one wait")
    q.sealer.halt("gamma", "test: so that beta is the last one")
    flip_byte(log_store.tenant_dir(store, "beta") / log_store.LEAVES, 5)
    q.sealer.tenant("beta")._poisoned = "test: beta's write failed"
    q.service.handle_batch([leaf_msg("beta", "b3")])
    check(bool(q.fatal) and "does not verify" in q.fatal[0], f"without a good log the service stops ({q.fatal})")
    flip_byte(log_store.tenant_dir(store, "beta") / log_store.LEAVES, 5)
    later = q.service.handle_batch([leaf_msg("beta", "b2"), leaf_msg("gamma", "g1")])
    check(all(isinstance(e, RuntimeError) and "sealer stopped" in str(e) for e in later),
          f"after a fatal error every message fails, so nothing more is acked ({later})")
    check(q.service.tick() == {"written": 0, "published": 0, "errors": {}}, "the tick does nothing once stopped")
    health = q.service.health(5.0)
    check(health is not None and health.startswith("stopped:"), f"/health reports the stop and its reason ({health})")
    check(q.service.metrics()["fatal"] is True, "metrics report the stop")
    q.stop()

    # --- 6. restart on the tampered store -------------------------------------
    # a full open refuses it, and the lock is released
    try:
        lock6, sealer6 = ws10.open_sealer(store, q.keys, defer_verify=False)
        lock6.release()
        refused = str(([(x.tenant_id, x.halted) for x in sealer6.stopped()], sealer6.tenants()))
        sealer6.close()
    except ws10.StartupRefused as exc:
        refused = str(exc)
    check(refused == str(([("acme", True)], ["beta", "gamma"])), f"a full start halts the changed log, and only it ({refused})")
    try:
        StoreLock(store).release()
        released = True
    except StoreLocked:
        released = False
    check(released, "the store lock is free again")
    # the service's fast start opens it, but the background verify halts before anything is signed
    pristine = tmp / "store-changed-copy"
    shutil.copytree(store, pristine, ignore=shutil.ignore_patterns(".lock"))
    f6: list[str] = []
    try:
        lock6, sealer6 = ws10.open_sealer(store, q.keys)
        started = True
    except ws10.StartupRefused as exc:      # the fast open may already see the change and fall back to the full one
        started, f6 = False, [str(exc)]
    check(started, f"the change is under the last checkpoint's frontier, so the fast open accepts the log and "
                   f"only the background verify can catch it ({f6})")
    if started:
        s6 = svc.SealerService(sealer6, Bus(), clock=lambda: now[0], on_fatal=f6.append)
        covered = len(sealer6.tenant("acme").checkpoints)
        s6.tick()                                   # gamma is not signed yet, so its open was a full one
        check(len(sealer6.tenant("acme").checkpoints) == covered, "nothing is signed before the full verify")
        res6 = s6.verify_all()
        lock6.release()
        f6 += [x.reason for x in sealer6.stopped()]
        check(res6 == {"acme": "halted", "beta": "ok", "gamma": "skipped"} and f6 and "start-up verify failed" in f6[0]
              and (log_store.tenant_dir(store, "acme") / log_store.HALT).exists(),
              f"the background verify halts on the changed log and writes HALT ({res6}, {f6})")
        try:
            sealer6.close()
            lock6, sealer6 = ws10.open_sealer(store, q.keys)
            lock6.release()
            refused = "; ".join(x.reason for x in sealer6.stopped())
            sealer6.close()
        except ws10.StartupRefused as exc:
            refused = str(exc)
        check("is halted" in refused, f"the next start keeps the log halted ({refused})")
    else:
        check("does not verify" in f6[0], f"a fast start that falls back refuses the changed log ({f6})")

    # --- 7. the DN-7 allow-list -------------------------------------------------
    trusted = ws10.load_trusted(signer)

    def refused_keys(keys: KeyMap, tk: TrustedKeys) -> str | None:
        try:
            ws10.check_production_keys(keys, tk)
        except ws10.StartupRefused as exc:
            return str(exc)
        return None

    test_signer = insecure_test_signer.InsecureTestSigner(b"k" * 32)
    check(refused_keys(KeyMap(test_signer, trusted.verify), trusted) is not None, "a test signer is refused")
    check(refused_keys(KeyMap(signer, trusted.verify, {"t": test_signer}), trusted) is not None,
          "a test signer for one tenant is refused")
    check(refused_keys(KeyMap(signer, lambda kid, body, sig: True), trusted) is not None,
          "a verify function that is not TrustedKeys.verify is refused")
    check(refused_keys(KeyMap(signer, TrustedKeys([signer.public_key]).verify), trusted) is not None,
          "TrustedKeys.verify of another instance is refused")
    stranger = TrustedKeys([Ed25519Signer.generate().public_key])
    check(refused_keys(KeyMap(signer, stranger.verify), stranger) is not None,
          "a signer whose own key is not trusted is refused")
    check(refused_keys(KeyMap(signer, trusted.verify), trusted) is None, "the real signer and its trusted keys pass")

    class LookAlike:                               # carries a trusted key id, but is not an Ed25519Signer
        key_id = signer.key_id

        def sign(self, body: bytes) -> bytes:
            return signer.sign(body)

    msg = refused_keys(KeyMap(LookAlike(), trusted.verify), trusted)
    check(msg is not None and "LookAlike" in msg, f"a look-alike signer with a trusted key id is refused ({msg})")

    # retired keys from SEAL_TRUSTED_KEYS_FILE
    old = Ed25519Signer.generate()
    kf = tmp / "trusted.txt"
    kf.write_text(f"# retired 2026-11\n{old.public_key.hex()}  # first key\n\n", encoding="utf-8")
    check(old.key_id in ws10.load_trusted(signer, kf) and signer.key_id in ws10.load_trusted(signer, kf),
          "SEAL_TRUSTED_KEYS_FILE adds retired keys next to the own key")
    kf.write_text("not-hex\n", encoding="utf-8")
    try:
        ws10.load_trusted(signer, kf)
        bad = None
    except ws10.StartupRefused as exc:
        bad = str(exc)
    check(bad is not None and "line 1" in bad, f"a bad line in the trusted-keys file refuses to start ({bad})")

    # --- 8. keygen: once, 0400, never overwritten, never printed ---------------
    kpath = tmp / "seal-key" / "signing-key.pem"
    made, created = keygen.ensure_key(kpath)
    check(created and kpath.exists() and not list(kpath.parent.glob(".*.tmp")),
          "keygen writes the key and leaves no temporary file")
    if POSIX:
        check((kpath.stat().st_mode & 0o777) == 0o400, f"the key file is mode 0400 ({kpath.stat().st_mode & 0o777:o})")
    again_signer, created2 = keygen.ensure_key(kpath)
    check(not created2 and again_signer.key_id == made.key_id, "a second run keeps the existing key")

    class Racy(Path):                              # another run writes the key after the exists() check
        seen = False

        def exists(self, *args: Any, **kwargs: Any) -> bool:
            if self.name == kpath.name and not Racy.seen:
                Racy.seen = True
                return False
            return super().exists(*args, **kwargs)

    before = kpath.read_bytes()
    raced, created3 = keygen.ensure_key(Racy(kpath))
    check(not created3 and raced.key_id == made.key_id and kpath.read_bytes() == before,
          "losing the race to another run never overwrites its key: the existing key is used")
    check(not list(kpath.parent.glob(".*.tmp")), "and the temporary file is removed")
    check(ws10.key_file_problems(kpath) == [], "the keygen file passes main's key-file check")
    env = {"SEAL_KEY_FILE": str(tmp / "seal-key-2" / "signing-key.pem")}
    r = subprocess.run([sys.executable, str(HERE / "keygen.py")], env={**os.environ, **env}, capture_output=True,
                       text=True, timeout=60)
    check(r.returncode == 0 and "key_id=" in r.stdout and "PRIVATE" not in r.stdout + r.stderr,
          f"keygen prints the key id and public key only ({r.returncode}, {r.stdout!r})")
    if POSIX:
        # main's mode check is fed a stat result instead of a real chmod: the test never makes a key
        # file readable by anyone else, and the check only reads st_mode.
        real_stat = os.stat
        loose = str(kpath)

        def loose_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            st = real_stat(path, *args, **kwargs)
            if str(path) != loose:
                return st
            fields = list(st)
            fields[0] = stat.S_IFREG | stat.S_IRUSR | stat.S_IRGRP
            return os.stat_result(fields)

        with mock.patch.object(ws10.os, "stat", loose_stat):
            problems = ws10.key_file_problems(kpath)
        check(any("group or others" in x for x in problems),
              "main refuses a key file with any permission bit for group or others")
    check(ws10.key_file_problems(tmp / "missing.pem") and "keygen" in ws10.key_file_problems(tmp / "missing.pem")[0],
          "a missing key file names the keygen one-shot")
    check(ws10.opensearch_env_problems({"OPENSEARCH_URL": "x", "REDIS_URL": "y"}) != []
          and ws10.opensearch_env_problems({"REDIS_URL": "y"}) == [],
          "an OpenSearch setting in the sealer's environment is a prod problem")

    # --- 9. main as a process: prod refusals (exit 1) and a bad key (exit 2) --
    r = run_main({"FENGARDE_PROFILE": "prod", "BUS_BACKEND": "memory", "OPENSEARCH_URL": "https://os:9200",
                  "SEAL_KEY_FILE": str(kpath), "SEAL_STORE_DIR": str(tmp / "s9")})
    check(r.returncode == 1 and "OpenSearch access" in r.stderr and "OPENSEARCH_URL" in r.stderr,
          f"prod refuses OpenSearch settings in the sealer ({r.returncode}, {r.stderr[-300:]!r})")
    garbage = tmp / "garbage.pem"
    garbage.write_bytes(b"-----BEGIN NOT A KEY-----\n")
    if POSIX:
        os.chmod(garbage, 0o600)
    r = run_main({"BUS_BACKEND": "memory", "SEAL_KEY_FILE": str(garbage), "SEAL_STORE_DIR": str(tmp / "s9")})
    check(r.returncode == ws10.EXIT_REFUSED and "not an Ed25519 private key" in r.stderr,
          f"a key file that is not an Ed25519 key refuses to start with exit 2 ({r.returncode}, {r.stderr[-300:]!r})")
    r = run_main({"BUS_BACKEND": "memory", "SEAL_KEY_FILE": str(kpath), "SEAL_STORE_DIR": str(store)})
    check(r.returncode == ws10.EXIT_REFUSED and ("does not verify" in r.stderr or "is halted" in r.stderr),
          f"a store holding a changed (halted) log refuses to start with exit 2 ({r.returncode}, {r.stderr[-300:]!r})")
    r = run_main({"BUS_BACKEND": "memory", "SEAL_KEY_FILE": str(kpath), "SEAL_STORE_DIR": str(pristine)})
    check(r.returncode in (ws10.EXIT_FATAL, ws10.EXIT_REFUSED)
          and (log_store.tenant_dir(pristine, "acme") / log_store.HALT).exists() or "does not verify" in r.stderr,
          f"the real process on a changed log stops (exit 3 after the background verify, or 2 if the fast open "
          f"already refuses) ({r.returncode}, {r.stderr[-300:]!r})")

    # --- 10. the tick loop survives a failing tick and stops on shutdown -------
    class Flaky:
        calls = 0
        backlog = False

        def tick(self) -> dict:
            Flaky.calls += 1
            if Flaky.calls == 1:
                raise RuntimeError("boom")
            if Flaky.calls >= 3:
                stop.set()
            return {}

    stop = threading.Event()
    t = threading.Thread(target=ws10.tick_loop, args=(Flaky(), stop, 0.01))
    t.start()
    t.join(timeout=10)
    check(not t.is_alive() and Flaky.calls >= 3, f"the tick loop goes on after an error and stops on shutdown ({Flaky.calls})")

    # --- 11. a failed fsync whose cut-back fails too is fatal, never reopened ---
    now[0] = T0
    c = Proc(tmp / "store-cut", signer, now)
    c.service.handle_batch([leaf_msg("acme", "c0")])
    real, fake = failing_fsync(1, 2)                # the batch's sync, then the fsync of the cut
    os.fsync = fake
    try:
        err = c.service.handle_batch([leaf_msg("acme", "c1")])[0]
    finally:
        os.fsync = real
    check(isinstance(getattr(err, "__cause__", None), log_store.LogPoisoned) and c.fatal and "cutting" in c.fatal[0]
          and c.service.counters["poison_reopens"] == 0,
          f"a cut-back that fails is fatal and the log is not reopened ({c.fatal})")
    check(unread(c.bus, svc.TOPIC_RECEIPTS)[1:] == [], "and no receipt goes out for the unsynced leaf")
    c.stop()
    halt = log_store.tenant_dir(tmp / "store-cut", "acme") / log_store.HALT
    check(halt.exists(), "the failed cut-back left HALT in the tenant's directory")
    try:
        lock, _ = ws10.open_sealer(tmp / "store-cut", c.keys)
        lock.release()
        refused = None
    except ws10.StartupRefused as exc:
        refused = str(exc)
    check(refused is not None and "is halted" in refused,
          f"a restart refuses the tenant although the fsync at open would now succeed, so nothing is deduped, "
          f"receipted or signed over the leaf whose write failed ({refused})")
    halt.unlink()                                   # the operator's step, after checking the disk
    c = Proc(tmp / "store-cut", signer, now)
    check(c.sealer.tenant("acme").size == 1, "once the operator removes HALT, the log opens with its fsynced leaf")
    c.stop()

    # --- 12. N1: a duplicate of the oldest remembered leaf plus a new one, window full
    n1 = Proc(tmp / "store-n1", signer, now, dedupe_window=2)
    n1.service.handle_batch([leaf_msg("acme", "a0"), leaf_msg("acme", "a1")])
    unread(n1.bus, svc.TOPIC_RECEIPTS)
    res = n1.service.handle_batch([leaf_msg("acme", "a0"), leaf_msg("acme", "a2")])
    idx = [leaf["leaf_index"] for r in unread(n1.bus, svc.TOPIC_RECEIPTS) for leaf in r["leaves"]]
    check(res == [None, None] and idx == [0, 2] and n1.sealer.tenant("acme").size == 3,
          f"the batch is sealed once and its receipt keeps the evicted duplicate's index ({res}, {idx})")

    # --- 13. N2: a reopen that fails with an I/O error does not escape the batch
    n1.sealer.tenant("acme")._poisoned = "test: acme's disk failed"
    with mock.patch.object(log_store.TenantLog, "_open_dir", autospec=True,     # acme's open fails, not other's
                           side_effect=failing_open_of("acme", log_store.TenantLog._open_dir)):
        res = n1.service.handle_batch([leaf_msg("acme", "a3"), leaf_msg("other", "o1")])
    check(isinstance(getattr(res[0], "__cause__", None), log_store.LogPoisoned) and res[1] is None and not n1.fatal
          and n1.service.counters["reopen_errors"] == 1,
          f"the tenant's message fails (unacked), the other tenant is sealed, the service keeps running ({res})")
    check(n1.service.tick()["errors"] == {}, "the tick skips the tenant that has no open log")
    over(n1, "acme")
    check(n1.service.handle_batch([leaf_msg("acme", "a3")]) == [None] and n1.sealer.tenant("acme").size == 4,
          "the tenant's next message opens its log again and is sealed")
    n1.stop()

    # --- 14. S1: checkpoints go out in order, none skipped, the watermark survives
    pub = tmp / "store-pub"
    s = Proc(pub, signer, now)
    flaky = FlakyBus(s.bus)
    s.service.bus = flaky
    s.service.handle_batch([leaf_msg("acme", "p0")])
    flaky.fail = 10
    now[0] = T0 + 60_000
    s.service.tick()                                # checkpoint 1 written, its publish fails
    s.service.handle_batch([leaf_msg("acme", "p1")])
    now[0] = T0 + 120_000
    s.service.tick()                                # checkpoint 2 written; 1 fails again
    flaky.fail = 1
    now[0] = T0 + 125_000
    out = s.service.tick()                          # 1 fails, 2 would go through: it must wait
    check(out["published"] == 0 and unread(s.bus, svc.TOPIC_CHECKPOINTS) == [],
          f"a failed publish stops the tenant's run: the next checkpoint does not jump the queue ({out})")
    out = s.service.tick()
    check([c["tree_size"] for c in unread(s.bus, svc.TOPIC_CHECKPOINTS)] == [1, 2],
          f"the next tick publishes both, in order ({out})")
    acme_pub = log_store.tenant_dir(pub, "acme") / log_store.PUBLISHED
    check(acme_pub.read_text(encoding="ascii").strip() == "2", "the publish watermark is stored")
    s.service.handle_batch([leaf_msg("acme", "p2")])
    flaky.fail = 10
    now[0] = T0 + 190_000                           # 60 s after p2 arrived (T0 + 125 s)
    out = s.service.tick()                          # checkpoint 3 written, not published
    check(out["written"] == 1 and out["published"] == 0, f"checkpoint 3 is written but not published ({out})")
    s.stop()
    s = Proc(pub, signer, now)
    check([c["tree_size"] for c in unread(s.bus, svc.TOPIC_CHECKPOINTS)] == [] and s.service.tick()["written"] == 0
          and [c["tree_size"] for c in unread(s.bus, svc.TOPIC_CHECKPOINTS)] == [3],
          "after a restart exactly the checkpoint that never went out is published")
    s.stop()
    acme_pub.unlink()
    s = Proc(pub, signer, now)
    s.service.tick()
    check([c["tree_size"] for c in unread(s.bus, svc.TOPIC_CHECKPOINTS)] == [1, 2, 3],
          "a missing watermark republishes every stored checkpoint (ws3 is idempotent)")
    s.stop()

    # --- 15. an fsync that fails at open refuses to start ----------------------
    real, fake = failing_fsync(1)                   # the tail record, written again at open
    os.fsync = fake
    try:
        ws10.open_sealer(pub, KeyMap(signer, ws10.load_trusted(signer).verify))
        refused = None
    except ws10.StartupRefused as exc:
        refused = str(exc)
    finally:
        os.fsync = real
    check(refused is not None and "Input/output error" in refused,
          f"a log whose fsync fails at open is not used: exit 2, tried again at the next start ({refused})")
    real_lstat = os.lstat

    def eio_on_halt(path: Any, *a: Any, **kw: Any) -> os.stat_result:
        if Path(path).name == log_store.HALT:
            raise OSError(5, "Input/output error")
        return real_lstat(path, *a, **kw)

    with mock.patch.object(os, "lstat", eio_on_halt):
        try:
            lock, _ = ws10.open_sealer(pub, KeyMap(signer, ws10.load_trusted(signer).verify))
            lock.release()
            refused = None
        except ws10.StartupRefused as exc:
            refused = str(exc)
    check(refused is not None and "reading the store failed" in refused,
          f"an I/O error while checking for HALT refuses to start (StartupRefused, exit 2), no traceback ({refused})")
    lock, _ = ws10.open_sealer(pub, KeyMap(signer, ws10.load_trusted(signer).verify))
    lock.release()                                  # the refusal released the store lock
    check(ws10.MAX_REDELIVERIES == sys.maxsize,
          "fail closed: the runner never dead-letters a valid seal.leaves message after failed deliveries")

    for part in (tenant_file_checks, held_checks, first_message_checks, checkpoint_line_checks,
                 failing_write_checks, now_and_then_checks, in_turn_checks, reopen_retry_checks):
        part(tmp / part.__name__, signer, now)

    if FAILS:
        print(f"[FAIL] ws10 poison/restart: {len(FAILS)} check(s) failed")
        for f in FAILS:
            print("  -", f)
        sys.exit(1)
    print("[OK] ws10 poison/restart: failed fsync -> not acked, no receipt, cut back, reopened, redelivery "
          "appended and fsynced again; failed cut-back fatal, HALT refuses restarts; tick poison reopened; "
          "reopen I/O error contained; "
          "changed log on reopen -> fatal, nothing acked; checkpoints in order, watermark across restarts; "
          "evicted duplicate in a batch; fsync at open; I/O error at startup refused; fail closed; "
          "one writer per store; DN-7 allow-list; "
          "keygen once, 0400, never printed; prod refuses OpenSearch settings; bad key exit 2; tick loop survives; "
          "a failed first tenant file does not block; durable = held; a checkpoint line rewritten at open; "
          "a first message only creates a log")


if __name__ == "__main__":
    main()
