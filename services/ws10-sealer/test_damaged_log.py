"""WS-10: one customer's log is damaged, cannot be read, or was left half-written
by a crash, and the others go on (zero infra).

A store of three tenants. Each case changes, hides or breaks files of `bob` only,
before a start or while the sealer runs, and then sends a document for each
tenant and lets the checkpoint tick run. `ann` and `cat` must be sealed as if
nothing had happened. What must happen to `bob`:

- `stopped`: damage. Nothing is appended, signed or published for this log, no
  new log is begun, its files stay as they are (a `HALT` may be added), its
  messages wait, and that is shown. Still so after a restart.
- `waits`: an error of the system, which says nothing about the log. The same,
  but the log is opened again when the error is gone, without a restart.
- `sealed`: what a crash leaves, and data that WS-10 derives again.

Run: python services/ws10-sealer/test_damaged_log.py [--table]
`--table` prints what happened in each case; it also runs against an older WS-10.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import os
import shutil
import signal
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import seal_tiles as st  # noqa: E402
from shared import sealing, tail_record  # noqa: E402
from shared.bus import Bus  # noqa: E402

import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import main as ws10  # noqa: E402
import sealer as sl  # noqa: E402
import service as svc  # noqa: E402
import tail_copy  # noqa: E402
import tail_file  # noqa: E402
from fault_disk import accept, close_logs, temp_store  # noqa: E402

FAILS: list[str] = []
T0 = 1_750_000_000_000
SIGNER = its.InsecureTestSigner(b"deployment-key")
KEYS = sl.KeyMap(SIGNER, its.verifier(SIGNER))
TENANTS = ("ann", "bob", "cat")
OTHERS = ("ann", "cat")
POSIX = os.name != "nt"
TAIL = tail_file.TAIL
STUCK_S = 20                      # a case that takes longer hangs


def check(cond: Any, msg: str) -> bool:
    if not cond:
        FAILS.append(msg)
    return bool(cond)


def leaf_msg(tenant: str, doc_id: str) -> dict:
    return {"v": 1, "tenant_id": tenant, "doc_type": "event", "doc_id": doc_id,
            "doc_sha256": hashlib.sha256(f"{tenant}/{doc_id}".encode()).hexdigest(), "recorded_at_ms": T0}


def leaf_input(tenant: str, doc_id: str) -> bytes:
    m = leaf_msg(tenant, doc_id)
    return sealing.doc_leaf_input(tenant, "event", doc_id, m["doc_sha256"])


def tdir(root: Path, tenant: str = "bob") -> Path:
    return log_store.tenant_dir(root, tenant)


def files_of(d: Path) -> dict[str, bytes]:
    """The regular files of a directory; `HALT` and what WS-10 derives left out."""
    if not d.is_dir():
        return {}
    skip = (log_store.HALT, log_store.NODES, log_store.PUBLISHED)
    return {p.name: p.read_bytes() for p in sorted(d.iterdir())
            if not p.is_symlink() and p.is_file() and p.name not in skip}


class Stuck(BaseException):
    """The case did not come back."""


@contextlib.contextmanager
def time_limit(seconds: int) -> Iterator[None]:
    """A read of a FIFO never returns: `Stuck` after a while (POSIX, main thread)."""
    if not POSIX or threading.current_thread() is not threading.main_thread():
        yield
        return

    def stuck(*_: Any) -> None:
        raise Stuck
    before = signal.signal(signal.SIGALRM, stuck)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)


class World:
    """A sealer on a store, with what it sent."""

    def __init__(self, root: Path, copy: Path | None = None, tenants: Any = None):
        self.root, self.copy, self.allowed = root, copy, tenants
        self.now = T0
        self.sealer: sl.Sealer | None = None
        self.service: Any = None
        self.fatal: list[str] = []
        self.bus = Bus()

    def start(self) -> str:
        """"" once the sealer runs and has verified what it holds, or why it does not."""
        self.stop()
        self.fatal = []
        real = sl.Sealer
        try:
            with mock.patch.object(ws10, "Sealer", lambda *a, **kw: real(*a, allow_test_signer=True, **kw)):
                self.lock, self.sealer = ws10.open_sealer(self.root, KEYS, copy=self.copy)
        except ws10.StartupRefused as exc:
            return str(exc)
        self.service = svc.SealerService(self.sealer, self.bus, clock=lambda: self.now, on_fatal=self.fatal.append,
                                         tenants=self.allowed)
        self.service.verify_all()
        return ""

    def stop(self) -> None:
        if self.sealer is not None:
            self.sealer.close()
            self.lock.release()
            self.sealer = self.service = None

    def send(self, *msgs: dict) -> list[Exception | None]:
        return self.service.handle_batch(list(msgs))

    def tick(self) -> dict:
        self.now += 60_000
        return self.service.tick()

    def taken(self, topic: str) -> list[dict]:
        msgs = list(self.bus.consume(topic, group="reader"))
        for m in msgs:
            self.bus.ack(m, group="reader")
        return [m.payload for m in msgs]

    def outcome(self, doc_id: str) -> dict[str, str]:
        """One document for each tenant and a tick; tenant -> "sealed" (acked, with a
        receipt, and under a published checkpoint) or what is missing."""
        self.taken(svc.TOPIC_RECEIPTS)
        self.taken(svc.TOPIC_CHECKPOINTS)
        errs = dict(zip(TENANTS, self.send(*(leaf_msg(t, doc_id) for t in TENANTS))))
        ticked = ""
        try:
            self.tick()
        except Exception as exc:  # noqa: BLE001 -- the loop in main.py logs it and goes on
            ticked = f"the tick failed: {exc!r}"
        receipts = {r["tenant_id"] for r in self.taken(svc.TOPIC_RECEIPTS) if any(x["id"] == doc_id for x in r["leaves"])}
        signed = {c["tenant_id"] for c in self.taken(svc.TOPIC_CHECKPOINTS)}
        out = {}
        for t in TENANTS:
            err = errs[t]
            if err is not None:
                out[t] = f"not acked ({type(err).__name__})"
            elif t not in receipts:
                out[t] = "acked without a receipt"
            else:
                out[t] = "sealed" if t in signed else f"no checkpoint {ticked}".strip()
        return out


def build(root: Path, copy: Path | None) -> None:
    """Three logs with two checkpoints each, and two leaves that wait for a third."""
    if copy is not None:
        copy.mkdir()
        tail_copy.write_mark(copy)
    w = World(root, copy)
    assert not w.start()
    for batch in (("a", "b", "c"), ("d", "e"), ("f", "g")):
        assert w.send(*(leaf_msg(t, x) for t in TENANTS for x in batch)) == [None] * (3 * len(batch))
        if "f" not in batch:
            w.tick()
    w.stop()


@contextlib.contextmanager
def broken(at: Path, number: int) -> Iterator[None]:
    """Every new look at `at`, or at anything below it, fails with this error. What is
    open already goes on."""
    top = str(at)

    def failing(call: Callable[..., Any]) -> Callable[..., Any]:
        def look(path: Any = ".", *a: Any, **kw: Any) -> Any:
            if not isinstance(path, int) and (str(path) == top or str(path).startswith(top + os.sep)):
                raise OSError(number, os.strerror(number), str(path))
            return call(path, *a, **kw)
        return look
    with mock.patch("builtins.open", failing(open)), mock.patch.object(io, "open", failing(io.open)), \
            mock.patch.object(os, "stat", failing(os.stat)), mock.patch.object(os, "lstat", failing(os.lstat)), \
            mock.patch.object(os, "listdir", failing(os.listdir)), mock.patch.object(os, "scandir", failing(os.scandir)):
        yield


# --- what is done to bob's files ----------------------------------------------------------------------

def flip(name: str, at: int) -> Callable[[Path], None]:
    """Change one byte."""
    def do(d: Path) -> None:
        b = bytearray((d / name).read_bytes())
        b[at] ^= 1
        (d / name).write_bytes(bytes(b))
    return do


def cut(name: str, n: int) -> Callable[[Path], None]:
    """Remove the last `n` bytes."""
    def do(d: Path) -> None:
        os.truncate(d / name, (d / name).stat().st_size - n)
    return do


def remove(*names: str) -> Callable[[Path], None]:
    def do(d: Path) -> None:
        for name in names:
            (d / name).unlink()
    return do


def put(name: str, data: bytes) -> Callable[[Path], None]:
    def do(d: Path) -> None:
        (d / name).write_bytes(data)
    return do


def add(name: str, data: bytes) -> Callable[[Path], None]:
    def do(d: Path) -> None:
        with open(d / name, "ab") as f:
            f.write(data)
    return do


def instead(name: str, make: Callable[[Path], Any]) -> Callable[[Path], None]:
    """Something else under the name of a file."""
    def do(d: Path) -> None:
        with contextlib.suppress(FileNotFoundError):
            (d / name).unlink()
        make(d / name)
    return do


def link_to_itself(p: Path) -> None:
    p.symlink_to(p.name)


def dir_as_file(d: Path) -> None:
    shutil.rmtree(d)
    d.write_bytes(b"x")


def dir_upper_case(d: Path) -> None:
    d.rename(d.with_name(d.name.upper()))


def earlier_line(d: Path) -> None:
    """The last checkpoint line becomes a copy of the first."""
    lines = (d / st.CHECKPOINTS).read_bytes().splitlines(True)
    (d / st.CHECKPOINTS).write_bytes(lines[0] * len(lines))


def older_record(d: Path) -> None:
    """Only the older of the two records is left."""
    b = (d / TAIL).read_bytes()
    slots = [b[:tail_record.SLOT_SIZE], b[tail_record.SLOT_SIZE:]]
    recs = [tail_record.parse_slot(s).record for s in slots]
    new = max(range(2), key=lambda i: recs[i].seq if recs[i] else -1)       # type: ignore[union-attr]
    slots[new] = bytes(tail_record.SLOT_SIZE)
    (d / TAIL).write_bytes(b"".join(slots))


def record(held: log_store.Held, seq: int = 1, tenant: str = "bob") -> bytes:
    rec = tail_record.TailRecord(tenant, log_store.STORE_KIND, SIGNER.key_id, seq, held)
    return tail_record.encode_slot(rec, SIGNER.sign(tail_record.signed_bytes(rec)))


def held_now(d: Path) -> log_store.Held:
    b = (d / TAIL).read_bytes()
    recs = [tail_record.parse_slot(b[i:i + tail_record.SLOT_SIZE]).record for i in (0, tail_record.SLOT_SIZE)]
    return max((r for r in recs if r is not None), key=lambda r: r.seq).held


def copy_of_itself(d: Path) -> None:
    put("t", (d / TAIL).read_bytes())(d)
    os.replace(d / "t", d / TAIL)


def torn_batch(d: Path) -> None:
    """A batch of two that ended inside its second leaf."""
    n = (d / st.LEAVES).stat().st_size // 32
    docs = [leaf_input("bob", "x"), leaf_input("bob", "y")]
    add(st.INPUTS, st.input_line(n, docs[0]) + st.input_line(n + 1, docs[1])[:20])(d)
    add(st.LEAVES, sealing.leaf_hash(docs[0]) + b"torn")(d)


# What a start finds. (what, what is done to bob's directory, what must happen to bob)
START: list[tuple[str, Callable[[Path], Any], str]] = [
    ("a leaf under a checkpoint changed", flip(st.LEAVES, 5), "stopped"),
    ("a waiting leaf changed", flip(st.LEAVES, 6 * 32), "stopped"),
    ("the last leaf cut off", cut(st.LEAVES, 32), "stopped"),
    ("leaves.bin missing", remove(st.LEAVES), "stopped"),
    ("leaves.bin empty", put(st.LEAVES, b""), "stopped"),
    ("the last input line cut off", cut(st.INPUTS, 10), "stopped"),
    ("the header of inputs.log changed", flip(st.INPUTS, 1), "stopped"),
    ("inputs.log missing", remove(st.INPUTS), "stopped"),
    ("the last checkpoint line cut off", cut(st.CHECKPOINTS, 10), "stopped"),
    ("the last checkpoint line replaced by an earlier one", earlier_line, "stopped"),
    ("checkpoints.jsonl missing", remove(st.CHECKPOINTS), "stopped"),
    ("checkpoints.jsonl is one line of 1 MB", put(st.CHECKPOINTS, b"x" * 1_000_000), "stopped"),
    ("a map record changed", flip(st.MAP, 40), "stopped"),
    ("map.bin missing", remove(st.MAP), "stopped"),
    ("tail.sig missing", remove(TAIL), "stopped"),
    ("tail.sig all zeros", put(TAIL, bytes(tail_record.FILE_SIZE)), "stopped"),
    ("tail.sig cut", cut(TAIL, 1), "stopped"),
    ("tail.sig holds only the record before the last checkpoint", older_record, "older record"),
    ("the tenant file missing", remove(log_store.TENANT_FILE), "stopped"),
    ("the tenant file names another tenant", put(log_store.TENANT_FILE, b"zoe"), "stopped"),
    ("the tenant file is no text", put(log_store.TENANT_FILE, b"\xff\xfe"), "stopped"),
    ("HALT", put(log_store.HALT, b"a reason\n"), "stopped"),
    ("HALT, empty: the crash came before its reason", put(log_store.HALT, b""), "stopped"),
    ("a file in place of the directory", dir_as_file, "stopped"),
    ("the directory's name in upper case", dir_upper_case, "stopped"),
    *((f"a directory in place of {name}", instead(name, Path.mkdir), "stopped")
      for name in (st.LEAVES, st.INPUTS, st.CHECKPOINTS, st.MAP, st.CATCHUP, TAIL, log_store.TENANT_FILE)),
    # derived, or a hint
    ("a node changed", flip(log_store.NODES, 3), "sealed"),
    ("nodes.bin missing", remove(log_store.NODES), "sealed"),
    ("published missing", remove(log_store.PUBLISHED), "sealed"),
    ("published half-written", put(log_store.PUBLISHED, b""), "sealed"),
    ("published is no number", put(log_store.PUBLISHED, b"\xff"), "sealed"),
    # what a crash leaves
    ("a batch that ended inside a leaf", torn_batch, "sealed"),
    ("half a checkpoint line more", add(st.CHECKPOINTS, b'{"body":"'), "sealed"),
    ("half a catch-up line", add(st.CATCHUP, b"3 [torn"), "sealed"),
    ("half a map record more", add(st.MAP, b"torn"), "sealed"),
    ("an empty .tail.sig.new", put(f".{TAIL}.new", b""), "sealed"),
    ("half a .tail.sig.new", lambda d: put(f".{TAIL}.new", (d / TAIL).read_bytes()[:300])(d), "sealed"),
    (".tail.sig.new with an earlier record", lambda d: put(f".{TAIL}.new", record(log_store.EMPTY_LOG).ljust(
        tail_record.FILE_SIZE, b"\0"))(d), "sealed"),
    ("half a .tenant.new", put(f".{log_store.TENANT_FILE}.new", b"bo"), "sealed"),
    ("half a .inputs.log.new", put(f".{st.INPUTS}.new", st.INPUTS_HEADER[:4]), "sealed"),
    ("half a .nodes.bin.rebuild", lambda d: put(f".{log_store.NODES}.rebuild", (d / log_store.NODES).read_bytes()[:40])(d),
     "sealed"),
]
if POSIX:
    START += [
        *((f"a FIFO in place of {name}", instead(name, os.mkfifo), "stopped")
          for name in (st.LEAVES, st.INPUTS, st.CHECKPOINTS, st.MAP, TAIL, log_store.TENANT_FILE, log_store.HALT)),
        ("a FIFO in place of nodes.bin", instead(log_store.NODES, os.mkfifo), "stopped"),
        ("a FIFO in place of published", instead(log_store.PUBLISHED, os.mkfifo), "stopped"),
        ("a link to itself in place of leaves.bin", instead(st.LEAVES, link_to_itself), "stopped"),
        ("a link to nothing in place of HALT", lambda d: (d / log_store.HALT).symlink_to("gone"), "stopped")]

# The same while the sealer runs. (what, the change, who notices: a batch, the tick or the periodic verify)
RUNNING: list[tuple[str, Callable[[Path], Any], str, str]] = [
    ("a leaf under a checkpoint changed", flip(st.LEAVES, 5), "verify", "stopped"),
    ("a waiting leaf changed", flip(st.LEAVES, 6 * 32), "tick", "stopped"),
    ("leaves.bin one byte longer", add(st.LEAVES, b"x"), "batch", "sealed"),
    ("the last leaf cut off", cut(st.LEAVES, 32), "batch", "stopped"),
    ("leaves.bin missing", remove(st.LEAVES), "batch", "stopped"),
    ("inputs.log missing", remove(st.INPUTS), "batch", "stopped"),
    ("a waiting input line changed", flip(st.INPUTS, -20), "tick", "stopped"),
    ("a map record changed", lambda d: put(st.MAP, bytes(len((d / st.MAP).read_bytes())))(d), "tick", "stopped"),
    ("map.bin missing", remove(st.MAP), "tick", "stopped"),
    ("checkpoints.jsonl missing", remove(st.CHECKPOINTS), "verify", "stopped"),
    ("a checkpoint line changed", flip(st.CHECKPOINTS, 30), "verify", "stopped"),
]
if POSIX:  # Windows does not let anybody remove or replace a file that WS-10 holds open
    RUNNING += [
        ("tail.sig replaced by a copy of itself", copy_of_itself, "batch", "stopped"),
        ("tail.sig missing", remove(TAIL), "batch", "stopped"),
        ("the whole directory gone", lambda d: shutil.rmtree(d), "batch", "stopped"),
    ]
    RUNNING += [(f"a FIFO in place of {name}, found by the {who}", instead(name, os.mkfifo), who, "stopped")
                for name in (st.LEAVES, st.INPUTS, st.MAP, st.CHECKPOINTS) for who in ("batch", "tick", "verify")]


class Row:
    """What one case did."""

    def __init__(self, started: str = ""):
        self.started = started
        self.after: dict[str, str] = {}

    def __str__(self) -> str:
        if self.started:
            return f"no start at all: {self.started}"
        rest = {self.after.get(t, "?") for t in OTHERS}
        return f"bob: {self.after.get('bob', '?')}; the others: {' / '.join(sorted(rest))}"


def run_start(w: World) -> Row:
    try:
        with time_limit(STUCK_S):
            row = Row(w.start())
            if not row.started:
                w.outcome("h")
                row.after = w.outcome("i")
    except Stuck:
        row = Row("it hangs")
    except Exception as exc:  # noqa: BLE001 -- an older WS-10
        row = Row(f"it ends with {exc!r}")
    return row


def run_running(w: World, change: Callable[[Path], Any], who: str) -> Row:
    row = Row()
    try:
        with time_limit(STUCK_S):
            assert not w.start()
            change(tdir(w.root))
            if who == "verify":
                w.service.verify_all(periodic=True)
            elif who == "tick":
                w.tick()
            w.outcome("h")
            w.service.verify_all()
            row.after = w.outcome("i")
    except Stuck:
        row.after = {t: "it hangs" for t in TENANTS}
    except Exception as exc:  # noqa: BLE001 -- an older WS-10
        row.after = {t: f"it ends with {exc!r}" for t in TENANTS}
    return row


class Stores:
    """The store, with and without a second copy, built once and copied for each case."""

    def __init__(self, tmp: Path):
        self.tmp, self.n = tmp, 0
        build(tmp / "plain", None)
        build(tmp / "with", tmp / "with-copy")

    def world(self, copy: bool, tenants: Any = None) -> World:
        self.n += 1
        root = Path(shutil.copytree(self.tmp / ("with" if copy else "plain"), self.tmp / f"case-{self.n}"))
        place = Path(shutil.copytree(self.tmp / "with-copy", self.tmp / f"case-{self.n}-copy")) if copy else None
        return World(root, place, tenants)


def table(stores: Stores) -> None:
    for copy in (False, True):
        print(f"\n## a start{', with a second copy' if copy else ''}")
        for what, change, must in START:
            w = stores.world(copy)
            change(tdir(w.root))
            print(f"{what} | {str(run_start(w))[:230]} | must be: {must}")
            with contextlib.suppress(Exception):
                w.stop()
    print("\n## while it runs")
    for what, change, who, must in RUNNING:
        w = stores.world(False)
        print(f"{what} ({who}) | {run_running(w, change, who)} | must be: {must}")
        with contextlib.suppress(Exception):
            w.stop()


# --- the checks ---------------------------------------------------------------------------------------

def only_bob_stopped(w: World, who: str, *, halted: bool = True) -> None:
    """Nothing for bob, all for the others, and it is shown."""
    s = w.service
    check(not w.fatal and s.health(5.0) is None, f"{who}: the service goes on ({w.fatal})")
    found = [(x.name, x.halted) for x in s.sealer.stopped()]
    check(found == [(tdir(w.root).name, halted)], f"{who}: only this log is stopped ({found})")
    want = {"tenants_halted": int(halted), "tenants_unreadable": int(not halted)}
    health, m = s.health_info(), s.metrics()
    check(health["ingesting"] and not health["vouching"] and {k: health[k] for k in want} == want == {k: m[k] for k in want}
          and not m["vouching"], f"{who}: /health and /metrics show it ({health})")
    check("bob" not in repr(health) + repr(m), f"{who}: they do not name the tenant")
    check(s.sealer.tenants() == list(OTHERS), f"{who}: the others are open")


def waits(got: str) -> bool:
    return got == "not acked (LogStopped)"


def check_starts(stores: Stores) -> None:
    for copy in (False, True):
        for what, change, must in START:
            who = f"start{' with a copy' if copy else ''}: {what}"
            w = stores.world(copy)
            d = tdir(w.root)
            change(d)
            if must == "older record" or (copy and what in ("tail.sig missing", "tail.sig all zeros")):
                must = "sealed"                  # a crash can leave the first; the copy has the record of the others
            before, names = files_of(d), sorted(p.name for p in w.root.iterdir())
            row = run_start(w)
            check(not row.started and all(row.after.get(t) == "sealed" for t in OTHERS), f"{who}: the others are sealed ({row})")
            if row.started:
                continue
            if must == "sealed":
                check(row.after["bob"] == "sealed" and not w.sealer.stopped(),    # type: ignore[union-attr]
                      f"{who}: so is this one ({row})")
                left = [p.name for p in d.iterdir() if p.name in log_store.LEFTOVERS]
                check(left == [], f"{who}: no leftover ({left})")
                check(all(r == "ok" for r in w.service.verify_all(periodic=True).values()), f"{who}: a full verify passes")
            else:
                check(waits(row.after["bob"]), f"{who}: its messages wait ({row})")
                only_bob_stopped(w, who)
                check(files_of(d) == before, f"{who}: its files stay as they are")
                now = sorted(p.name for p in w.root.iterdir())
                check([n for n in now if n not in names and not n.startswith(".")] == [], f"{who}: no new log ({now})")
                again = w.start()
                check(not again and waits(w.outcome("j")["bob"]) and files_of(d) == before, f"{who}: so after a restart ({again})")
            w.stop()


def check_running(stores: Stores) -> None:
    for what, change, how, must in RUNNING:
        who = f"running: {what}"
        w = stores.world(False)
        row = run_running(w, change, how)
        check(all(row.after[t] == "sealed" for t in OTHERS), f"{who}: the others are sealed ({row})")
        if must == "sealed":
            check(row.after["bob"] == "sealed", f"{who}: so is this one ({row})")
        else:
            check(waits(row.after["bob"]), f"{who}: its messages wait ({row})")
            only_bob_stopped(w, who)
        w.stop()


def check_names(stores: Stores) -> None:
    """`check_files` by itself: each name that WS-10 uses, and everything that is no regular file."""
    def verdict(d: Path) -> str:
        try:
            log_store.check_files(d)
        except log_store.LogIntegrityError as exc:
            return str(exc)
        return ""
    d = stores.tmp / "names \u00e9"
    d.mkdir()
    check(verdict(d) == "" and verdict(d / "gone") == "", "names: an empty directory and none at all are no damage")
    (d / "plain").write_bytes(b"")
    (d / "other").mkdir()                        # not a name of WS-10
    kinds: dict[str, Callable[[Path], Any]] = {"a directory": Path.mkdir}
    if POSIX:
        kinds |= {"a FIFO": lambda p: os.mkfifo(p), "a link to a file": lambda p: p.symlink_to("plain"),
                  "a link to nothing": lambda p: p.symlink_to("gone"),
                  "a link to itself": link_to_itself}
    names = (*log_store.LOG_FILES, *log_store.LEFTOVERS)
    for name in names:
        (d / name).write_bytes(b"x")
    check(verdict(d) == "" and len(set(names)) == 13, f"names: 13 regular files are no damage ({verdict(d)})")
    for name in names:
        for what, make in kinds.items():
            (d / name).unlink()
            make(d / name)
            check(verdict(d) == f"{d / name} is not a regular file", f"names: {what} in place of {name} ({verdict(d)!r})")
            if what == "a directory":
                (d / name).rmdir()
            else:
                (d / name).unlink()
            (d / name).write_bytes(b"x")
    if POSIX:
        check(verdict(d / "plain") == f"{d / 'plain'} is not a directory", "names: a file in place of the directory")


def check_all_bad(stores: Stores) -> None:
    """Not one good log: refused, and a running service stops, as with one tenant."""
    w = stores.world(False)
    for t in TENANTS:
        flip(TAIL, 100)(tdir(w.root, t))
        put(TAIL, b"")(tdir(w.root, t))
    said = w.start()
    check("does not verify" in said, f"every log damaged: no start ({said})")
    w = stores.world(False)
    assert not w.start()
    for n, t in enumerate(TENANTS):
        check(not w.fatal, f"{n} logs halted: the service goes on ({w.fatal})")
        remove(st.LEAVES)(tdir(w.root, t))
        w.send(leaf_msg(t, "h"))
    check(len(w.fatal) == 1 and w.service.health(5.0) is not None, f"the last log halted: the service stops ({w.fatal})")
    w.stop()
    w = stores.world(False)                      # without the marker nothing says that the damage is only one log's
    (w.root / tail_file.MARKER).unlink()
    flip(st.LEAVES, 6 * 32)(tdir(w.root))
    before = {t: files_of(tdir(w.root, t)) for t in TENANTS}
    check(w.start() != "" and {t: files_of(tdir(w.root, t)) for t in TENANTS} == before,
          "no marker and one damaged log: the start is refused and changes nothing")


def check_more_in_a_leftover(stores: Stores) -> None:
    """`.tail.sig.new` with a valid record that says more than the log holds."""
    for copy in (False, True):
        w = stores.world(copy)
        d = tdir(w.root)
        held = held_now(d)
        more = held._replace(size=held.size + 1, inputs_bytes=held.inputs_bytes + 100)
        put(f".{TAIL}.new", record(more, 9).ljust(tail_record.FILE_SIZE, b"\0"))(d)
        before = files_of(d)
        row = run_start(w)
        check(waits(row.after.get("bob", "")) and files_of(d) == before, f"a leftover says more than the log: stopped ({row})")
        only_bob_stopped(w, "a leftover says more")
        w.stop()
        whole = record(more, 9).ljust(tail_record.FILE_SIZE, b"\0")
        broken_one = whole.replace(b'"seq":9', b'"seq":8')
        assert broken_one != whole
        for name, data in ((f".{TAIL}.new", broken_one), (f".{TAIL}.new", broken_one.rstrip(b"\0")),
                           (f".{TAIL}.new", record(held_now(d), 9, "zoe")), (f".{TAIL}.new", b"something else"),
                           (f".{log_store.TENANT_FILE}.new", b"zoe"), (f".{log_store.NODES}.rebuild", b"x" * 64)):
            w = stores.world(copy)
            put(name, data)(tdir(w.root))
            row = run_start(w)
            check(row.after.get("bob") == "sealed" and (tdir(w.root) / name).read_bytes() == data,
                  f"{name} is not what a crash leaves: not used, kept ({row})")
            said = w.sealer.tenant("bob")                                         # type: ignore[union-attr]
            check(any(x.startswith(f"{name}: ") for x in said.strange) and not said.repairs,
                  f"and said ({said.strange}, {said.repairs})")
            w.stop()


def check_read_errors(stores: Stores) -> None:
    """An error of the system is no verdict: nothing is written, and the log is opened
    again without a restart once the error is gone."""
    names = ("", st.LEAVES, st.INPUTS, st.CHECKPOINTS, st.MAP, st.CATCHUP, TAIL, log_store.TENANT_FILE, log_store.HALT)
    for number in (errno.EACCES, errno.EIO):
        for copy in (False, True):
            for name in names:
                who = f"{errno.errorcode[number]} at {name or 'the directory'}{' with a copy' if copy else ''}"
                w = stores.world(copy)
                d = tdir(w.root)
                before = files_of(d)
                with broken(d / name if name else d, number):
                    row = run_start(w)
                    if not check(not row.started, f"{who}: the start is not refused ({row})"):
                        continue
                    check(all(row.after[t] == "sealed" for t in OTHERS), f"{who}: the others are sealed ({row})")
                    check(waits(row.after["bob"]), f"{who}: its messages wait ({row})")
                    if not w.sealer.awaiting_reopen():                            # type: ignore[union-attr]
                        only_bob_stopped(w, who, halted=False)
                check(files_of(d) == before and not (d / log_store.HALT).exists(), f"{who}: nothing is written, no HALT")
                w.service._backoff.clear()
                w.service.verify_all()
                w.service.verify_all()
                got = w.outcome("k")
                check(set(got.values()) == {"sealed"} and w.service.vouching(), f"{who}: sealed when it is gone ({got})")
                w.stop()
    # the damage behind a read error is found by the retry
    w = stores.world(False)
    flip(TAIL, 100)(tdir(w.root))
    put(TAIL, b"")(tdir(w.root))
    with broken(tdir(w.root), errno.EIO):
        w.start()
    w.service._backoff.clear()
    w.service.verify_all()
    only_bob_stopped(w, "damage behind a read error")
    w.stop()
    # nothing is there any more at the retry, and no second copy knows better: a new log, and a line that says so
    w = stores.world(False)
    with broken(tdir(w.root), errno.EIO):
        w.start()
    shutil.rmtree(tdir(w.root))
    tdir(w.root).mkdir()
    w.service._backoff.clear()
    told: list[str] = []
    with mock.patch.object(svc._log, "warn", lambda text, **kw: told.append(f"{text} {kw}")):
        w.service.verify_all()
    check(any("holds no entries now" in x and w.sealer is not None and tdir(w.root).name in x for x in told),
          f"an empty directory at the retry is said ({told})")
    w.stop()
    # too many open files say nothing about one log
    w = stores.world(False)
    before = files_of(tdir(w.root))
    with broken(tdir(w.root), errno.EMFILE):
        said = w.start()
    check("too many open files" in said and files_of(tdir(w.root)) == before, f"EMFILE at a start: refused ({said})")
    # while it runs: the batch, the checkpoint and the publishing of this tenant fail, and only its own
    for name in (st.LEAVES, st.INPUTS, st.CHECKPOINTS, st.MAP, TAIL):
        for number in (errno.EACCES, errno.EIO, errno.EMFILE):
            who = f"running, {errno.errorcode[number]} at {name}"
            w = stores.world(False)
            assert not w.start()
            with broken(tdir(w.root) / name, number):
                w.outcome("h")
                w.service.verify_all(periodic=True)
                got = w.outcome("i")
                check(all(got[t] == "sealed" for t in OTHERS) and not w.fatal, f"{who}: the others are sealed ({got})")
                check(not w.sealer.stopped(), f"{who}: no verdict")               # type: ignore[union-attr]
            w.service._backoff.clear()
            w.service.verify_all()
            w.service.verify_all()
            w.outcome("k")
            got = w.outcome("l")
            if not check(set(got.values()) == {"sealed"} and w.service.vouching(), f"{who}: sealed when it is gone ({got}, "
                         f"{[x.reason for x in w.sealer.stopped()]})"):           # type: ignore[union-attr]
                continue
            check(w.send(leaf_msg("bob", "h"), leaf_msg("bob", "i")) == [None, None], f"{who}: what waited is sealed")
            size = w.sealer.tenant("bob").size                                    # type: ignore[union-attr]
            check(size == w.sealer.tenant("ann").size, f"{who}: each document once ({size})")    # type: ignore[union-attr]
            w.stop()


def check_said(stores: Stores) -> None:
    """The error line: at once, every hour, with the tenant, the reason and what to do."""
    lines: list[dict] = []
    w = stores.world(False)
    put(log_store.HALT, b"a reason\n")(tdir(w.root))
    with mock.patch.object(svc._log, "error", lambda text, **kw: lines.append({"text": text, **kw})):
        assert not w.start()
        for _ in range(119):
            w.tick()
    said = [x for x in lines if "NOT SEALED" in x["text"]]
    check(len(said) == 2 and "bob" in said[0]["tenant"] and "a reason" in said[0]["reason"] and said[0]["directory"] and said[0]["do"],
          f"said at once and every hour ({len(said)}, {said[:1]})")
    w.stop()


def check_repair(stores: Stores) -> None:
    """The files put back and a restart: every document of the waiting messages is sealed."""
    w = stores.world(False)
    d = tdir(w.root)
    good = (d / st.LEAVES).read_bytes()
    flip(st.LEAVES, 6 * 32)(d)
    assert not w.start()
    check(waits(w.outcome("h")["bob"]), "damaged")
    (d / st.LEAVES).write_bytes(good)
    check(waits(w.outcome("i")["bob"]), "put back while it runs: a verdict stays until a restart")
    assert not w.start()
    got = w.send(leaf_msg("bob", "h"), leaf_msg("bob", "i"))
    check(got == [None, None] and w.sealer.tenant("bob").size == 9, f"put back and restarted: sealed ({got})")    # type: ignore[union-attr]
    w.stop()


# --- catch-up records -----------------------------------------------------------------------------------

def catchup_msg(tenant: str, index: int, doc_id: str) -> dict:
    m = leaf_msg(tenant, doc_id)
    return {**m, "leaf_index": index}


def old_log(root: Path) -> list[dict]:
    """A log of bob whose first five leaves have no input; the records that bring them,
    in falling order as WS-3 sends them."""
    s = sl.Sealer(root, KEYS, allow_test_signer=True)
    s.append("bob", [leaf_input("bob", f"c{i}") for i in range(5)], T0)
    s.append("ann", [leaf_input("ann", "a")], T0)
    for t in ("ann", "bob"):
        s.tenant(t).sync()
    s.close()
    (tdir(root) / st.INPUTS).unlink()            # as a log from before the index, which starts at its size
    accept(root, KEYS)
    return [catchup_msg("bob", i, f"c{i}") for i in reversed(range(5))]


def check_catchup(tmp: Path) -> None:
    def world(name: str, **kw: Any) -> tuple[World, list[dict]]:
        w = World(tmp / f"catchup-{name}", tenants=kw.pop("tenants", None))
        recs = old_log(w.root)
        assert not w.start()
        for k, v in kw.items():
            setattr(w.service, k, v)
        return w, recs

    def frontier(w: World) -> int:
        return w.sealer.tenant("bob").index.frontier                               # type: ignore[union-attr]

    # a batch that fails, and those behind it: nothing is lost
    w, recs = world("failed")
    before = frontier(w)
    with mock.patch.object(w.sealer, "add_catchup", side_effect=OSError(errno.EIO, "Input/output error")):
        first = w.service.handle_catchup_batch(recs[:2])
    second = w.service.handle_catchup_batch(recs[2:4])
    third = w.service.handle_catchup_batch(recs[4:])
    check(before == 5 and all(isinstance(e, Exception) for e in first + second + third),
          f"the batches behind one that failed are not acked either ({first}, {second}, {third})")
    again = [w.service.handle_catchup_batch(b) for b in (recs[:2], recs[2:4], recs[4:])]
    check(again == [[None] * 2, [None] * 2, [None]] and frontier(w) == 0 and w.service.counters["catchup_gap"] == 0,
          f"and all are taken when they come again ({again}, {frontier(w)})")
    # the first gaps that are handed back are noted too: the later ones wait for them
    w.stop()
    w, recs = world("first-gaps", catchup_settle_s=120.0)
    early = w.service.handle_catchup_batch(recs[2:3])              # inside the time after a start: handed back
    w.service.catchup_settle_s = 0.0
    top = w.service.handle_catchup_batch(recs[:2])
    behind = w.service.handle_catchup_batch(recs[3:])              # needs the one handed back first
    check(isinstance(early[0], Exception) and top == [None] * 2 and all(isinstance(e, Exception) for e in behind)
          and w.service.counters["catchup_gap"] == 0, f"the first gap handed back is not forgotten ({early}, {top}, {behind})")
    again = [w.service.handle_catchup_batch(b) for b in (recs[2:3], recs[3:])]
    check(again == [[None], [None] * 2] and frontier(w) == 0, f"and nothing is lost ({again}, {frontier(w)})")
    # more records wait than are noted: none is lost, and one that is really missing does not hold up the rest for ever
    for missing in (False, True):
        w.stop()
        w, recs = world(f"full-{missing}")
        with mock.patch.object(svc, "MAX_HANDED_BACK", 2):
            with mock.patch.object(w.sealer, "add_catchup", side_effect=OSError(errno.EIO, "Input/output error")):
                w.service.handle_catchup_batch(recs[3:])           # these two are noted, and no more
                w.service.handle_catchup_batch(recs[:3])
            queue, rounds = recs[1:] if missing else recs[1:] + recs[:1], 0
            while queue and rounds < 9:                            # as the runner: each waiting message once, then again
                queue = [m for m in queue if w.service.handle_catchup_batch([m]) != [None]]
                rounds += 1
        c = w.service.counters
        check((queue, frontier(w), c["catchup_gap"]) == (([], 5, 4) if missing else ([], 0, 0)),
              f"more wait than are noted, missing {missing}: {len(queue)} wait, run at {frontier(w)}, "
              f"{c['catchup_gap']} counted, {rounds} rounds")
    # the one that was handed back is a dead letter by now, and so may be the one that is watched
    for watched_gone in (False, True):
        w.stop()
        w, recs = world(f"dead-letter-{watched_gone}")
        with mock.patch.object(w.sealer, "add_catchup", side_effect=OSError(errno.EIO, "Input/output error")):
            w.service.handle_catchup_batch(recs[:1])
        with mock.patch.object(svc, "STOOD_MAX_S", 0.0):
            rest = w.service.handle_catchup_batch(recs[4:]) and recs[1:4] if watched_gone else recs[1:]
            tries = [w.service.handle_catchup_batch(rest) for _ in range(3)]
        ended = [None] * len(rest) in tries
        check(isinstance(tries[0][0], Exception) and ended and tries[-1] == [None] * len(rest),
              f"the wait for a dead letter ends, watched one gone too: {watched_gone} ({tries})")
    # a needed record that was tried and failed meanwhile is still on the bus: the others go on waiting
    w.stop()
    w, recs = world("failed-meanwhile")
    eio = mock.patch.object(w.sealer, "add_catchup", side_effect=OSError(errno.EIO, "Input/output error"))
    with eio:
        w.service.handle_catchup_batch(recs[:1])
    before = w.service.handle_catchup_batch(recs[1:])
    with eio:
        w.service.handle_catchup_batch(recs[:1])
    after = w.service.handle_catchup_batch(recs[1:])
    check(all(isinstance(e, Exception) for e in before + after) and w.service.counters["catchup_gap"] == 0,
          f"no gap while the needed record fails ({before}, {after})")
    check([w.service.handle_catchup_batch(b) for b in (recs[:1], recs[1:])] == [[None], [None] * 4] and frontier(w) == 0,
          "and nothing is lost")
    # a record that really is missing: acked, counted and said, so the queue does not stand still
    w.stop()
    w, recs = world("missing")
    got = w.service.handle_catchup_batch(recs[1:])
    check(got == [None] * 4 and w.service.counters.get("catchup_gap") == 4, f"a missing record: the rest is counted ({got})")
    w.stop()
    # after a restart: the pending records of the last run come only after a minute, newer ones at once
    w, recs = world("restart", catchup_settle_s=120.0)
    early = w.service.handle_catchup_batch(recs[2:])
    late = w.service.handle_catchup_batch(recs[:2])
    then = w.service.handle_catchup_batch(recs[2:])
    check(all(isinstance(e, Exception) for e in early) and late == [None] * 2 and then == [None] * 3 and frontier(w) == 0,
          f"after a restart a gap waits for what was pending ({early}, {late}, {then})")
    w.stop()
    # a log that is halted: they wait, and no log is begun or read
    w, recs = world("halted")
    put(log_store.HALT, b"why")(tdir(w.root))
    assert not w.start()
    got = w.service.handle_catchup_batch(recs)
    check(all(isinstance(e, Exception) for e in got), f"the records of a halted log wait ({got})")
    w.stop()

    # dropped for good: counted, and an error line says whose and which
    class Only:
        stale = unsaved = None
        source, tenants = "test", {"ann", "cat"}

        def allows(self, tenant: str) -> bool:
            return tenant in self.tenants

        def refresh(self) -> bool:
            return False
    for name, tenants, msgs, counter in (("not-allowed", Only(), None, "catchup_not_allowed"),
                                         ("no-log", None, [catchup_msg("cat", 3, "x")], "catchup_no_log")):
        w, recs = world(name, tenants=tenants)
        lines: list[dict] = []
        with mock.patch.object(svc._log, "error", lambda text, **kw: lines.append({"text": text, **kw})):
            got = w.service.handle_catchup_batch(msgs or recs)
            w.service.handle_catchup_batch(msgs or recs)
        check(got == [None] * len(got) and w.service.counters.get(counter) == 2 * len(got), f"{name}: counted ({got})")
        check(len(lines) == 1 and ("cat" if msgs else "bob") in lines[0].get("tenant", ""), f"{name}: said once a minute ({lines})")
        # every tenant is named, also when no further record comes
        with mock.patch.object(svc._log, "error", lambda text, **kw: lines.append({"text": text, **kw})):
            for tenant in ("dan", "eve"):
                w.service._say_dropped(lines[0]["why"], tenant, [7, 5])
            w.now += 60_000
            w.service.tick()
        said = lines[-1].get("tenant", "")
        check(len(lines) == 2 and "'dan' (leaves 5 to 7)" in said and "eve" in said
              and sum(x["dropped"] for x in lines) == 2 * len(got) + 4,
              f"{name}: the next line names all of them ({lines[1:]})")
        w.stop()


def check_runner(stores: Stores) -> None:
    """Through the real runner: the messages of a halted log stay on the bus and are
    not lost, and the others get through."""
    from shared import runner
    w = stores.world(False)
    put(log_store.HALT, b"why")(tdir(w.root))
    assert not w.start()
    for i in range(3):
        for t in TENANTS:
            w.bus.produce(svc.TOPIC_IN, key=t, payload=leaf_msg(t, f"r{i}"))
    shutdown = threading.Event()
    th = threading.Thread(target=runner._topic_worker, args=(lambda: w.bus, svc.TOPIC_IN, svc.GROUP, w.service), daemon=True,
                          kwargs=dict(max_redeliveries=ws10.MAX_REDELIVERIES, shutdown=shutdown, claim_idle_ms=50,
                                      idle_sleep_s=0.01, consume_block_ms=10, service_name="test"))
    th.start()
    done = threading.Event()
    for _ in range(300):
        if all(w.sealer.tenant(t).size == 10 for t in OTHERS):                    # type: ignore[union-attr]
            break
        done.wait(0.02)
    done.wait(0.3)
    shutdown.set()
    th.join(timeout=10)
    sizes = {t: w.sealer.tenant(t).size for t in OTHERS}                           # type: ignore[union-attr]
    check(sizes == {t: 10 for t in OTHERS}, f"runner: the others get through ({sizes})")
    check(w.bus.pending_count(svc.TOPIC_IN, svc.GROUP) == 3 and not w.taken(svc.DEADLETTER),
          f"runner: the three messages of the halted log wait ({w.bus.pending_count(svc.TOPIC_IN, svc.GROUP)})")
    w.stop()


def check_modes(stores: Stores) -> None:
    """New files are for WS-10's user alone, whatever the umask."""
    if not POSIX:
        return
    w = World(stores.tmp / "modes")
    before = os.umask(0)
    try:
        assert not w.start()
        got = w.outcome("m")
    finally:
        os.umask(before)
    files = [f for f in w.root.rglob("*") if f.is_file()]
    opened = [f"{f.name} {f.stat().st_mode & 0o777:04o}" for f in files if f.stat().st_mode & 0o077]
    check(set(got.values()) == {"sealed"} and not opened, f"new files are for one user only ({len(files)} files; {opened})")
    w.stop()


def main() -> int:
    with temp_store() as tmp:
        stores = Stores(Path(tmp))
        if "--table" in sys.argv:
            table(stores)
            return 0
        for part in (check_starts, check_running, check_names, check_all_bad, check_more_in_a_leftover, check_read_errors, check_said,
                     check_repair, check_runner, check_modes):
            part(stores)
            close_logs()
        check_catchup(Path(tmp))
    if FAILS:
        print(f"[FAIL] ws10 damaged logs: {len(FAILS)} check(s) failed")
        for f in FAILS:
            print("  -", f)
        return 1
    print(f"[OK] ws10 damaged logs: {len(START)} kinds of damage at a start, with and without a second copy, and {len(RUNNING)} "
          "while it runs stop one tenant and no other; read errors are retried; leftovers of a crash are removed by content; "
          "catch-up records wait or leave a trace")
    return 0


if __name__ == "__main__":
    sys.exit(main())
