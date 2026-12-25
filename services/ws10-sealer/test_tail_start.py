"""WS-10 signed tail, starts (ADR-013 Amendment 3, Parts 1 to 3): what a start
does with every combination of record, files and marker, and with files that
were changed while the sealer was stopped.

  1. The table of the logs, row by row, for a log with checkpoints and a gap, one
     without a checkpoint and one with caught-up leaves, in the fast and the full
     open. A refused log is byte for byte as before.
  2. The limits of one batch: 500 and 501 leaves, 1,000 and 1,001 catch-up lines,
     one and two checkpoint lines, a line without `tail: 1`.
  3. Tampering while stopped: refused each time. Known limits, pinned: an earlier
     state with its record opens; with the newest slot damaged the last batch is
     set aside.
  4. The table of the store's marker.
  5. A tenant's first message while WS-10 runs.
  6. The failures of a record while WS-10 runs: a signature that does not verify,
     and a `tail.sig` that is no longer the open file. On Windows the open file
     cannot be replaced, so there its identity is faked.
  7. `checkpoints.jsonl` changed while WS-10 runs: found before a checkpoint is
     written or published.
  8. More logs than the process may open files.

Run: python services/ws10-sealer/test_tail_start.py
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import seal_tiles as st  # noqa: E402
from shared import sealing, tail_record  # noqa: E402
from shared.bus import Bus  # noqa: E402
from shared.log import Logger  # noqa: E402
from shared.tenant_allowlist import MAX_TENANTS  # noqa: E402

import insecure_test_signer as its  # noqa: E402
import log_store  # noqa: E402
import main as ws10  # noqa: E402
import sealer as sl  # noqa: E402
import service as svc  # noqa: E402
import tail_file  # noqa: E402
from fault_disk import accept, close_logs, snapshot, temp_store  # noqa: E402

FAILS: list[str] = []
T0 = 1_750_000_000_000
K1 = its.InsecureTestSigner(b"deployment-key")
K2 = its.InsecureTestSigner(b"unknown-key")
KEYS = sl.KeyMap(K1, its.verifier(K1))
TAIL = tail_file.TAIL
FILES = (st.LEAVES, st.INPUTS, st.CATCHUP, st.CHECKPOINTS)
N_CASES = [0]


def check(cond: Any, msg: str) -> bool:
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")
    return bool(cond)


def doc(doc_id: str, version: int = 1, tenant: str = "t1") -> bytes:
    return sealing.doc_leaf_input(tenant, "event", doc_id, hashlib.sha256(f"{doc_id}/{version}".encode()).hexdigest())


def leaf_msg(doc_id: str, tenant: str = "t1") -> dict:
    return {"v": 1, "tenant_id": tenant, "doc_type": "event", "doc_id": doc_id, "recorded_at_ms": T0,
            "doc_sha256": hashlib.sha256(f"{doc_id}/1".encode()).hexdigest()}


def start(root: Path, fast: bool) -> sl.Sealer:
    return sl.Sealer(root, KEYS, allow_test_signer=True, defer_verify=fast)


def tdir(root: Path, tenant: str = "t1") -> Path:
    return log_store.tenant_dir(root, tenant)


# --- the stores -------------------------------------------------------------------------------------

def with_checkpoints(root: Path) -> None:
    """Leaves 0 to 4 under two checkpoints; 5 to 8 wait, 7 is a gap."""
    s = start(root, False)
    s.append("t1", [doc("a"), doc("b"), doc("c")], T0)
    s.checkpoint("t1", T0)
    s.append("t1", [doc("a", 2), doc("d")], T0)
    s.checkpoint("t1", T0 + 1)
    s.append("t1", [doc("e"), doc("b", 2), b"no leaf input", doc("f")], T0)
    s.tenant("t1").sync()
    s.close()


def without_checkpoint(root: Path) -> None:
    s = start(root, False)
    s.append("t1", [doc("a"), doc("b")], T0)
    s.tenant("t1").sync()
    s.append("t1", [doc("a", 2), doc("c")], T0)
    s.tenant("t1").sync()
    s.close()


OLDER = [doc(f"o{i}") for i in range(6)]


def with_catch_up(root: Path) -> None:
    """Six leaves from before the index; 5 caught up and under a checkpoint; 4 and
    3 caught up and waiting, with one new leaf."""
    s = start(root, False)
    s.append("t1", OLDER, T0)
    s.tenant("t1").sync()
    s.close()
    (tdir(root) / st.INPUTS).unlink()
    accept(root, KEYS)
    s = start(root, False)
    s.append("t1", [doc("a")], T0)
    s.tenant("t1").sync()
    s.add_catchup("t1", [(5, OLDER[5])], T0)
    s.checkpoint("t1", T0)
    s.append("t1", [doc("b")], T0)
    s.tenant("t1").sync()
    s.add_catchup("t1", [(4, OLDER[4]), (3, OLDER[3])], T0)
    s.close()


def with_v1_lines(root: Path) -> None:
    """Two checkpoints from before the index, without `local`."""
    s = start(root, False)
    lines = b""
    for i, leaf in enumerate(OLDER[:3]):
        s.append("t1", [leaf], T0)
        s.tenant("t1").sync()
        if i < 2:
            body = sealing.checkpoint_body(tenant_id="t1", kind="regular", store="local", tree_size=i + 1,
                                           root_hash=s.tenant("t1").log.root().hex(), time_ms=T0 + i, key_id=K1.key_id)
            lines += json.dumps({"body": body.decode(), "sig": K1.sign(body).hex()}, separators=(",", ":"),
                                sort_keys=True).encode() + b"\n"
    s.close()
    (tdir(root) / st.INPUTS).unlink()
    (tdir(root) / st.CHECKPOINTS).write_bytes(lines)
    accept(root, KEYS)


def with_catch_up_only(root: Path) -> None:
    """The second of three checkpoints applied two caught-up leaves, whose documents
    have newer versions already: it changed no map record."""
    s = start(root, False)
    s.append("t1", OLDER, T0)
    s.tenant("t1").sync()
    s.close()
    (tdir(root) / st.INPUTS).unlink()
    accept(root, KEYS)
    s = start(root, False)
    s.append("t1", [doc("o5", 2), doc("o4", 2)], T0)
    s.checkpoint("t1", T0)
    s.add_catchup("t1", [(5, OLDER[5]), (4, OLDER[4])], T0)
    s.checkpoint("t1", T0 + 1)
    s.append("t1", [doc("a")], T0)
    s.checkpoint("t1", T0 + 2)
    s.close()


V1, ONLY = "v1 checkpoints", "a catch-up-only checkpoint"
STORES = {"checkpoints and a gap": with_checkpoints, "no checkpoint": without_checkpoint, "catch-up": with_catch_up}


class Stores:
    """Each store built once, and copied for each case."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        for name, build in (*STORES.items(), (V1, with_v1_lines), (ONLY, with_catch_up_only)):
            build(tmp / name)

    def copy(self, name: str) -> Path:
        N_CASES[0] += 1
        return Path(shutil.copytree(self.tmp / name, self.tmp / f"case-{N_CASES[0]}"))


# --- changes to the files ---------------------------------------------------------------------------

def replace_in(path: Path, old: bytes, new: bytes) -> None:
    b = path.read_bytes()
    assert b.count(old) == 1, (path.name, old)
    path.write_bytes(b.replace(old, new))


def lines_of(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(True)


def set_lines(path: Path, lines: list[bytes]) -> None:
    path.write_bytes(b"".join(lines))


def set_leaf(d: Path, index: int, leaf_input: bytes) -> None:
    b = bytearray((d / st.LEAVES).read_bytes())
    b[index * 32:index * 32 + 32] = sealing.leaf_hash(leaf_input)
    (d / st.LEAVES).write_bytes(bytes(b))


def add_leaves(d: Path, n: int, partial: bool = False) -> None:
    """Entries past the record, as an unfinished batch leaves them."""
    size = _size(d)
    docs = [doc(f"new{i}") for i in range(n)]
    with open(d / st.INPUTS, "ab") as f:
        f.write(b"".join(st.input_line(size + i, x) for i, x in enumerate(docs)) + (b"99 [torn" if partial else b""))
    with open(d / st.LEAVES, "ab") as f:
        f.write(b"".join(sealing.leaf_hash(x) for x in docs) + (b"torn" if partial else b""))


def add_catchup(d: Path, n: int, partial: bool = False) -> None:
    with open(d / st.CATCHUP, "ab") as f:
        f.write(b"".join(st.input_line(2, OLDER[2]) for _ in range(n)) + (b"1 [torn" if partial else b""))


def _size(d: Path) -> int:
    return (d / st.LEAVES).stat().st_size // 32


def record_of(d: Path, slot: int | None = None) -> tail_record.TailRecord:
    b = (d / TAIL).read_bytes()
    recs = [tail_record.parse_slot(b[i:i + 4096]).record for i in (0, 4096)]
    rec = recs[slot] if slot is not None else max((r for r in recs if r), key=lambda r: r.seq)
    assert rec is not None
    return rec


def slot_of(rec: tail_record.TailRecord, signer: Any = K1) -> bytes:
    rec = rec._replace(key_id=signer.key_id)
    return tail_record.encode_slot(rec, signer.sign(tail_record.signed_bytes(rec)))


def put_record(d: Path, signer: Any = K1, both: bool = False, held: dict | None = None, **changes: Any) -> None:
    """A signed record of something else, newer than those in the file."""
    rec = record_of(d)
    rec = rec._replace(**{"seq": rec.seq + 1, "held": rec.held._replace(**(held or {})), **changes})
    slot = slot_of(rec, signer)
    (d / TAIL).write_bytes(slot + (slot if both else bytes(4096)))


def newest_slot_damaged(d: Path) -> None:
    b = bytearray((d / TAIL).read_bytes())
    at = 0 if record_of(d, 0).seq > record_of(d, 1).seq else 4096
    b[at + 60] ^= 1
    (d / TAIL).write_bytes(bytes(b))


def uncounted_line(root: Path, *, tail: bool = True, newline: bool = True, n: int = 1,
                   fields: dict[str, str] | None = None) -> None:
    """Checkpoint lines without a record that counts them; `fields`: signed
    with these instead."""
    s = start(root, False)
    d = tdir(root)
    record = (d / TAIL).read_bytes()
    for i in range(n):
        s.checkpoint("t1", T0 + 10 + i)
    s.close()
    (d / TAIL).write_bytes(record)
    lines = lines_of(d / st.CHECKPOINTS)
    if not tail:
        rec = json.loads(lines[-1])
        del rec["local"]["tail"]
        lines[-1] = json.dumps(rec, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    if fields:
        rec = json.loads(lines[-1])
        body = sealing.checkpoint_body_of({**json.loads(rec["body"]), **fields})
        rec.update(body=body.decode(), sig=K1.sign(body).hex())
        lines[-1] = json.dumps(rec, separators=(",", ":"), sort_keys=True).encode() + b"\n"
    if not newline:
        lines[-1] = lines[-1][:-1]
    set_lines(d / st.CHECKPOINTS, lines)


# --- what a start does ------------------------------------------------------------------------------

def opens(root: Path, fast: bool, who: str, *, cut_leaves: int = 0, set_aside: tuple[str, ...] = (), size: int,
          checkpoints: int) -> None:
    who = f"{who} ({'fast' if fast else 'full'} open)"
    before = {os.path.basename(p): data for p, data in snapshot(tdir(root)).items()}
    try:
        s = start(root, fast)
    except Exception as exc:  # noqa: BLE001 -- a failure of the test
        check(False, f"{who}: opens ({exc!r})")
        return
    service = svc.SealerService(s, Bus())
    log = s.tenant("t1")
    check((log.size, len(log.checkpoints), log.tail_cut_leaves, log.open_mode) ==
          (size, checkpoints, cut_leaves, "fast" if fast and size else "full"),
          f"{who}: {log.size} leaves, {len(log.checkpoints)} checkpoints, {log.tail_cut_leaves} set aside, "
          f"{log.open_mode} {log.fast_fallback}")
    check(service.metrics()["tail_cut_leaves"] == cut_leaves, f"{who}: /metrics counts them")
    aside = {p.name.split(".torn-")[0]: p.read_bytes() for p in log.dir.glob("*.torn-*")}
    check(set(aside) == set(set_aside), f"{who}: set aside: {sorted(aside)}")
    for name, rest in aside.items():
        kept = (log.dir / name).read_bytes()
        check(before[name].startswith(kept) and before[name][len(kept):] == rest, f"{who}: {name}: nothing is lost")
    check(record_of(log.dir).held == log.held, f"{who}: the record says what the log holds")
    job = log.verify_job()
    check(log.verify_files(job).ok, f"{who}: the full verify passes")
    s.close()
    again = start(root, not fast)
    check(again.tenant("t1").repairs == [], f"{who}: the next start has nothing to repair")
    again.close()


def refused(root: Path, fast: bool, who: str, words: str = "", error: type[Exception] = log_store.LogIntegrityError) -> None:
    who = f"{who} ({'fast' if fast else 'full'} open)"
    before = snapshot(root)
    try:
        s = start(root, fast)
    except error as exc:
        check(words in str(exc), f"{who}: the message says why ({exc})")
    except Exception as exc:  # noqa: BLE001 -- a failure of the test
        check(False, f"{who}: refused, but with {exc!r}")
    else:
        check(False, f"{who}: refused (opened with {[(t, s.tenant(t).size, s.tenant(t).repairs) for t in s.tenants()]})")
        s.close()
    check(snapshot(root) == before, f"{who}: and every file is as before")


def each(stores: Stores, names: Any, change: Callable[[Path], Any]) -> Any:
    for name in names:
        for fast in (True, False):
            root = stores.copy(name)
            change(tdir(root))
            yield name, root, fast


SIZES = {"checkpoints and a gap": (9, 2), "no checkpoint": (4, 0), "catch-up": (8, 1)}


def test_log_table(stores: Stores) -> None:
    for name, root, fast in each(stores, STORES, lambda d: None):
        size, cps = SIZES[name]
        opens(root, fast, f"{name}: exactly what the record says", size=size, checkpoints=cps)
        if name == "catch-up":
            check(record_of(tdir(root)).held.catchup_bytes == sum(len(st.input_line(i, OLDER[i])) for i in (5, 4, 3)),
                  "the record counts the caught-up lines")
    # one batch, and one checkpoint line
    for name, root, fast in each(stores, STORES, lambda d: add_leaves(d, 500, partial=True)):
        size, cps = SIZES[name]
        opens(root, fast, f"{name}: 500 leaves and a partial one more", size=size, checkpoints=cps, cut_leaves=500,
              set_aside=(st.LEAVES, st.INPUTS))
    for name, root, fast in each(stores, STORES, lambda d: add_leaves(d, 501)):
        refused(root, fast, f"{name}: 501 leaves more", "more than one batch")
    for n, words in ((1000, ""), (1001, "more than one batch")):
        for name, root, fast in each(stores, ["catch-up"], lambda d, n=n: add_catchup(d, n, partial=not words)):    # type: ignore[misc]
            if words:
                refused(root, fast, f"{n} catch-up lines more", words)
            else:
                opens(root, fast, f"{n} catch-up lines and a partial one more", size=8, checkpoints=1, set_aside=(st.CATCHUP,))
    for name in STORES:
        size, cps = SIZES[name]
        for fast in (True, False):
            for newline in (True, False):
                root = stores.copy(name)
                uncounted_line(root, newline=newline)
                opens(root, fast, f"{name}: one checkpoint line more, newline {newline}", size=size, checkpoints=cps + 1)
            root = stores.copy(name)
            uncounted_line(root, newline=False)
            s = start(root, fast)
            log = s.tenant("t1")
            log.vouched = log.vouched or log.verify_files(log.verify_job()).ok
            s.append("t1", [doc("next")], T0)
            s.checkpoint("t1", T0 + 99)
            check(len(log.checkpoints) == cps + 2, f"{name}: the next line goes after the one that got its newline")
            s.close()
            root = stores.copy(name)
            uncounted_line(root)
            add_leaves(tdir(root), 3)
            opens(root, fast, f"{name}: one checkpoint line and a batch more", size=size, checkpoints=cps + 1, cut_leaves=3,
                  set_aside=(st.LEAVES, st.INPUTS))
            root = stores.copy(name)
            uncounted_line(root)
            half = lines_of(tdir(root) / st.CHECKPOINTS)
            set_lines(tdir(root) / st.CHECKPOINTS, half[:-1] + [half[-1][:300]])
            opens(root, fast, f"{name}: half a checkpoint line more", size=size, checkpoints=cps,
                  set_aside=(st.CHECKPOINTS, st.MAP))
            root = stores.copy(name)
            uncounted_line(root, n=2)
            refused(root, fast, f"{name}: two checkpoint lines more", "and one more; no crash leaves that")
            root = stores.copy(name)
            uncounted_line(root, tail=False)
            refused(root, fast, f"{name}: a checkpoint line of an older WS-10", "written by an older WS-10")
            root = stores.copy(name)
            uncounted_line(root)
            put_record(tdir(root), held=record_before_last(tdir(root)))
            refused(root, fast, f"{name}: a record that covers less than the uncounted checkpoint")
    for field, value, words in (("tenant_id", "t2", "names tenant 't2'"), ("store", "object-lock", "claims store")):
        root = stores.copy("checkpoints and a gap")
        uncounted_line(root, fields={field: value})
        refused(root, True, f"a signed uncounted line with another {field}", words)
    long = log_store.MAX_CHECKPOINT_LINE
    for what, more, torn in ((f"{long} bytes", b"x" * long, True), (f"{long} bytes and a newline", b"x" * long + b"\n", True),
                             (f"{long + 1} bytes", b"x" * (long + 1), False), ("a newline inside", b"x\nx", False)):
        root = stores.copy("checkpoints and a gap")
        with open(tdir(root) / st.CHECKPOINTS, "ab") as f:
            f.write(more)
        if torn:
            opens(root, True, f"{what} after the last checkpoint line", size=9, checkpoints=2, set_aside=(st.CHECKPOINTS,))
        else:
            refused(root, True, f"{what} after the last checkpoint line", "no crash leaves that")
    root = stores.copy("checkpoints and a gap")
    s = start(root, False)
    s.append("t1", [doc("later")], T0)
    s.checkpoint("t1", T0 + 9)
    s.close()
    for fast in (True, False):
        put_record(tdir(root), held={**record_before_last(tdir(root)), "checkpoints": 3})
        refused(root, fast, "a record that covers less than the newest counted checkpoint")
    # a new log that was not finished
    for files in ((), ("tenant",), ("tenant", TAIL), (TAIL,), ("tenant", TAIL, st.INPUTS), (TAIL, st.INPUTS)):
        for fast in (True, False):
            root = stores.copy("no checkpoint")
            shutil.rmtree(tdir(root))
            s = start(root, fast)
            s.tenant("t1")
            s.close()
            for p in tdir(root).iterdir():
                if p.name not in files:
                    p.unlink()
            s = start(root, fast)
            check(s.tenants() == (["t1"] if files else []), f"a new log with only {files}: {s.tenants()}")
            log = s.tenant("t1")
            log.append([sealing.leaf_hash(doc("a"))], [doc("a")])
            log.sync()
            s.close()
            check(sorted(p.name for p in log.dir.iterdir()) == sorted(["tenant", TAIL, st.INPUTS, st.LEAVES]),
                  f"a new log with only {files} is finished ({sorted(p.name for p in log.dir.iterdir())})")
            check(start(root, not fast).tenant("t1").size == 1, f"a new log with only {files}: in use")
            close_logs()
    # no record, or none that counts, and an entry in any one file
    for name in FILES:
        for tail in ("none", "zeros", "torn", "empty log"):
            root = stores.copy("no checkpoint")
            d = tdir(root)
            put_record(d, held=log_store.EMPTY_LOG._asdict())
            for p in d.iterdir():
                if p.name not in ("tenant", TAIL):
                    p.unlink()
            (d / name).write_bytes(b"0" * 32 + b"\n")
            if tail == "none":
                (d / TAIL).unlink()
            elif tail != "empty log":
                (d / TAIL).write_bytes((b"torn" if tail == "torn" else b"").ljust(8192, b"\0"))
            if tail != "empty log" or name not in (st.LEAVES, st.INPUTS, st.CATCHUP):
                refused(root, tail == "torn", f"an entry in {name} only, record: {tail}")


def record_before_last(d: Path) -> dict:
    """What a record of the log without its last leaf says."""
    log = sealing.MerkleLog.from_leaf_hashes([(d / st.LEAVES).read_bytes()[i:i + 32] for i in range(0, 32 * (_size(d) - 1), 32)])
    last = lines_of(d / st.INPUTS)[-1]
    held = record_of(d).held
    return {"size": held.size - 1, "root_hash": log.root().hex(), "inputs_bytes": held.inputs_bytes - len(last)}


def tampering() -> list[tuple[str, tuple[str, ...], Callable[[Path], Any]]]:
    CP, NO, UP = STORES
    every = (CP, NO, UP)

    def entry(index: int, old: bytes, new: bytes) -> Callable[[Path], None]:
        def change(d: Path) -> None:
            replace_in(d / st.INPUTS, st.input_line(index, old), st.input_line(index, new))
            set_leaf(d, index, new)
        return change

    def cut(d: Path, n: int = 1) -> None:
        set_lines(d / st.INPUTS, lines_of(d / st.INPUTS)[:-n])
        (d / st.LEAVES).write_bytes((d / st.LEAVES).read_bytes()[:-32 * n])

    def swap(d: Path) -> None:
        entry(5, doc("e"), doc("x"))(d)
        entry(6, doc("b", 2), doc("e"))(d)
        entry(5, doc("x"), doc("b", 2))(d)

    def insert(d: Path) -> None:
        lines, b = lines_of(d / st.INPUTS), (d / st.LEAVES).read_bytes()
        at = lines.index(st.input_line(6, doc("b", 2)))
        rest = [x.split(b" ", 1)[1] for x in lines[at:]]
        set_lines(d / st.INPUTS, lines[:at] + [st.input_line(6, doc("x"))]
                  + [b"%d " % (7 + i) + x for i, x in enumerate(rest)])
        (d / st.LEAVES).write_bytes(b[:6 * 32] + sealing.leaf_hash(doc("x")) + b[6 * 32:])

    def line(name: str, fn: Callable[[list[bytes]], list[bytes]]) -> Callable[[Path], None]:
        return lambda d: set_lines(d / name, fn(lines_of(d / name)))

    def from_line(d: Path) -> None:
        lines = lines_of(d / st.INPUTS)
        set_lines(d / st.INPUTS, [b"#from 1\n"] + lines[1:])

    def two_with_one_seq(d: Path) -> None:
        rec = record_of(d)
        other = rec._replace(held=rec.held._replace(size=rec.held.size - 1))
        (d / TAIL).write_bytes(slot_of(rec) + slot_of(other))

    def as_link(d: Path) -> None:
        (d / TAIL).rename(d.parent / "elsewhere.sig")
        try:
            os.symlink(d.parent / "elsewhere.sig", d / TAIL)
        except OSError:                          # Windows without the right to make one
            (d / TAIL).mkdir()

    def not_canonical(d: Path) -> None:
        body = json.dumps(json.loads(tail_record.signed_bytes(record_of(d)).split(b"\0", 1)[1])).encode()
        signed = tail_record.TAG + b"\0" + body
        head = json.dumps({"body": body.decode(), "sig": K1.sign(signed).hex()}, separators=(",", ":")).encode()
        line_ = hashlib.sha256(head).hexdigest().encode() + b" " + head + b"\n"
        (d / TAIL).write_bytes(line_.ljust(8192, b"\0"))

    return [
        ("a waiting leaf changed, with its line", (CP,), entry(6, doc("b", 2), doc("b", 9))),
        ("a waiting leaf changed, with its line", (NO,), entry(2, doc("a", 2), doc("a", 9))),
        ("a waiting leaf changed, with its line", (UP,), entry(7, doc("b"), doc("b", 9))),
        ("a waiting leaf changed, without its line", every, lambda d: set_leaf(d, _size(d) - 1, doc("x"))),
        ("a leaf under a checkpoint changed", (CP,), lambda d: set_leaf(d, 1, doc("x"))),
        ("the last entry removed", every, cut),
        ("two entries removed", (CP, NO), lambda d: cut(d, 2)),
        ("only the last leaf removed", every, lambda d: (d / st.LEAVES).write_bytes((d / st.LEAVES).read_bytes()[:-32])),
        ("only the last line removed", (*every, ONLY), line(st.INPUTS, lambda ls: ls[:-1])),
        ("the last line without its newline", (*every, ONLY), line(st.INPUTS, lambda ls: ls[:-1] + [ls[-1][:-1]])),
        ("two waiting entries swapped", (CP,), swap),
        ("an entry put in between", (CP,), insert),
        ("a line turned into a gap", (CP,),
         lambda d: replace_in(d / st.INPUTS, st.input_line(8, doc("f")), st.input_line(8, b"-"))),
        ("a gap turned into a line", (CP,),
         entry(7, b"-", doc("x"))),
        ("a changed #from", every, from_line),
        ("leaves.bin gone", every, lambda d: (d / st.LEAVES).unlink()),
        ("inputs.log gone", every, lambda d: (d / st.INPUTS).unlink()),
        ("the last catch-up line removed", (UP, ONLY), line(st.CATCHUP, lambda ls: ls[:-1])),
        ("two catch-up lines swapped", (UP,), line(st.CATCHUP, lambda ls: [ls[0], ls[2], ls[1]])),
        ("a waiting catch-up line changed", (UP,), line(st.CATCHUP, lambda ls: ls[:2] + [ls[2].replace(b"o3", b"o9")])),
        ("catchup.log gone", (UP, ONLY), lambda d: (d / st.CATCHUP).unlink()),
        ("the newest checkpoint line removed", (CP, UP), line(st.CHECKPOINTS, lambda ls: ls[:-1])),
        ("the newest checkpoint line replaced by the older one", (CP,), line(st.CHECKPOINTS, lambda ls: [ls[0], ls[0]])),
        ("the older checkpoint line removed", (CP,), line(st.CHECKPOINTS, lambda ls: ls[1:])),
        ("the older checkpoint line replaced by the newest one", (CP,), line(st.CHECKPOINTS, lambda ls: [ls[1], ls[1]])),
        ("the older of two v1 checkpoint lines removed", (V1,), line(st.CHECKPOINTS, lambda ls: ls[1:])),
        ("the older of two v1 checkpoint lines replaced by the newest one", (V1,),
         line(st.CHECKPOINTS, lambda ls: [ls[1], ls[1]])),
        ("a checkpoint line replaced by the one before it", (ONLY,), line(st.CHECKPOINTS, lambda ls: [ls[0], ls[0], ls[2]])),
        ("a checkpoint line replaced by the one after it", (ONLY,), line(st.CHECKPOINTS, lambda ls: [ls[0], ls[2], ls[2]])),
        ("a checkpoint line replaced by the one before it, in other bytes", (ONLY,),
         line(st.CHECKPOINTS, lambda ls: [ls[0], b" " + ls[0], ls[2]])),
        ("a copy of the older checkpoint line added", (CP,), line(st.CHECKPOINTS, lambda ls: ls + [ls[0]])),
        ("a copy of the newest checkpoint line added", (CP, V1, ONLY), line(st.CHECKPOINTS, lambda ls: ls + [ls[-1]])),
        ("checkpoints.jsonl gone", (CP, UP), lambda d: (d / st.CHECKPOINTS).unlink()),
        ("tail.sig gone", every, lambda d: (d / TAIL).unlink()),
        ("tail.sig empty", every, lambda d: (d / TAIL).write_bytes(b"")),
        ("tail.sig too short", (CP,), lambda d: (d / TAIL).write_bytes((d / TAIL).read_bytes()[:-1])),
        ("tail.sig too long", (CP,), lambda d: (d / TAIL).write_bytes((d / TAIL).read_bytes() + b"\0")),
        ("tail.sig is a link", (CP,), as_link),
        ("both slots damaged", every, lambda d: (d / TAIL).write_bytes((d / TAIL).read_bytes().replace(b"a", b"b"))),
        ("both slots only zeros", (CP,), lambda d: (d / TAIL).write_bytes(bytes(8192))),
        ("two records with one seq", (CP,), two_with_one_seq),
        ("a record of another tenant", (CP,), lambda d: put_record(d, tenant_id="t2")),
        ("a record of another store", (CP,), lambda d: put_record(d, store="object-lock")),
        ("a record of an unknown key", (CP,), lambda d: put_record(d, K2)),
        ("a record of an unknown key, beside a good one", (CP,), lambda d: (d / TAIL).write_bytes(
            slot_of(record_of(d)) + slot_of(record_of(d)._replace(seq=99), K2))),
        ("a record that is not canonical", (CP,), not_canonical),
        *((f"a signed record with another {k}", (CP,), lambda d, k=k, v=v: put_record(d, held={k: v}))
          for k, v in (("size", 8), ("root_hash", "00" * 32), ("inputs_bytes", 700), ("last_gap", 6), ("checkpoints", 1),
                       ("last_checkpoint", "00" * 32))),
        ("a signed record whose inputs end one line early", (CP,),
         lambda d: put_record(d, held={"inputs_bytes": record_before_last(d)["inputs_bytes"]})),
        ("a signed record with another catchup_bytes", (UP,), lambda d: put_record(d, held={"catchup_bytes": 10})),
    ]


UNDER_A_CHECKPOINT = ("the older checkpoint line replaced by the newest one", "a leaf under a checkpoint changed",
                      "the older of two v1 checkpoint lines replaced by the newest one",
                      "a checkpoint line replaced by the one before it", "a checkpoint line replaced by the one after it",
                      "a checkpoint line replaced by the one before it, in other bytes")


def test_tampering(stores: Stores) -> int:
    n = 0
    for what, names, change in tampering():
        for name, root, fast in each(stores, names, change):
            n += 1
            if fast and what in UNDER_A_CHECKPOINT:      # not read by a fast open; no checkpoint before the full verify
                s = start(root, True)
                log = s.tenant("t1")
                check(not log.vouched and not log.verify_files(log.verify_job()).ok,
                      f"{name}: {what}: the full verify after a fast open finds it")
                s.close()
                continue
            refused(root, fast, f"{name}: {what}")
    # an entry added at the end cannot be told from an unfinished batch: set aside, not signed
    for name, root, fast in each(stores, STORES, lambda d: add_leaves(d, 1)):
        size, cps = SIZES[name]
        opens(root, fast, f"{name}: an entry added", size=size, checkpoints=cps, cut_leaves=1, set_aside=(st.LEAVES, st.INPUTS))
        n += 1
    # known limits, pinned (Part 5): the last batch, with the newest slot damaged; an earlier state with its record
    for fast in (True, False):
        root = stores.copy("no checkpoint")
        newest_slot_damaged(tdir(root))
        opens(root, fast, "the newest slot damaged: the last batch is set aside", size=2, checkpoints=0, cut_leaves=2,
              set_aside=(st.LEAVES, st.INPUTS))
        root = stores.copy("no checkpoint")
        s = start(root, False)
        s.append("t1", [doc("later")], T0)
        s.checkpoint("t1", T0)
        s.close()
        shutil.rmtree(tdir(root))
        shutil.copytree(tdir(stores.tmp / "no checkpoint"), tdir(root))
        opens(root, fast, "an earlier state with its record", size=4, checkpoints=0)
    # an error of the system is no verdict
    root = stores.copy("checkpoints and a gap")
    with mock.patch.object(tail_file.TailFile, "read", side_effect=OSError(5, "Input/output error")):
        refused(root, True, "a slot that cannot be read", "Input/output error", OSError)
    real = tail_file.open if hasattr(tail_file, "open") else open

    class BadSlot:
        """The second slot, with the newer record, gives an I/O error."""

        def __init__(self, f: Any):
            self._f, self._at = f, 0

        def seek(self, at: int) -> int:
            self._at = at
            return self._f.seek(at)

        def read(self, n: int = -1) -> bytes:
            if self._at == newer * 4096:
                raise OSError(5, "Input/output error")
            return self._f.read(n)

        def __getattr__(self, name: str) -> Any:
            return getattr(self._f, name)
    newer = 0 if record_of(tdir(root), 0).seq > record_of(tdir(root), 1).seq else 1
    with mock.patch.object(tail_file, "open", lambda *a, **kw: BadSlot(real(*a, **kw)), create=True):
        refused(root, False, "the newer slot cannot be read", "Input/output error", OSError)
    try:
        with mock.patch.object(tail_file.TailFile, "read", side_effect=OSError(5, "Input/output error")):
            ws10.open_sealer(root, KEYS)
        check(False, "an I/O error at a start: exit 2")
    except (ws10.StartupRefused, sl.TestSignerRefused):
        pass
    return n


def test_marker(stores: Stores) -> None:
    ready, accepting = tail_file._marker_line("ready"), tail_file._marker_line("accepting")

    def two(change: Callable[[Path], Any] = lambda root: None) -> Path:
        """A store with two logs, without its marker."""
        root = stores.copy("no checkpoint")
        s = start(root, False)
        s.append("t2", [doc("a", tenant="t2")], T0)
        s.tenant("t2").sync()
        s.close()
        (root / tail_file.MARKER).unlink()
        change(root)
        return root

    def no_records(root: Path) -> None:
        for t in ("t1", "t2"):
            (tdir(root, t) / TAIL).unlink()
    new = stores.tmp / "new"
    start(new, True).close()
    check((new / tail_file.MARKER).read_bytes() == ready == b"fengarde.seal.tail.v1 ready\n", "a new store gets the marker")
    (new / tail_file.MARKER).unlink()
    tdir(new).mkdir()                            # a creation that got no further
    start(new, True).close()
    check((new / tail_file.MARKER).read_bytes() == ready, "no entry and no tail.sig: a new store")
    for fast in (True, False):
        root = two()
        start(root, fast).close()
        check((root / tail_file.MARKER).read_bytes() == ready, "no marker, every log exactly as its record: written again")
        for what, change in (("one leaf more in one log", lambda root: add_leaves(tdir(root, "t2"), 1)),
                             ("a byte more in catchup.log", lambda root: (tdir(root) / st.CATCHUP).write_bytes(b"5")),
                             ("one log without a record", lambda root: (tdir(root, "t2") / TAIL).unlink()),
                             ("a changed leaf", lambda root: set_leaf(tdir(root), 1, doc("x")))):
            refused(two(change), fast, f"no marker, {what}", "an older WS-10 may have run")
        for t in ("t1", "t2"):
            root = two(lambda root: uncounted_line_of(root, t))
            refused(root, fast, f"no marker, an uncounted checkpoint line of {t}", "an older WS-10 may have run")
        refused(two(no_records), fast,
                "no marker, no records", "`main.py --accept-unsigned` once, or the records were removed")
        for content, words in ((accepting, "did not finish"), (b"", "not the marker"), (ready[:-1], "not the marker"),
                               (ready + b"\n", "not the marker"), (b"x" * 5000, "not the marker")):
            root = two()
            (root / tail_file.MARKER).write_bytes(content)
            refused(root, fast, f"a marker of {content[:40]!r}", words)
    root = two(lambda root: (root / tail_file.MARKER).mkdir())
    refused(root, True, "a directory in place of the marker", "not the marker")


def uncounted_line_of(root: Path, tenant: str) -> None:
    s = start(root, False)
    record = (tdir(root, tenant) / TAIL).read_bytes()
    s.checkpoint(tenant, T0 + 5)
    s.close()
    (tdir(root, tenant) / TAIL).write_bytes(record)
    (root / tail_file.MARKER).unlink()


class Running:
    """The service on a store, with what it did."""

    def __init__(self, root: Path, keys: sl.KeyMap = KEYS):
        self.fatal: list[str] = []
        self.bus = Bus()
        self.root = root
        self.service = svc.SealerService(sl.Sealer(root, keys, allow_test_signer=True, defer_verify=True), self.bus,
                                         clock=lambda: T0, on_fatal=self.fatal.append)
        self.service.verify_all()

    def halted(self, tenant: str = "t1") -> str:
        p = tdir(self.root, tenant) / log_store.HALT
        return p.read_text(encoding="utf-8") if p.exists() else ""


def test_first_message(stores: Stores) -> None:
    source = stores.tmp / "one-entry"
    s = start(source, False)
    s.append("t2", [doc("a", tenant="t2")], T0)
    s.checkpoint("t2", T0)
    s.close()
    good = {p.name: p.read_bytes() for p in tdir(source, "t2").iterdir()}
    s = start(stores.tmp / "no-entry", False)
    s.tenant("t2")
    s.close()
    empty = {p.name: p.read_bytes() for p in tdir(stores.tmp / "no-entry", "t2").iterdir()}
    r = Running(stores.copy("no checkpoint"))
    cases: list[tuple[str, dict[str, bytes], bool]] = [
        ("the whole log of another store", good, True),
        *((f"{name} with an entry", {name: good.get(name) or b"5 x\n"}, True) for name in FILES),
        *((f"{name} with an entry, beside an empty log's record", {**empty, name: good.get(name) or b"5 x\n"}, True)
          for name in FILES),
        ("a record of one leaf, and no entries", {TAIL: good[TAIL], "tenant": b"t2"}, True),
        ("a damaged tail.sig, and no entries", {TAIL: b"x" * 8192, "tenant": b"t2"}, True),
        ("an empty log with its record", empty, False),
        ("only its tenant file", {"tenant": b"t2"}, False),
        ("only an empty log's record", {TAIL: empty[TAIL]}, False)]
    for what, files, halt in cases:
        d = tdir(r.root, "t2")
        d.mkdir()
        for name, data in files.items():
            (d / name).write_bytes(data)
        before = snapshot(d)
        err = r.service.handle_batch([leaf_msg("n", "t2")])[0]
        if halt:
            now = snapshot(d)
            stopped = [x.tenant_id for x in r.service.sealer.stopped()]
            check(err is not None and not r.fatal and stopped == ["t2"]
                  and "may only create a log" in now.pop(str(d / log_store.HALT), b"").decode()
                  and now == before, f"a first message where there is {what}: HALT, nothing else written ({err!r})")
        else:
            check(err is None and not r.fatal and r.service.sealer.tenant("t2").size == 1,
                  f"a first message where there is {what}: the log is created ({err!r}, {r.fatal})")
        close_logs()
        shutil.rmtree(d)
        r = Running(r.root)
    d = tdir(r.root, "t2")
    d.mkdir()
    with mock.patch.object(log_store, "_size", side_effect=OSError(5, "Input/output error")):
        err = r.service.handle_batch([leaf_msg("n", "t2")])[0]
    check(isinstance(getattr(err, "__cause__", None), OSError) and not r.fatal and not (d / log_store.HALT).exists(),
          f"an I/O error is no HALT ({err!r})")
    close_logs()


def test_record_failures(stores: Stores) -> None:
    class Broken:
        test_only, key_id = True, K1.key_id
        broken = False

        def sign(self, body: bytes) -> bytes:
            return b"\0" * 32 if self.broken else K1.sign(body)

    # the new signature does not verify: nothing is written, no ack, the service stops, no HALT
    signer = Broken()
    r = Running(stores.copy("no checkpoint"), sl.KeyMap(signer, its.verifier(K1)))
    record = (tdir(r.root) / TAIL).read_bytes()
    signer.broken = True
    err = r.service.handle_batch([leaf_msg("n")])[0]
    check(err is not None and len(r.fatal) == 1 and "does not verify" in r.fatal[0] and not r.halted()
          and (tdir(r.root) / TAIL).read_bytes() == record and not list(r.bus.consume(svc.TOPIC_RECEIPTS, "g", "c")),
          f"a signature that does not verify: no ack, no receipt, exit 3, no HALT ({err!r}, {r.fatal}, {r.halted()!r})")
    r.service.sealer.close()
    opens(r.root, True, "and the next start opens the log", size=4, checkpoints=0, cut_leaves=1, set_aside=(st.LEAVES, st.INPUTS))

    # `tail.sig` is no longer the open file: at a batch, a catch-up, a checkpoint and a reopen
    def moved(d: Path) -> Any:
        if os.name == "nt":                      # the open file cannot be replaced: another file number instead
            real = os.lstat

            def lstat(p: Any) -> Any:
                found = real(p)
                if Path(p).name != TAIL:
                    return found
                return os.stat_result([found.st_mode, found.st_ino + 1, *list(found)[2:]])
            return mock.patch.object(os, "lstat", lstat)
        shutil.copyfile(d / TAIL, d / "copy")
        os.replace(d / "copy", d / TAIL)
        return mock.patch.object(os, "sync", None)
    old = [{**leaf_msg("o2"), "leaf_index": 2}]

    def reopen(r: Running) -> Any:
        r.service.sealer.tenant("t1")._poisoned = "test"
        return r.service.handle_batch([leaf_msg("n")])[0]
    for what, step in (("a batch", lambda r: r.service.handle_batch([leaf_msg("n")])[0]),
                       ("a catch-up", lambda r: svc.CatchupHandler(r.service).handle_batch(old)[0]),
                       ("a checkpoint", lambda r: (r.service.tick(), r.fatal)[1]),
                       ("a reopen", reopen)):
        r = Running(stores.copy("catch-up"))
        r.service.clock = lambda: T0 + 10**6
        n = len(lines_of(tdir(r.root) / st.CHECKPOINTS))
        with moved(tdir(r.root)):
            err = step(r)
        check(err and len(r.fatal) == 1 and "no longer the file the open log writes" in r.halted()
              and not list(r.bus.consume(svc.TOPIC_RECEIPTS, "g", "c"))
              and all(m.payload["tree_size"] == 7 for m in r.bus.consume(svc.TOPIC_CHECKPOINTS, "g", "c")),
              f"tail.sig replaced, found by {what}: HALT, exit 3, nothing acked or published ({err!r}, {r.fatal})")
        check(what != "a reopen" or len(lines_of(tdir(r.root) / st.CHECKPOINTS)) == n, "and no checkpoint is written")
        r.service.sealer.close()
        try:
            start(r.root, True)
            check(False, f"{what}: the next start refuses")
        except log_store.LogIntegrityError as exc:
            check("is halted" in str(exc), f"{what}: the next start refuses ({exc})")
    # gone, of another size, or another file with the same bytes, when a reopen looks for it
    def another(tail: Path) -> None:
        shutil.copyfile(tail, tail.with_name("copy"))
        os.replace(tail.with_name("copy"), tail)
    for change in (Path.unlink, lambda tail: tail.write_bytes(b"x"), another):
        r = Running(stores.copy("no checkpoint"))
        log = r.service.sealer.tenant("t1")
        log._poisoned = "test"
        log.close()
        change(log.dir / TAIL)
        err = r.service.handle_batch([leaf_msg("n")])[0]
        check(err is not None and len(r.fatal) == 1 and "no longer the file" in r.halted(),
              f"a reopen without its tail.sig: HALT ({err!r})")
    # a tenant id that does not fit into a slot is refused before anything is created
    r = Running(stores.copy("no checkpoint"))
    long_id = '"' * 3000
    err = r.service.handle_batch([leaf_msg("n", long_id)])[0]
    check(not tdir(r.root, long_id).exists(), f"a tenant id that no record can hold gets no log ({err!r}, {r.fatal})")


def test_checkpoints_changed(stores: Stores) -> None:
    def published(r: Running) -> int:
        return len(list(r.bus.consume(svc.TOPIC_CHECKPOINTS, "g", "c")))
    for what, change, words in (
            ("a copy of the last line added", lambda ls: ls + [ls[-1]], "repeats the one before it"),
            ("two lines added", lambda ls: ls + ls[:2], "no crash leaves that"),
            ("the last line removed", lambda ls: ls[:-1], "no longer what the open log had fsynced"),
            ("half a line added", lambda ls: ls + [ls[-1][:200]], "")):
        r = Running(stores.copy("checkpoints and a gap"))
        path, now = tdir(r.root) / st.CHECKPOINTS, [T0 + 10**6]
        r.service.clock = lambda now=now: now[0]                     # type: ignore[misc]
        r.service.tick()
        check(published(r) == 3 and r.service.handle_batch([leaf_msg("n")]) == [None], f"{what}: before it, all is well")
        lines = change(lines_of(path))
        set_lines(path, lines)
        now[0] += 10**6
        out = r.service.tick()
        check(out["written"] == out["published"] == published(r) == 0 and lines_of(path)[:3] == lines[:3],
              f"{what} while WS-10 runs: no checkpoint is written or published ({out})")
        if words:
            check(len(r.fatal) == 1 and words in r.fatal[0], f"{what}: exit 3 ({r.fatal})")
            r.service.sealer.close()
            try:
                start(r.root, True)
                check(False, f"{what}: the next start refuses")
            except log_store.LogIntegrityError:
                pass
            continue
        r.service.tick()
        check(not r.fatal and published(r) == 1 and len(lines_of(path)) == 4 and len(list(path.parent.glob("*.torn-*"))) > 0,
              f"{what}: set aside by the reopen, and the checkpoint is due again ({r.fatal})")
        r.service.sealer.close()


def test_open_files(stores: Stores) -> None:
    def limit(logs: int) -> Any:
        return mock.patch.object(tail_file, "open_file_limit", lambda: logs + tail_file.SPARE_FILES)
    found = tail_file.open_file_limit()
    check(found is None if os.name == "nt" else found is None or found > 0, f"the limit of this process ({found})")
    r = Running(stores.copy("no checkpoint"))
    with limit(2):
        check(r.service.handle_batch([leaf_msg("n", "t2")]) == [None], "two logs with room for two")
        got = r.service.handle_batch([leaf_msg("n", "t3"), leaf_msg("m", "t2")])
        why = getattr(got[0], "__cause__", None)
        check(isinstance(why, OSError) and "`nofile`" in str(why) and got[1] is None and not r.fatal
              and not tdir(r.root, "t3").exists(), f"no room for a third: only its own messages wait ({got})")
        with mock.patch.object(log_store.TenantLog, "_open", side_effect=OSError(5, "I/O error")), contextlib.suppress(OSError):
            r.service.sealer.reopen("t2")
        said = ""
        try:
            r.service.sealer.tenant("t3")
        except OSError as exc:
            said = str(exc)
        check(r.service.sealer.awaiting_reopen() == ["t2"] and "`nofile`" in said, f"a log that waits for its reopen counts ({said})")
    check(r.service.handle_batch([leaf_msg("n", "t3")]) == [None], "with room again they are sealed")
    r.service.sealer.close()
    with limit(2):
        refused(r.root, True, "three logs with room for two", "3 logs need up to 67 open files", OSError)
    compose = (HERE.parents[1] / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    nofile = re.search(r'nofile: \{ soft: "\$\{SEAL_NOFILE:-(\d+)\}", hard: "\$\{SEAL_NOFILE:-\1\}" \}',
                       compose.split("\n  ws10-sealer:")[1].split("\n\n")[0])
    check(nofile and int(nofile[1]) >= MAX_TENANTS + tail_file.SPARE_FILES, f"Compose allows a log for every tenant ({nofile})")


def main() -> int:
    Logger.error = Logger.warn = Logger.info = lambda *a, **kw: None     # type: ignore[method-assign,assignment]
    with temp_store() as tmp:
        stores = Stores(Path(tmp))
        test_log_table(stores)
        tampered = test_tampering(stores)
        test_marker(stores)
        test_first_message(stores)
        test_record_failures(stores)
        test_checkpoints_changed(stores)
        test_open_files(stores)
    if FAILS:
        print(f"[FAIL] ws10 signed tail, starts: {len(FAILS)} check(s) failed")
        return 1
    print(f"[OK] ws10 signed tail, starts: {N_CASES[0]} stores, {tampered} of them tampered with: every row of the tables for a "
          "log and for the marker, in the fast and the full open, the limits of one batch, a first message, a record that "
          "cannot be written; a refused log is byte for byte as before")
    return 0


if __name__ == "__main__":
    sys.exit(main())
