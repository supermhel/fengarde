"""WS-10 signed tail, `main.py --accept-unsigned` (ADR-013 Amendment 3, Part 4).

  1. A store written by the code before the signed tail (`OLD`, run from the git
     history in its own process): a start refuses it, the list changes nothing,
     `--yes` accepts it, the next start opens it and seals on. The old code then
     refuses the store: by the marker, and without the marker by the line with
     `tail: 1`.
  2. The command stopped or failed at every call, with the power lost or not,
     also where the last entries of the old code were not on disk: not written
     yet, or lost by a failed fsync, so that only the page cache has them. The
     same command again ends in a store that opens with every entry.
  3. What it refuses, without a change on disk. The list names every cut and
     move, in the same words with and without `--yes`. What `--yes` accepts, the
     next start runs: every damaged store of `test_tail_start.py`, in both forms.
     The exceptions are `BELOW`, found by the full verify after that start.
     An intact log whose retired key is missing is refused as that, not as damage.
  4. `--tenant ID`: one log that a start refuses, for each reason; a crash at
     every call; what it refuses.
  5. The options and exit codes of `main.py`, with an Ed25519 key.

A shallow clone (the fast tier of CI) does not have the old commit. The store is
then built by today's code, without its records and `tail: 1`; where the commit
is there, that store is compared with the old code's, byte for byte.

`--every` tries every way to stop at every call; without it, a power cut at each, and the others in turn.

Run: python services/ws10-sealer/test_tail_command.py [--every]
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import seal_tiles as st  # noqa: E402
from shared import sealing, tail_record  # noqa: E402
from shared.log import Logger  # noqa: E402

import accept_unsigned  # noqa: E402
import insecure_test_signer as its  # noqa: E402
import keygen  # noqa: E402
import log_store  # noqa: E402
import main as ws10  # noqa: E402
import sealer as sl  # noqa: E402
import tail_file  # noqa: E402
import test_tail_start as starts  # noqa: E402
from fault_disk import FaultDisk, Stop, close_logs, every_log, snapshot, temp_store  # noqa: E402

FAILS: list[str] = []
OLD = "57158f5ad5cf1d05b769b4524fa13594e369c0ae"       # WS-10 as it was before the signed tail
REPO = Path(os.getenv("FENGARDE_OLD_CODE_REPO") or HERE.parents[1])
T0 = 1_750_000_000_000
K1 = its.InsecureTestSigner(b"deployment-key")
K2 = its.InsecureTestSigner(b"unknown-key")
KEYS = sl.KeyMap(K1, its.verifier(K1))
TAIL = tail_file.TAIL

# Run by the old code and by today's: a store of three logs. t1 has a checkpoint, waiting leaves, and leaves from before
# the index that are caught up; t2 has no checkpoint; t3 has nothing waiting.
BUILD = '''
import hashlib, sys
from pathlib import Path
sys.path[:0] = [sys.argv[1] + "/services/ws10-sealer", sys.argv[1] + "/services"]
import insecure_test_signer as its, sealer as sl
from shared import sealing
root, what = Path(sys.argv[2]), sys.argv[3]
k = its.InsecureTestSigner(b"deployment-key")
keys = sl.KeyMap(k, its.verifier(k))
def doc(t, i, v=1):
    return sealing.doc_leaf_input(t, "event", i, hashlib.sha256(f"{i}/{v}".encode()).hexdigest())
try:
    s = sl.Sealer(root, keys, allow_test_signer=True)
except Exception as exc:
    print(f"refused: {exc}")
    sys.exit(3)
if what == "build":
    older = [doc("t1", f"o{i}") for i in range(3)]
    s.append("t1", older, 1)
    s.tenant("t1").sync()
    (s.tenant("t1").dir / "inputs.log").unlink()
    if hasattr(s, "close"):
        from fault_disk import accept
        accept(root, keys)
    s = sl.Sealer(root, keys, allow_test_signer=True)
    s.append("t1", [doc("t1", "a"), doc("t1", "b")], 1)
    s.checkpoint("t1", 1_750_000_000_000)
    s.add_catchup("t1", [(2, older[2])], 1)
    s.append("t1", [doc("t1", "a", 2), b"no leaf input", doc("t1", "c")], 1)
    s.tenant("t1").sync()
    s.append("t2", [doc("t2", "a"), doc("t2", "b")], 1)
    s.tenant("t2").sync()
    s.append("t3", [doc("t3", "a")], 1)
    s.checkpoint("t3", 1_750_000_000_000)
if what == "append":
    s.append("t2", [doc("t2", "x")], 1)
    s.tenant("t2").sync()
print("ok", {t: s.tenant(t).size for t in s.tenants()})
'''
SIZES = {"t1": 8, "t2": 2, "t3": 1}


def check(cond: Any, msg: str) -> bool:
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")
    return bool(cond)


def doc(tenant: str, doc_id: str, version: int = 1) -> bytes:
    return sealing.doc_leaf_input(tenant, "event", doc_id, hashlib.sha256(f"{doc_id}/{version}".encode()).hexdigest())


def tdir(root: Path, tenant: str) -> Path:
    return log_store.tenant_dir(root, tenant)


def command(root: Path, *, yes: bool = True, tenant: str | None = None, keys: sl.KeyMap = KEYS) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = accept_unsigned.run(root, keys, yes=yes, tenant=tenant)
    return code, out.getvalue()


def start(root: Path, fast: bool = True) -> sl.Sealer:
    return every_log(sl.Sealer(root, KEYS, allow_test_signer=True, defer_verify=fast))


def start_refused(root: Path, who: str, words: str = "") -> None:
    before = snapshot(root)
    try:
        start(root).close()
        check(False, f"{who}: a start refuses")
    except log_store.LogIntegrityError as exc:
        check(words in str(exc), f"{who}: a start says why ({exc})")
        if names := getattr(exc, "stopped_dirs", None):       # the other logs were opened
            before = {p: b for p, b in before.items() if any(n in p for n in names)}
            check({p: b for p, b in snapshot(root).items() if any(n in p for n in names)} == before,
                  f"{who}: a stopped log's files stay as they are")
            return
    check(snapshot(root) == before, f"{who}: a refused start changes nothing")


def same_log(root: Path, tenant: str, origin: Path) -> bool:
    """Every entry of the store as it was is there, in place."""
    return all((tdir(root, tenant) / f).read_bytes().startswith((tdir(origin, tenant) / f).read_bytes())
               for f in (st.LEAVES, st.INPUTS, st.CATCHUP, st.CHECKPOINTS) if (tdir(origin, tenant) / f).exists())


def opens(root: Path, origin: Path, who: str, sizes: dict[str, int] | None = None, both: bool = True) -> None:
    for fast in (True, False) if both else (False,):
        try:
            s = start(root, fast)
        except Exception as exc:  # noqa: BLE001 -- a failure of the test
            check(False, f"{who}: a start opens it ({exc!r})")
            return
        got = {t: s.tenant(t).size for t in s.tenants()}
        check(got == (sizes or SIZES) and all(same_log(root, t, origin) for t in got), f"{who}: every entry is there ({got})")
        check(all(s.tenant(t).repairs == [] for t in got), f"{who}: nothing to repair")
        check(all(s.tenant(t).verify_files(s.tenant(t).verify_job()).ok for t in got), f"{who}: the full verify passes")
        s.close()


# --- 1. the old code ------------------------------------------------------------------------------------

def old_code(tmp: Path) -> Path | None:
    got = subprocess.run(["git", "-C", str(REPO), "archive", OLD, "services/shared", "services/ws10-sealer"],
                         capture_output=True, check=False)
    if got.returncode:
        return None
    with tarfile.open(fileobj=io.BytesIO(got.stdout)) as tar:
        tar.extractall(tmp / "old", filter="data")
    return tmp / "old"


def run_code(code: Path, root: Path, what: str) -> str:
    got = subprocess.run([sys.executable, "-c", BUILD, str(code), str(root), what], capture_output=True, text=True, check=False)
    return (got.stdout + got.stderr).strip()


def imitated(tmp: Path) -> Path:
    """The same store by today's code, with what is new taken away."""
    root = tmp / "imitated"
    said = run_code(HERE.parents[1], root, "build")
    check(said == f"ok {SIZES}", f"today's code builds the store ({said})")
    for f in [*root.glob(f"*/{TAIL}"), root / tail_file.MARKER]:
        f.unlink()
    for p in root.glob(f"*/{st.CHECKPOINTS}"):
        p.write_bytes(p.read_bytes().replace(b',"tail":1', b""))
    return root


def test_old_store(tmp: Path) -> Path:
    """Returns the store of the old code, as it was."""
    origin = tmp / "origin"
    old = old_code(tmp)
    if old is None:
        print(f"  SKIP: commit {OLD[:8]} is not in this clone: its store is imitated, and going back to it is not tested")
        origin = imitated(tmp)
    else:
        said = run_code(old, origin, "build")
        check(said == f"ok {SIZES}", f"the old code builds the store ({said})")
        same = imitated(tmp)
        check(snapshot(origin) == {p.replace(str(same), str(origin)): data for p, data in snapshot(same).items()},
              "the imitation is byte for byte the old code's store")
    root = Path(shutil.copytree(origin, tmp / "upgraded"))
    start_refused(root, "a store of the old code", "`main.py --accept-unsigned` once, or the records were removed")
    before = snapshot(root)
    code, said = command(root, yes=False)
    check(code == 0 and snapshot(root) == before, f"the list changes nothing ({code})")
    check("tenant 't1': 8 leaves, 3 wait for a checkpoint, last checkpoint 2025-06-15 15:06:40 UTC" in said
          and "tenant 't2': 2 leaves, 2 wait for a checkpoint, last checkpoint none" in said
          and "tenant 't3': 1 leaves, 0 wait" in said and "a store whose records were removed looks the same" in said,
          f"the list names each log, what waits and since when ({said})")
    code, said = command(root)
    check(code == 0 and "Accepted 3 log(s)" in said, f"--yes accepts them ({code}, {said})")
    check((root / tail_file.MARKER).read_bytes() == b"fengarde.seal.tail.v1 ready\n", "the marker says ready")
    opens(root, origin, "the accepted store")
    early = Path(shutil.copytree(root, tmp / "no-line-yet"))
    s = start(root, fast=False)
    s.append("t1", [doc("t1", "d")], T0 + 1)
    s.checkpoint("t1", T0 + 1)
    s.close()
    if old is not None:
        first = Path(shutil.copytree(origin, tmp / "marker-only"))
        tail_file.write_marker(first, tail_file.ACCEPTING)
        for store, what in ((first, "only the marker"), (root, "records")):
            before = snapshot(store)
            said = run_code(old, store, "append")
            check("refused: " in said and tail_file.MARKER in said and snapshot(store) == before,
                  f"the old code refuses a store with {what} ({said})")
        # the marker removed by hand
        (early / tail_file.MARKER).unlink()
        said = run_code(old, early, "append")
        check(said.startswith("ok"), f"without the marker and a line with `tail: 1`, the old code opens the store ({said})")
        start_refused(early, "what the old code added is not taken over", "an older WS-10 may have run")
        (root / tail_file.MARKER).unlink()
        before = snapshot(root)
        said = run_code(old, root, "append")
        check("refused: " in said and snapshot(root) == before, f"without the marker, the old code refuses `tail: 1` ({said})")
        start(root).close()
        check((root / tail_file.MARKER).exists(), "and today's code opens it and writes the marker again")
    return origin


# --- 2. and 4. a crash at every call --------------------------------------------------------------------

def crash_everywhere(tmp: Path, origin: Path, name: str, damage: Callable[[Path], None], tenant: str | None,
                     unsynced: Callable[[Path, FaultDisk], None] | None = None, *, sizes: dict[str, int]) -> int:
    """The command stopped, or an error, at each call. `unsynced`: entries that
    are in the page cache only when the command starts."""
    n = at = 0
    calls, names = 1, [""]
    while at <= calls:
        more = ("error", "killed", "power cut, half on disk")
        named = names[at - 2:at] == [f"rename to {TAIL}", "fsync the directory"]    # a record whose name is not on disk yet
        some = more if "--every" in sys.argv else ("killed",) if named else more[at % 5:][:1]
        for mode in ("power cut", *some) if at else ("power cut",):
            n += 1
            root = Path(shutil.copytree(origin, tmp / f"{name}-{n}"))
            damage(root)
            with FaultDisk() as disk:
                if unsynced:
                    unsynced(root, disk)
                like = Path(shutil.copytree(root, tmp / f"{name}-{n}-like"))
                on_disk = {os.path.relpath(p, root): inode.disk for p, inode in disk.entries.items()}
                who = f"{name}: {mode} at call {at}"
                disk.arm(stop_at=at if at and mode != "error" else None, half="half" in mode,
                         fail_at={at} if mode == "error" else ())
                try:
                    code, said = command(root, tenant=tenant)
                    if at == 0:
                        calls, names = len(disk.calls), disk.calls
                    check(code == (2 if mode == "error" else 0) or (at == calls and mode == "error"),
                          f"{who} of {calls}: exit {code} ({said})")
                except Stop:
                    close_logs()
                who += f" ({disk.calls[at - 1] if at else 'none'})"
                if mode == "killed":
                    disk.kill()
                elif mode != "error" and (at or not unsynced):
                    disk.power_cut(data="half" if "half" in mode else "lost")
                elif at == 0:
                    disk.power_cut()
                if unsynced and at and mode.startswith("power"):
                    shutil.rmtree(like)                  # what only the page cache had is lost with it, before it was accepted
                    like = Path(shutil.copytree(origin, like))
                    for path, data in on_disk.items():
                        (like / path).write_bytes(data)
                marker = tail_file.read_marker(root)
                if tenant is None and marker != tail_file.READY:
                    start_refused(root, who)
                try:
                    start(root).close()
                    ok = True
                except log_store.LogIntegrityError:
                    ok = False
                if not ok:
                    code, said = command(root, tenant=tenant)
                    check(code == 0, f"{who}: the same command goes on ({said})")
                disk.power_cut()
                got = {t: log_store._size(tdir(root, t) / st.LEAVES) // 32 for t in sizes}
                opens(root, like, who, got if unsynced and at else sizes, both=False)
                if at == 0:
                    check(got == sizes, f"{who}: {got}")
            shutil.rmtree(root)
            shutil.rmtree(like)
        at += 1
    return n


def waiting_in_the_page_cache(root: Path, disk: FaultDisk) -> None:
    """One more entry of t2, waiting for its fsync since the old WS-10 was killed.
    And in t1 the newest checkpoint line and what waits for one: the old WS-10's
    fsync of it failed, so a new fsync succeeds without writing it."""
    x = doc("t2", "late")
    d = tdir(root, "t2")
    for name, data in ((st.INPUTS, st.input_line(2, x)), (st.LEAVES, sealing.leaf_hash(x))):
        with log_store.open(d / name, "ab", buffering=0) as f:       # type: ignore[attr-defined]
            f.write(data)
    d = tdir(root, "t1")
    lines = (d / st.INPUTS).read_bytes().splitlines(True)
    for name, keep in ((st.INPUTS, len(b"".join(lines[:-3]))), (st.LEAVES, 5 * 32), (st.CATCHUP, 0), (st.CHECKPOINTS, 0)):
        data = (d / name).read_bytes()
        with log_store.open(d / name, "r+b", buffering=0) as f:      # type: ignore[attr-defined]
            f.truncate(keep)
            os.fsync(f.fileno())
            f.seek(keep)
            f.write(data[keep:])
            disk.fail_fsync(name)
            with contextlib.suppress(OSError):
                os.fsync(f.fileno())


# --- 3. refusals ----------------------------------------------------------------------------------------

def refuses(root: Path, who: str, words: str, tenant: str | None = None) -> None:
    before = snapshot(root)
    for yes in (False, True):
        code, said = command(root, yes=yes, tenant=tenant)
        check(code == 2 and words in said, f"{who}: refused ({code}, {said})")
    check(snapshot(root) == before, f"{who}: nothing changed")


def test_refusals(tmp: Path, origin: Path) -> None:
    n = [0]

    def copy(accepted: bool = False) -> Path:
        n[0] += 1
        root = Path(shutil.copytree(origin, tmp / f"refusal-{n[0]}"))
        if accepted:
            assert command(root)[0] == 0
        return root
    root = copy(accepted=True)
    refuses(root, "a store that is ready", "has been accepted, or was new")
    (root / tail_file.MARKER).unlink()
    refuses(root, "records without a marker", f"has a {TAIL}")
    for d in ("t1", "t3"):
        (tdir(root, d) / TAIL).unlink()
    (tdir(root, "t2") / TAIL).write_bytes(b"")
    refuses(root, "one tail.sig, not even a valid one", f"has a {TAIL}")
    root = copy(accepted=True)
    s = start(root, fast=False)
    s.append("t2", [doc("t2", "d")], T0)
    s.checkpoint("t2", T0)
    s.close()
    for f in [*root.glob(f"*/{TAIL}"), root / tail_file.MARKER]:
        f.unlink()
    refuses(root, "a line with `tail: 1`", "was written by a WS-10 with tail records")
    tail_file.write_marker(root, tail_file.ACCEPTING)
    refuses(root, "a line with `tail: 1`, marker `accepting`", "was written by a WS-10 with tail records")
    root = copy()
    (tdir(root, "t3") / log_store.HALT).write_text("test", encoding="utf-8")
    refuses(root, "a halted log", "find out why")
    refuses(root, "a halted log, --tenant", "find out why", "t1")
    root = copy()
    (root / tail_file.MARKER).write_bytes(b"something else")
    refuses(root, "another marker", "is not the marker")
    refuses(root, "another marker, --tenant", "is not the marker", "t1")
    root = copy()
    b = bytearray((tdir(root, "t2") / st.LEAVES).read_bytes())
    b[0] ^= 1
    (tdir(root, "t2") / st.LEAVES).write_bytes(bytes(b))
    before = snapshot(root)
    check(command(root, yes=False)[0] == 2 and snapshot(root) == before, "a leaf that is not the hash of its line: the list refuses")
    refuses(tmp / "nowhere", "no store", "there is no store")
    check(not (tmp / "nowhere").exists(), "and none is made")
    root = copy()
    with accept_unsigned.StoreLock(root):
        refuses(root, "a store in use", "")
    empty = tmp / "empty"
    empty.mkdir()
    check(command(empty)[0] == 0 and not (empty / tail_file.MARKER).exists(), "a store without entries: nothing to accept")
    # --tenant
    refuses(copy(), "a store that never had records, --tenant", "never had tail records", "t1")
    root = copy(accepted=True)
    refuses(root, "a log that a start opens", "there is nothing to accept", "t1")
    refuses(root, "a tenant without a log", "holds no log of tenant", "t9")
    tail_file.write_marker(root, tail_file.ACCEPTING)
    (tdir(root, "t1") / TAIL).unlink()
    refuses(root, "marker `accepting`, --tenant", "did not finish on this store", "t1")


def test_list(tmp: Path, origin: Path) -> None:
    def listed(root: Path, tenant: str | None, who: str, words: tuple[str, ...]) -> None:
        d, before = tdir(root, "t1"), snapshot(root)
        code, said = command(root, yes=False, tenant=tenant)
        check(code == 0 and snapshot(root) == before, f"{who}: the list changes nothing ({code}, {said})")
        plan = re.findall(r"with --yes: (.*)", said)
        check(len(plan) == len(words) and all(w in p for w, p in zip(words, plan)), f"{who}: the list names all of it ({said})")
        code, done = command(root, tenant=tenant)
        check(code == 0 and done.startswith(said.split(accept_unsigned.NOTE)[0]), f"{who}: --yes prints the same list ({done})")
        check(re.sub(r"(torn|refused)-\d+", r"\1-<ns>", "\n".join(re.findall("done: (.*)", done))).split("\n") == plan,
              f"{who}: and does what it says ({done})")
        lost = {p.name: before[str(p)][len(p.read_bytes()):] for p in map(Path, before) if p.parent == d
                and p.name not in (TAIL, log_store.NODES) and len(p.read_bytes()) < len(before[str(p)])}
        check(lost == {p.name.split(".torn-")[0]: p.read_bytes() for p in d.glob("*.torn-*")}
              and all(f"({len(data)} bytes) moved to {name}.torn-<ns>" in said for name, data in lost.items()),
              f"{who}: what is cut is in the copies, and the sizes in the list are right ({sorted(lost)})")
        start(root).close()

    def cut(root: Path) -> None:
        d = tdir(root, "t1")
        (d / st.INPUTS).write_bytes(b"".join((d / st.INPUTS).read_bytes().splitlines(True)[:-2]) + b"7 [to")
        with open(d / st.CATCHUP, "ab") as f:
            f.write(b"1 [torn")
    every = ("nodes.bin: written again", "leaves.bin: 2 leaves without an input line in inputs.log (64 bytes)",
             "inputs.log: ", "catchup.log: ")
    root = Path(shutil.copytree(origin, tmp / "list"))
    cut(root)
    with open(tdir(root, "t1") / st.CHECKPOINTS, "ab") as f:
        f.write(b'{"body":')
    listed(root, None, "a store of the old code with torn files", (*every, "checkpoints.jsonl: a partial checkpoint line"))
    root = Path(shutil.copytree(origin, tmp / "list-one"))
    assert command(root)[0] == 0
    cut(root)
    line = tdir(root, "t1") / st.CHECKPOINTS
    line.write_bytes(line.read_bytes()[:-1])
    listed(root, "t1", "--tenant, input lines removed", (*every, "checkpoints.jsonl: kept a complete", f"{TAIL}: kept as"))


# Below the last checkpoint: neither the command nor a start reads it before the full verify (Part 4 of the amendment).
BELOW = {"a leaf under a checkpoint changed", "the older checkpoint line removed",
         "a checkpoint line replaced by the one before it", "a checkpoint line replaced by the one before it, in other bytes"}


def test_accepted_runs(tmp: Path) -> tuple[int, int]:
    """Every damaged store either ends in a log that the next start opens, the full
    verify passes and a checkpoint covers, or is refused and left as it is."""
    stores, got, halted = starts.Stores(tmp), {0: 0, 2: 0}, set()

    def runs(root: Path, who: str) -> bool:
        """False: the full verify halted it, and nothing was signed."""
        signed = tdir(root, "t1") / st.CHECKPOINTS
        before = signed.read_bytes() if signed.exists() else b""
        r = starts.Running(root)
        if r.halted():
            stopped = [(x.tenant_id, x.halted) for x in r.service.sealer.stopped()]
            r.service.tick()
            check(stopped == [("t1", True)] and signed.read_bytes() == before, f"{who}: halted, and nothing signed ({stopped})")
            r.service.sealer.close()
            return False
        log = r.service.sealer.tenant("t1")
        check(log.repairs == [], f"{who}: accepted, and the next start has nothing to repair ({log.repairs})")
        check(log.vouched and not r.fatal, f"{who}: accepted, and the full verify passes ({r.fatal})")
        acks = r.service.handle_batch([starts.leaf_msg("after")])
        log = r.service.sealer.tenant("t1")
        r.service.sealer.checkpoint("t1", T0 + 99)
        check(acks == [None] and log.last_checkpoint is not None and log.last_checkpoint["tree_size"] == log.size,
              f"{who}: accepted, and sealed on ({acks})")
        r.service.sealer.close()
        return True
    for what, names, change in starts.tampering():
        for name in names:
            for tenant in ("t1", None):
                root = stores.copy(name)
                d = tdir(root, "t1")
                change(d)
                who = f"{name}: {what}, then {'--tenant' if tenant else 'the upgrade'}"
                if all((d / p.name).exists() and p.read_bytes() == (d / p.name).read_bytes()
                       for p in tdir(stores.tmp / name, "t1").iterdir() if p.name != TAIL):
                    continue                     # only the record is damaged: test_one_log
                if tenant is None:               # the same files as a WS-10 without tail records leaves them
                    (root / tail_file.MARKER).unlink()
                    if tail_file.exists(d):
                        (d / TAIL).unlink()
                    if (d / st.CHECKPOINTS).exists():
                        (d / st.CHECKPOINTS).write_bytes((d / st.CHECKPOINTS).read_bytes().replace(b',"tail":1', b""))
                before = snapshot(root)
                code, said = command(root, tenant=tenant)
                got[code] += 1
                if code:
                    check(snapshot(root) == before, f"{who}: refused, and nothing changed")
                    check("there is nothing to accept" in said or "INTERFACE.md" in said, f"{who}: says what to do ({said})")
                    continue
                try:
                    if not runs(root, who):
                        halted.add(what)
                except Exception as exc:  # noqa: BLE001 -- a failure of the test
                    check(False, f"{who}: accepted, but the next start does not run ({exc!r})")
    check(halted == BELOW, f"only damage below the last checkpoint waits for the full verify ({halted ^ BELOW})")
    # nothing waits, and the last input line is gone: which file it names, and the two ways on (INTERFACE.md)
    def cut(name: str) -> Path:
        root = stores.copy(starts.ONLY)
        (root / tail_file.MARKER).unlink()
        d = tdir(root, "t1")
        (d / TAIL).unlink()
        (d / st.CHECKPOINTS).write_bytes((d / st.CHECKPOINTS).read_bytes().replace(b',"tail":1', b""))
        starts.set_lines(d / name, starts.lines_of(d / name)[:-1])
        return root
    root = stores.copy(starts.ONLY)
    starts.set_lines(tdir(root, "t1") / st.INPUTS, starts.lines_of(tdir(root, "t1") / st.INPUTS)[:-1])
    check(command(root, tenant="t1")[0] == 2, "--tenant refuses it")
    tdir(root, "t1").rename(stores.tmp / "aside")
    check(runs(root, "--tenant refused, and the log moved out"), "then the next start runs without the command")
    for name in (st.INPUTS, st.CATCHUP):
        root = cut(name)
        code, said = command(root)
        check(code == 2 and f"{name} " in said and st.LEAVES not in said, f"{name} is the file at fault ({said})")
        shutil.copy(tdir(stores.tmp / starts.ONLY, "t1") / name, tdir(root, "t1") / name)
        check(command(root)[0] == 0 and runs(root, f"{name} put back"), f"with the original {name} back it is accepted")
        root = cut(name)
        tdir(root, "t1").rename(stores.tmp / f"aside-{name}")
        check(command(root)[0] == 0 and runs(root, f"{name}: a new log for the tenant"),
              "with the log's directory moved out of the store the command and the next start go on")
    return got[0], got[2]


def test_missing_key(tmp: Path) -> None:
    """The deployment has a new key, and the old one is not in SEAL_TRUSTED_KEYS_FILE yet."""
    old, both = sl.KeyMap(K2, its.verifier(K2)), sl.KeyMap(K1, its.verifier(K1, K2))
    for tenant in (None, "t1"):
        root = tmp / f"rotated-{tenant}"
        s = sl.Sealer(root, old, allow_test_signer=True)
        for i in range(3):
            s.append("t1", [doc("t1", f"r{i}")], T0)
            if i < 2:
                s.checkpoint("t1", T0 + i)
        s.close()
        d = tdir(root, "t1")
        (d / TAIL).unlink()
        if tenant is None:
            (root / tail_file.MARKER).unlink()
            (d / st.CHECKPOINTS).write_bytes((d / st.CHECKPOINTS).read_bytes().replace(b',"tail":1', b""))
        before = snapshot(root)
        for yes in (False, True):
            code, said = command(root, tenant=tenant, yes=yes)
            check(code == 2 and "SEAL_TRUSTED_KEYS_FILE" in said and K2.key_id in said and "do not fit" not in said,
                  f"--tenant {tenant}, yes {yes}: a missing key is named as that ({said})")
            check(snapshot(root) == before, f"--tenant {tenant}, yes {yes}: refused, and nothing changed")
        code, said = command(root, tenant=tenant, keys=both)
        check(code == 0, f"--tenant {tenant}: with the key back the same command accepts the log ({said})")
        s = sl.Sealer(root, both, allow_test_signer=True)
        check(s.tenant("t1").size == 3 and s.tenant("t1").repairs == [], f"--tenant {tenant}: and the log opens with every entry")
        s.close()


# --- 4. one log -----------------------------------------------------------------------------------------

def test_one_log(tmp: Path, origin: Path) -> int:
    accepted = Path(shutil.copytree(origin, tmp / "accepted"))
    assert command(accepted)[0] == 0

    def damaged(root: Path) -> None:
        (tdir(root, "t2") / TAIL).write_bytes((tdir(root, "t2") / TAIL).read_bytes().replace(b"a", b"b"))

    def gone(root: Path) -> None:
        (tdir(root, "t2") / TAIL).unlink()

    def changed(root: Path) -> None:
        d, new = tdir(root, "t2"), doc("t2", "b", 2)
        (d / st.INPUTS).write_bytes((d / st.INPUTS).read_bytes().replace(st.input_line(1, doc("t2", "b")), st.input_line(1, new)))
        hashes = [(d / st.LEAVES).read_bytes()[:32], sealing.leaf_hash(new)]
        (d / st.LEAVES).write_bytes(b"".join(hashes))
        (d / log_store.NODES).write_bytes(sealing.MerkleLog.from_leaf_hashes(hashes).root())

    def unknown_key(root: Path) -> None:
        p = tdir(root, "t2") / TAIL
        rec = tail_record.parse_slot(p.read_bytes()[:4096]).record or tail_record.parse_slot(p.read_bytes()[4096:]).record
        assert rec is not None
        rec = rec._replace(key_id=K2.key_id)
        p.write_bytes(tail_record.encode_slot(rec, K2.sign(tail_record.signed_bytes(rec))).ljust(8192, b"\0"))

    def too_many(root: Path) -> None:
        docs = [doc("t2", f"n{i}") for i in range(501)]
        for name, data in ((st.INPUTS, b"".join(st.input_line(2 + i, x) for i, x in enumerate(docs))),
                           (st.LEAVES, b"".join(map(sealing.leaf_hash, docs)))):
            with open(tdir(root, "t2") / name, "ab") as f:
                f.write(data)

    def older_line(root: Path) -> None:
        """A checkpoint of an older WS-10 that was started by force."""
        p = tdir(root, "t2") / TAIL
        record = p.read_bytes()
        s = start(root, fast=False)
        s.checkpoint("t2", T0)
        s.close()
        p.write_bytes(record)
        line = json.loads((tdir(root, "t2") / st.CHECKPOINTS).read_bytes())
        del line["local"]["tail"]
        (tdir(root, "t2") / st.CHECKPOINTS).write_bytes(json.dumps(line, separators=(",", ":"), sort_keys=True).encode() + b"\n")
    for damage, words in ((damaged, "no whole record"), (gone, "tail.sig"), (changed, "do not hold what"), (unknown_key, "key"),
                          (too_many, "more than one batch"), (older_line, "older WS-10")):
        who = f"--tenant, {damage.__name__}"
        for marker in (True, False):
            root = Path(shutil.copytree(accepted, tmp / f"one-{damage.__name__}-{marker}"))
            damage(root)
            if not marker:
                (root / tail_file.MARKER).unlink()
            start_refused(root, f"{who}, marker {marker}", "" if not marker else words)
            like = Path(shutil.copytree(root, tmp / f"one-{damage.__name__}-{marker}-like"))
            before = snapshot(root)
            code, said = command(root, yes=False, tenant="t2")
            check(code == 0 and "A start refuses this log: " in said and snapshot(root) == before, f"{who}: listed ({code}, {said})")
            code, said = command(root, tenant="t2")
            check(code == 0, f"{who}: accepted ({code}, {said})")
            old = [p.read_bytes() for p in tdir(root, "t2").glob(f"{TAIL}.refused-*")]
            check(old == ([] if damage is gone else [(tdir(like, "t2") / TAIL).read_bytes()]), f"{who}: the old tail.sig is kept")
            rec = tail_record.parse_slot((tdir(root, "t2") / TAIL).read_bytes()[:4096]).record
            check(rec is not None and rec.seq == 1, f"{who}: `seq` starts at 1 ({rec})")
            opens(root, like, who, {**SIZES, "t2": 503 if damage is too_many else 2})
    shutil.rmtree(tdir(accepted, "t1"))
    return crash_everywhere(tmp, accepted, "one log", damaged, "t2", sizes={"t2": 2, "t3": 1})


# --- 5. main.py -----------------------------------------------------------------------------------------

def test_main(tmp: Path) -> None:
    root, key = tmp / "main", tmp / "seal.key"
    signer, _ = keygen.ensure_key(key)
    s = sl.Sealer(root, sl.KeyMap(signer, signer.verify if hasattr(signer, "verify") else ws10.load_trusted(signer, None).verify))
    s.append("t1", [doc("t1", "a")], T0)
    s.tenant("t1").sync()
    s.close()
    for f in [*root.glob(f"*/{TAIL}"), root / tail_file.MARKER]:
        f.unlink()
    env = {"SEAL_STORE_DIR": str(root), "SEAL_KEY_FILE": str(key), "SEAL_TRUSTED_KEYS_FILE": ""}

    said = io.StringIO()

    def run(*argv: str) -> int:
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(said):
            try:
                return ws10.main(list(argv))
            except SystemExit as exc:
                return int(exc.code or 0)
    before = snapshot(root)
    check(run() == 2, "a start on an existing store without records: exit 2")
    check(run("--yes") == 2 and run("--tenant", "t1") == 2, "--yes and --tenant need --accept-unsigned")
    check(run("--accept-unsigned") == 0 and snapshot(root) == before, "the list: exit 0, nothing changed")
    check(run("--accept-unsigned", "--tenant", "t1", "--yes") == 2 and snapshot(root) == before, "--tenant on such a store: exit 2")
    check(run("--accept-unsigned", "--yes") == 0, "--yes: exit 0")
    check(run("--accept-unsigned", "--yes") == 2, "a second time: exit 2")
    with mock.patch.object(tail_file, "open_file_limit", lambda: tail_file.SPARE_FILES):
        check(run() == 2 and "too many open files; not starting (1 logs need up to 65 open files" in said.getvalue(),
              f"more logs than files may be open: exit 2 and the reason ({said.getvalue()[-300:]})")
    lock, sealer = ws10.open_sealer(root, sl.KeyMap(signer, ws10.load_trusted(signer, None).verify))
    check(sealer.tenant("t1").size == 1, "the service opens the store")
    sealer.close()
    lock.release()


def main() -> int:
    Logger.error = Logger.warn = Logger.info = lambda *a, **kw: None     # type: ignore[method-assign,assignment]
    with temp_store() as t:
        tmp = Path(t)
        t0 = time.perf_counter()

        def lap(what: str) -> None:
            print(f"  {what}: {time.perf_counter() - t0:.1f} s")
        origin = test_old_store(tmp)
        two = Path(shutil.copytree(origin, tmp / "two"))         # two logs: enough for every kind of call, and faster
        shutil.rmtree(tdir(two, "t3"))
        n = crash_everywhere(tmp, two, "the store", lambda root: None, None, waiting_in_the_page_cache,
                             sizes={"t1": SIZES["t1"], "t2": 3})
        lap(f"{n} runs of the command, stopped or failed")
        test_refusals(tmp, origin)
        test_list(tmp, origin)
        lap("refusals and the list")
        (tmp / "damaged").mkdir()
        lap("%d damaged stores accepted, %d refused" % test_accepted_runs(tmp / "damaged"))
        test_missing_key(tmp)
        n += test_one_log(tmp, origin)
        lap("one log")
        test_main(tmp)
    if FAILS:
        print(f"[FAIL] ws10 signed tail, the command: {len(FAILS)} check(s) failed")
        return 1
    print(f"[OK] ws10 signed tail, the command: a store of the code before it is refused, listed, accepted, opened and sealed "
          f"on; stopped or failed at every call ({n} runs) the same command goes on; its refusals change nothing")
    return 0


if __name__ == "__main__":
    sys.exit(main())
