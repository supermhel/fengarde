"""shared/seal_state.py tests (ADR-013 Amendment 4, step 1: rows 9 to 14 of A3,
"an earlier state of this log", and the rule of A1).

Covers:
- the five numbers: every combination of smaller, equal and larger, against a
  second formulation (the larger of each number, compared as a whole), and the
  same at the lowest values (an empty log, no gap, no checkpoint);
- small histories against a reference that compares contents: which record
  counts, and whether the start is refused, for every pair of logs of up to
  three steps; no honest pair is refused;
- `seq` does not decide: the log of a store that was accepted again;
- consistency proofs and roots, right and wrong, for every pair of sizes up to
  64, an empty log included; another root, another checkpoint line; a call
  without a root and a proof, or with both;
- a proof that fails is no verdict: an honest log with one damaged hash in
  `nodes.bin`, where only the root from the leaves gives the right answer;
- `newest`: two records with one `seq`, another tenant, store or key, a changed
  record, an older record that fails; torn and empty slots;
- `read_slots`: a read-only file, a link, a wrong size, no file, errors of the
  system, a file replaced while it is opened;
- `where_to_put`: its four cases, and every sequence of up to three records
  from every kind of file, with a write that is cut off.

The signer is a stand-in (HMAC): this module only calls `verify`. The record
itself is tested in services/ws10-sealer/test_tail_record.py.

Run: python services/shared/test_seal_state.py
"""
from __future__ import annotations

import errno
import functools
import hashlib
import hmac
import itertools
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, NamedTuple, Sequence
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shared import seal_state as ss  # noqa: E402
from shared import sealing  # noqa: E402
from shared import tail_record as tr  # noqa: E402
from shared.tail_record import Held, RecordRefused  # noqa: E402

FAILS: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond and msg not in FAILS:
        FAILS.append(msg)


def raised(fn: Callable[..., Any], *a: Any, **kw: Any) -> Exception | None:
    try:
        fn(*a, **kw)
    except Exception as exc:  # noqa: BLE001 -- the caller checks the type
        return exc
    return None


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Key:
    def __init__(self, name: str):
        self.secret, self.key_id = name.encode(), sha(name)[:16]

    def sign(self, body: bytes) -> bytes:
        return hmac.new(self.secret, body, hashlib.sha512).digest()


K1, K2 = Key("deployment"), Key("unknown")


def verify(key_id: str, body: bytes, sig: bytes) -> bool:
    return key_id == K1.key_id and hmac.compare_digest(K1.sign(body), sig)


def slot(seq: int, held: Held, *, tenant: str = "acme", store: str = "local", key: Key = K1, signer: Key | None = None) -> bytes:
    rec = tr.TailRecord(tenant, store, key.key_id, seq, held)
    return tr.encode_slot(rec, (signer or key).sign(tr.signed_bytes(rec)))


@functools.cache
def newest(*slots: bytes) -> ss.Found | None:
    return ss.newest(slots, "acme", "local", verify)


EMPTY, TORN = bytes(tr.SLOT_SIZE), b"torn".ljust(tr.SLOT_SIZE, b"\0")
LEAVES = [sealing.leaf_hash(b"%d" % i) for i in range(64)]
TREE = sealing.MerkleLog.from_leaf_hashes(LEAVES)


@functools.cache
def root(size: int) -> str:
    return TREE.root(size).hex()


def plain(size: int, checkpoints: int = 0, **more: int) -> Held:
    """What a log holds with the first `size` leaves of TREE and the lines `line 1`, `line 2` and so on."""
    numbers = {"inputs_bytes": 8 + 9 * size, "catchup_bytes": 0, "last_gap": -1, **more}
    return Held(size=size, root_hash=root(size), checkpoints=checkpoints,
                last_checkpoint=sha(f"line {checkpoints}") if checkpoints else None, **numbers)


# --- the five numbers ----------------------------------------------------------

NUMBERS = ("size", "inputs_bytes", "catchup_bytes", "last_gap", "checkpoints")


def lattice(store: Held, copy: Held) -> str:
    """Rows 12 to 14 of A3 in other words: put the larger of each number together. Whoever says exactly that says
    everything the other one says; the store wins a tie."""
    s, c = ([getattr(h, n) for n in NUMBERS] for h in (store, copy))
    both = [max(pair) for pair in zip(s, c)]
    return "store" if s == both else "copy" if c == both else "neither"


def numbers() -> None:
    base = {"size": 10, "inputs_bytes": 100, "catchup_bytes": 50, "last_gap": 4, "checkpoints": 3}
    large = plain(**base)
    seen = set()
    for diff in itertools.product((-1, 0, 1), repeat=5):
        small = plain(**{n: v + d for (n, v), d in zip(base.items(), diff)})
        want = lattice(small, large)
        seen.add(want)
        check(ss.which_counts(small, large) == want, f"which counts, the store differs by {diff}: {want}")
        check(ss.which_counts(large, small) == lattice(large, small), f"which counts, the copy differs by {diff}")
        line = sha(f"line {small.checkpoints}")
        more = [n for n, d in zip(NUMBERS, diff) if d > 0]
        if more:
            shown: tuple[dict[str, Any], ...] = ({}, {"root": small.root_hash}, {"proof": []})
            for given in shown:
                why = ss.not_earlier(small, large, line=line, **given) or ""
                check(why and [n for n in NUMBERS if n in why] == more, f"numbers {diff}: larger in {more}, reason {why!r}")
        else:
            proof = TREE.consistency_proof(small.size, large.size)
            check(ss.not_earlier(small, large, line=line, root=small.root_hash) is None
                  and ss.not_earlier(small, large, line=line, proof=proof) is None, f"numbers {diff}: an earlier state")
    check(seen == {"store", "copy", "neither"}, "every row of the table was tried")

    low = [plain(s, k, inputs_bytes=8 + i, catchup_bytes=c, last_gap=g)
           for s, i, c, g, k in itertools.product((0, 1), (0, 1), (0, 1), (-1, 0), (0, 1))]
    for a, b in itertools.product(low, low):
        check(ss.which_counts(a, b) == lattice(a, b), f"which counts at the lowest values: {a} {b}")
        early = ss.not_earlier(a, b, line=a.last_checkpoint, root=a.root_hash) is None
        check(early == (lattice(b, a) == "store"), f"an earlier state at the lowest values: {a} {b}")
    for h in (low[0], large):
        check(ss.which_counts(h, None) == "store" and ss.which_counts(None, h) == "copy", "one record: it counts")
    check(ss.which_counts(None, None) == "none", "no record")


# --- small histories, against a reference that compares contents ------------------------

class Log(NamedTuple):
    """`leaves`: `a` and `b` are two contents, `A` is `a` stored without its input."""

    leaves: str = ""
    catchup: str = ""
    lines: tuple[str, ...] = ()


def histories(steps: int) -> list[Log]:
    out = {Log(): None}
    level = [Log()]
    for _ in range(steps):
        level = [new for log in level for new in (
            *(log._replace(leaves=log.leaves + leaf) for leaf in "abA"), log._replace(catchup=log.catchup + "+"),
            *(log._replace(lines=(*log.lines, f"{time} {log.leaves.lower()}")) for time in "12"))]
        out.update(dict.fromkeys(level))
    return list(out)


@functools.cache
def tree(leaves: str) -> sealing.MerkleLog:
    return sealing.MerkleLog.from_leaf_hashes(sealing.leaf_hash(x.encode()) for x in leaves)


@functools.cache
def held(log: Log) -> Held:
    gaps = [i for i, leaf in enumerate(log.leaves) if leaf.isupper()]
    return Held(size=len(log.leaves), root_hash=tree(log.leaves.lower()).root().hex(),
                inputs_bytes=8 + sum(3 if leaf.isupper() else 9 for leaf in log.leaves), catchup_bytes=7 * len(log.catchup),
                last_gap=gaps[-1] if gaps else -1, checkpoints=len(log.lines),
                last_checkpoint=sha(log.lines[-1]) if log.lines else None)


def begins_with(large: Log, small: Log) -> bool:
    """The model of A7: every file of `large` begins with that file of `small`."""
    return (large.leaves.startswith(small.leaves) and large.catchup.startswith(small.catchup)
            and large.lines[:len(small.lines)] == small.lines)


def inputs(log: Log) -> str:
    return "".join("---" if leaf.isupper() else leaf * 9 for leaf in log.leaves)


def shows(large: Log, small: Log) -> bool:
    """The same, as far as a record shows it. It names the last checkpoint line only, and of the inputs only where they
    end and the last gap."""
    n = len(small.lines)
    return (large.leaves.lower().startswith(small.leaves.lower()) and large.catchup.startswith(small.catchup)
            and len(large.lines) >= n and large.lines[:n][-1:] == small.lines[-1:]
            and len(inputs(large)) >= len(inputs(small)) and large.leaves.rfind("A") >= small.leaves.rfind("A"))


def start(store: Log, copy: Log, by_root: bool) -> str:
    """What a start will make of two records (step 2), with the files that the record that counts describes."""
    what = ss.which_counts(held(store), held(copy))
    if what == "neither":
        return "refused"
    large, small = (store, copy) if what == "store" else (copy, store)
    n = len(small.lines)
    files, size = tree(large.leaves.lower()), len(small.leaves)
    line = sha(large.lines[n - 1]) if n else None
    why = (ss.not_earlier(held(small), held(large), line=line, root=files.root(size).hex()) if by_root
           else ss.not_earlier(held(small), held(large), line=line, proof=files.consistency_proof(size)))
    return "refused" if why else what


def small_histories() -> None:
    logs = histories(3)
    hidden = honest = 0
    for store, copy in itertools.product(logs, logs):
        want = "store" if shows(store, copy) else "copy" if shows(copy, store) else "refused"
        for by_root in (True, False):
            got = start(store, copy, by_root)
            check(got == want, f"store {store}, copy {copy}, by {'root' if by_root else 'proof'}: {want}, not {got}")
        exact = "store" if begins_with(store, copy) else "copy" if begins_with(copy, store) else "refused"
        if exact != "refused":
            honest += 1
            check(want == exact, f"store {store}, copy {copy}: an honest pair is never refused")
        elif want != "refused":  # a known limit, pinned: a gap on one side only, or another line further up
            hidden += 1
            large, small = (store, copy) if want == "store" else (copy, store)
            check(large.leaves.lower().startswith(small.leaves.lower()), "and then no leaf is missing")
    check((len(logs), honest, hidden) == (194, 1612, 418), f"every pair was tried ({len(logs)}, {honest}, {hidden})")


def seq_does_not_decide() -> None:
    """`--accept-unsigned --tenant` starts `seq` at 1 again (tried on e0f2ec79: 1,170 leaves with seq 3 in the store,
    1,050 with seq 13 in the copy). Counting the higher seq would cut 120 acknowledged leaves."""
    log = sealing.MerkleLog.from_leaf_hashes(sealing.leaf_hash(b"%d" % i) for i in range(1170))
    old, new = (Held(n, log.root(n).hex(), 9 * n, 0, -1, 1, sha("line")) for n in (1050, 1170))
    low, high = newest(slot(3, new), slot(2, new)), newest(EMPTY, slot(13, old))
    assert low is not None and high is not None
    check((low.record.seq, high.record.seq) == (3, 13), "the copy has the higher seq")
    check(ss.which_counts(low.record.held, high.record.held) == "store", "a higher seq with fewer leaves does not count: store")
    check(ss.which_counts(high.record.held, low.record.held) == "copy", "a higher seq with fewer leaves does not count: copy")
    check(ss.not_earlier(old, new, line=sha("line"), proof=log.consistency_proof(1050)) is None, "it is an earlier state")


# --- an earlier state: proof, root, line -----------------------------------------------

def proofs() -> None:
    other = sealing.MerkleLog.from_leaf_hashes([*LEAVES[:-1], sealing.leaf_hash(b"x")])
    right = wrong = 0
    for n in range(65):
        large = plain(n)
        for m in range(n + 1):
            small = plain(m)

            def early(small: Held = small, large: Held = large, **given: Any) -> bool:
                return ss.not_earlier(small, large, line=None, **given) is None
            proof = TREE.consistency_proof(m, n)
            check(early(proof=proof) and early(root=root(m)), f"sizes {m} and {n}: an earlier state")
            right += 1
            flipped = [[*proof[:i], bytes([p[0] ^ 1]) + p[1:], *proof[i + 1:]] for i, p in enumerate(proof)]
            shorter = [[*proof[:i], *proof[i + 1:]] for i in range(len(proof))]
            elsewhere = [TREE.consistency_proof(*sorted(p)) for p in ((m, 64), (m + 1, n), (max(m - 1, 0), n)) if max(p) <= 64]
            for bad in (*flipped, *shorter, *elsewhere, [], [*proof, LEAVES[0]], [LEAVES[0], *proof], proof[::-1]):
                if bad != proof:
                    check(not early(proof=bad), f"sizes {m} and {n}: a wrong proof of {len(bad)} hashes")
                    wrong += 1
            for size in {0, m - 1, m + 1, n} - {-1, 65, m}:
                check(not early(root=root(size)), f"sizes {m} and {n}: the root at {size}")
            forged = small._replace(root_hash=sha("another"))
            check(not early(forged, proof=proof) and not early(forged, root=root(m)), f"sizes {m} and {n}: another smaller root")
            moved = large._replace(root_hash=sha("another"))
            if m:
                check(not early(large=moved, proof=proof), f"sizes {m} and {n}: another larger root")
            if m == n:
                check(not early(large=moved, root=root(m)), f"size {n} twice, two roots")
    large = plain(64)._replace(root_hash=other.root().hex())
    check(not ss.not_earlier(plain(63), large, line=None, proof=other.consistency_proof(63)),
          "a log that went on in another way after the smaller state")
    changed = sealing.MerkleLog.from_leaf_hashes([sealing.leaf_hash(b"x"), *LEAVES[1:]])
    for m in range(1, 65):       # the first leaf changed: the log's own proof is right, but for another small root
        large = plain(64)._replace(root_hash=changed.root().hex())
        check(ss.not_earlier(plain(m), large, line=None, proof=changed.consistency_proof(m)), f"the first leaf changed, size {m}")
        check(ss.not_earlier(plain(m), large, line=None, root=changed.root(m).hex()), f"the first leaf changed, size {m}, by root")
    check(right == 65 * 66 // 2 and wrong > 20_000, f"every pair up to 64 was tried ({right}, {wrong})")


def a_failed_proof_is_no_verdict() -> None:
    """An honest log of 64 leaves, the copy 44 behind, and one damaged hash in `nodes.bin`, which holds every complete
    subtree as `MerkleLog` does. A start that refuses on the proof alone refuses an honest log."""
    small, large = plain(20), plain(64)
    failed = 0
    nodes = [(h, i) for h in range(1, 7) for i in range(64 >> h)]
    for h, i in nodes:
        damaged = sealing.MerkleLog.from_leaf_hashes(LEAVES)
        damaged._levels[h][i] = bytes(32)
        why = ss.not_earlier(small, large, line=None, proof=damaged.consistency_proof(20))
        if why is not None:
            failed += 1
            check("the proof does not show" in why and "do not have" not in why, f"it claims no more than it knows: {why}")
        full = sealing.MerkleLog.from_leaf_hashes(damaged.leaf_hash_at(j) for j in range(64))       # reads the leaves only
        check(ss.not_earlier(small, large, line=None, root=full.root(20).hex()) is None,
              f"node {h}/{i} damaged: by the root from the leaves it is an earlier state")
    check((len(nodes), failed) == (63, 5), f"5 of the 63 hashes are in the proof ({failed} of {len(nodes)})")
    verdict = ss.not_earlier(small, large, line=None, root=sha("another")) or ""
    check("do not have its root" in verdict, "with a root it is a verdict")


def lines_and_arguments() -> None:
    good: dict[str, Any] = {"proof": TREE.consistency_proof(5, 9)}
    for given in (good, {"root": root(5)}):
        def why(small: Held, large: Held, line: str | None) -> str | None:
            return ss.not_earlier(small, large, line=line, **given)
        check(why(plain(5, 2), plain(9, 4), sha("line 2")) is None, "the line that the smaller record calls the last")
        for line in (sha("line 1"), sha("line 4"), sha("another"), None):
            check("checkpoint line" in (why(plain(5, 2), plain(9, 4), line) or ""), "another line, or none")
        check(why(plain(5), plain(9, 4), None) is None, "no checkpoint yet")
        check(why(plain(5), plain(9, 4), sha("line 1")), "a line, although the smaller record has none")
        moved = plain(9, 2)._replace(last_checkpoint=sha("another"))
        check(why(plain(5, 2), moved, sha("line 2")) and why(plain(5, 2), moved, sha("another")), "one count, two last lines")
    for given in ({}, {"root": root(5), **good}, {"root": None, "proof": None}):
        exc = raised(ss.not_earlier, plain(5), plain(9), line=None, **given)
        check(type(exc) is ValueError, f"exactly one of root and proof, else an error of the caller: {sorted(given)}")
        exc = raised(ss.not_earlier, plain(5, 1), plain(9, 1), line=None, **given)
        check(type(exc) is ValueError, "also when the line differs: no verdict without the leaves")


# --- the newest record of a file ----------------------------------------------------------

def newest_record() -> None:
    a, b = slot(4, plain(5)), slot(5, plain(6))
    for slots, i, seq in (((a, b), 1, 5), ((b, a), 0, 5), ((a, EMPTY), 0, 4), ((EMPTY, a), 1, 4),
                          ((TORN, a), 1, 4), ((b, TORN), 0, 5)):
        got = newest(*slots)
        check(got is not None and (got.slot, got.record.seq, got.raw) == (i, seq, slots[i]), f"the newest record: slot {i}, seq {seq}")
        check(got is not None and got.record.held == plain(seq + 1) and got.record.tenant_id == "acme", "with what it says")
    for pair in itertools.product((EMPTY, TORN), repeat=2):
        check(newest(*pair) is None, "no whole record")
    changed = tr.encode_slot(tr.TailRecord("acme", "local", K1.key_id, 9, plain(7)), K1.sign(b"something else"))
    for name, bad, words in (
            ("two records with one seq", slot(5, plain(7)), "same seq"),
            ("another tenant", slot(6, plain(7), tenant="other"), "names tenant"),
            ("another store", slot(6, plain(7), store="object-lock"), "names store"),
            ("an unknown key", slot(6, plain(7), key=K2), "missing from the configuration"),
            ("a key that did not sign it", slot(6, plain(7), signer=K2), "does not verify"),
            ("a changed record", changed, "does not verify"),
            ("an older record of another tenant", slot(1, plain(1), tenant="other"), "names tenant"),
            ("an older record of an unknown key", slot(1, plain(1), key=K2), "missing from the configuration"),
            ("a whole slot that is no record", (sha("x") + " x\n").encode().ljust(tr.SLOT_SIZE, b"\0"), "not hold a tail record")):
        alone = () if name == "two records with one seq" else ((bad, EMPTY), (EMPTY, bad))
        for slots in ((b, bad), (bad, b), *alone):
            exc = raised(newest, *slots)
            check(isinstance(exc, RecordRefused) and words in str(exc), f"refused: {name} ({exc!r})")


# --- reading the file -----------------------------------------------------------------------

def files() -> None:
    a, b = slot(4, plain(5)), slot(5, plain(6))
    with tempfile.TemporaryDirectory(prefix="seal-state-") as tmp:
        d = Path(tmp)
        path = d / "tail.sig"
        check(ss.read_slots(d) is None and ss.read_slots(d / "missing") is None, "no file: None")
        path.write_bytes(a + b)
        check(ss.read_slots(d) == [a, b], "both slots")

        os.chmod(path, stat.S_IREAD)
        check(ss.read_slots(d) == [a, b], "a file that cannot be written")
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
        real_open, flags = os.open, []
        nofollow, nonblock = 1 << 30, 1 << 29

        def recorded(p: Any, f: int, *more: Any, **kw: Any) -> int:
            flags.append(f)
            return real_open(p, f & ~nofollow & ~nonblock, *more, **kw)
        with (mock.patch.object(os, "open", recorded), mock.patch.object(os, "O_NOFOLLOW", nofollow, create=True),
              mock.patch.object(os, "O_NONBLOCK", nonblock, create=True)):
            check(ss.read_slots(d) == [a, b], "read through os.open")
        writes = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        check(flags and not any(f & writes for f in flags), "opened for reading only")
        check(all(f & nofollow for f in flags), "a link put there in the last moment is not followed")
        check(all(f & nonblock for f in flags), "a FIFO put there in the last moment does not block")

        for size in (0, 1, tr.SLOT_SIZE, tr.FILE_SIZE - 1, tr.FILE_SIZE + 1, 2 * tr.FILE_SIZE):
            path.write_bytes((a + b + a + b)[:size])
            check(isinstance(raised(ss.read_slots, d), RecordRefused), f"a file of {size} bytes is refused")
        path.write_bytes(a + b)
        named = os.lstat(path)
        for kind in (stat.S_IFLNK, stat.S_IFIFO, stat.S_IFDIR):
            fake = os.stat_result((kind | 0o777, *tuple(named)[1:]))
            with mock.patch.object(os, "lstat", return_value=fake):
                check(isinstance(raised(ss.read_slots, d), RecordRefused), f"not a regular file ({kind:o}): refused")
        (d / "directory" / "tail.sig").mkdir(parents=True)
        check(isinstance(raised(ss.read_slots, d / "directory"), RecordRefused), "a directory is refused")
        (d / "link").mkdir()
        try:
            os.symlink(path, d / "link" / "tail.sig")
        except OSError as exc:
            print(f"  [SKIP] a real link cannot be created here ({type(exc).__name__}); the same with a made-up one ran")
        else:
            check(isinstance(raised(ss.read_slots, d / "link"), RecordRefused), "a link to a good file is refused")

        # Errors of the system are no verdict, and never "no file".
        eio = OSError(errno.EIO, "Input/output error")
        for name, error in (("I/O error", eio), ("no permission", PermissionError(errno.EACCES, "denied"))):
            for call in ("lstat", "open", "fstat"):
                with mock.patch.object(os, call, side_effect=error):
                    check(raised(ss.read_slots, d) is error, f"{name} at {call} stays what it is")
        gone = FileNotFoundError(errno.ENOENT, "gone")
        with mock.patch.object(os, "open", side_effect=gone):
            check(raised(ss.read_slots, d) is gone, "a file that disappears while it is opened is not `no file`")
        (d / "second").mkdir()
        (d / "second" / "tail.sig").write_bytes(b + a)
        with mock.patch.object(os, "lstat", return_value=os.lstat(d / "second" / "tail.sig")):
            check(type(raised(ss.read_slots, d)) is OSError, "a file replaced while it is opened: try again")

        class Raw:
            """The open file; `read` gives at most `piece` bytes and nothing after `end`, or an error."""

            def __init__(self, f: Any, piece: int, end: int, error: OSError | None = None):
                self.f, self.piece, self.end, self.error = f, piece, end, error

            def __enter__(self) -> Raw:
                return self

            def __exit__(self, *exc: object) -> None:
                self.f.close()

            def fileno(self) -> int:
                return self.f.fileno()

            def read(self, n: int = -1) -> bytes:
                if self.f.tell() >= tr.SLOT_SIZE and self.error is not None:
                    raise self.error
                return self.f.read(max(0, min(n if n >= 0 else self.end, self.piece, self.end - self.f.tell())))

        def reading(*how: Any) -> Any:
            return mock.patch.object(ss, "open", lambda *x, **kw: Raw(open(*x, **kw), *how), create=True)
        with reading(1000, tr.FILE_SIZE):
            check(ss.read_slots(d) == [a, b], "a file that is read in pieces")
        for end in (0, tr.SLOT_SIZE, tr.FILE_SIZE - 1):
            with reading(tr.FILE_SIZE, end):
                check(type(raised(ss.read_slots, d)) is OSError, f"a file that ends after {end} bytes when it is read")
        with reading(tr.SLOT_SIZE, tr.FILE_SIZE, eio):
            check(raised(ss.read_slots, d) is eio, "one slot that cannot be read: an I/O error, not a torn slot")


# --- where the next record goes -----------------------------------------------------------------

def put(file: Sequence[bytes] | None, raw: bytes, seq: int) -> tuple[list[bytes], int | None]:
    """What step 2 will do with the answer: write one slot, or create the file again."""
    i = ss.where_to_put(newest(*file) if file is not None else None, raw, seq)
    if i is None or file is None:
        return [raw, EMPTY], i
    return [raw if j == i else old for j, old in enumerate(file)], i


def slots_to_write() -> None:
    a, b, c = slot(4, plain(5)), slot(5, plain(6)), slot(5, plain(7))
    for i, pair in enumerate(((b, a), (a, b))):
        have = newest(*pair)
        check(ss.where_to_put(have, b, 5) == i, "the same record: its own slot")
        check(ss.where_to_put(have, slot(6, plain(7)), 6) == 1 - i, "a lower seq there: the other slot")
        check(ss.where_to_put(have, slot(99, plain(7)), 99) == 1 - i, "a much lower seq there: the other slot")
        check(ss.where_to_put(have, c, 5) is None, "the same seq with other content: created again")
        check(ss.where_to_put(have, a, 4) is None, "a higher seq there: created again, also with that record in the other slot")
    check(ss.where_to_put(None, a, 4) is None, "no file, or no whole record: created")

    records = [(seq, slot(seq, plain(size))) for seq in (1, 2, 3) for size in (5, 6)]
    begin: list[Sequence[bytes] | None] = [None, *itertools.product((EMPTY, TORN), repeat=2)]
    begin += [pair for _, r in records for s in (EMPTY, TORN) for pair in ((r, s), (s, r))]
    tried = 0
    for first, order in itertools.product(begin, itertools.product(records, repeat=3)):
        file: Sequence[bytes] | None = first
        for seq, raw in order:
            before = newest(*file) if file is not None else None
            after, where = put(file, raw, seq)
            if where is not None and file is not None and file[where] != raw:       # written in place, cut off halfway
                cut = [raw[:200] + old[200:] if j == where else old for j, old in enumerate(file)]
                check(newest(*cut) == before, "a write that is cut off leaves the record from before")
            now = newest(*after)
            check(now is not None and now.raw == raw, "the record that was put there is the newest of its file")
            file = after
            tried += 1
    check(tried == 29 * 216 * 3, f"every sequence was tried ({tried})")


def main() -> int:
    for t in (numbers, small_histories, seq_does_not_decide, proofs, a_failed_proof_is_no_verdict, lines_and_arguments,
              newest_record, files, slots_to_write):
        try:
            t()
        except Exception as exc:  # noqa: BLE001 -- a test that breaks is a failure, and the others still run
            FAILS.append(f"{t.__name__} stopped: {type(exc).__name__}: {str(exc)[:200]}")
    if FAILS:
        print(f"[FAIL] seal state: {len(FAILS)} check(s) failed")
        for f in FAILS[:40]:
            print("  -", f[:300])
        return 1
    print("[OK] seal state: which record counts and what is an earlier state = the reference by contents, every combination of the "
          "five numbers, proofs and roots for every pair of sizes up to 64, newest record, read-only file, where a record goes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
