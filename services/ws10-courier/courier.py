"""WS-10 courier: signed checkpoints to a place outside this host (ADR-013
Amendment 4, step 4, B1 and B2).

Whoever controls the host can change the sealer's store, its code and its clock.
What counts against them is a copy they cannot take back, checked by somebody
else. :class:`Courier` puts each checkpoint that WS-10 has signed into a
:class:`bucket.Bucket`; `fengarde-verify --outside` compares.

- **It only reads the store, and holds no key that signs.** It checks signatures
  with the public keys the operator gave it, and writes to its own directory
  (`seal-outside`) only.
- **It sends only lines that the newest valid tail record counts.** A line that
  no record counts can still be cut after a crash, and what is outside cannot be
  taken back. So the record itself must be on disk before anything is sent:
  WS-10 syncs a line before the record that counts it, and :func:`_on_disk`
  waits for the record.
- **The newest line first, the rest after it.** `checkpoints.jsonl` is never
  pruned, so after an outage nothing is missing for good.
- **One line, one name, one content.** The body is the message that WS-10
  publishes for the line (`service.checkpoint_message`), which follows from the
  line and the one before it. The name holds the hash of the body.
- **`conflict`:** the newest record it has sent under is not an earlier state of
  the store. That is shown until an operator removes the note about it, and
  sending goes on: the other history then lies next to the first one, where the
  auditor finds it.

State per tenant under `seal-outside/<tenant directory>/`: `sent.json` (the
record of the last sending, signed by WS-10, the numbers of the lines that are
there, and the name of the newest object), and one `conflict-*.json` per conflict found.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

from shared import seal_state, sealing, tail_record
from shared.log import get_logger
from shared.seal_tiles import LEAVES, TENANT_DIR_HEX, TENANT_FILE, IndexReader, TileError, tenant_dir_name
from shared.tail_record import SLOT_SIZE, Held, TailRecord, VerifyFn

from bucket import Bucket, BucketError

STORE_KIND = "local"             # what WS-10 signs, also with a bucket (owner's answer 5)
OK, BEHIND, CONFLICT = "ok", "behind", "conflict"
SENT = "sent.json"
CONFLICT_FILES = "conflict-*.json"
MAX_PER_PASS = 200               # lines of one tenant after its newest one, so that no backlog holds up the others
MAX_S_PER_PASS = 30.0            # and at most so long for them: a slow storage must not make 200 lines an hour
GIVE_UP = 3                      # failures of the storage in a row, each for another tenant: it is down
POLL_S = 10.0
MAX_WAIT_S = 3600.0

_log = get_logger("ws10-courier")


class BadLine(ValueError):
    """A counted line that must not go out as it is: malformed, not signed by a
    trusted key, or not shown to follow from the line before it."""


def next_wait(failures: int) -> float:
    """How long to wait after so many failures in a row: 10 s without one, then
    twice as long each time, at most an hour."""
    return min(MAX_WAIT_S, POLL_S * 2.0 ** min(failures, 20))


def object_name(tenant_id: str, tree_size: int, body: bytes) -> str:
    """`<tenant directory>/<size, 20 digits>-<SHA-256 of the object>.json`, so whoever
    has a copy can check it against its name (`fengarde-verify --outside`). Not the hash
    of the store's line: that holds fields of the store which do not go out. The
    directory is the one of the store (a hash of the tenant id, which is safe in a
    path whatever the id is). A list by name is a list by size."""
    return f"{tenant_dir_name(tenant_id)}/{tree_size:020d}-{hashlib.sha256(body).hexdigest()}.json"


def parse_line(line: bytes, tenant_id: str, verify: VerifyFn) -> dict:
    """The checkpoint in a line of `checkpoints.jsonl`: its signed fields plus
    `signature` (hex). BadLine unless it is in canonical form, this tenant's, of a
    local store, and signed by a trusted key."""
    try:
        rec = json.loads(line.decode("utf-8"))
        text, signature = rec["body"], rec["sig"]
        cp = json.loads(text)
        body = text.encode("ascii")
        if sealing.checkpoint_body_of(cp) != body:
            raise ValueError("not canonical")
        raw = bytes.fromhex(signature)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise BadLine(f"is not a checkpoint ({type(exc).__name__})") from None
    if cp["tenant_id"] != tenant_id:
        raise BadLine("names another tenant")
    if cp["store"] != STORE_KIND:
        raise BadLine(f"claims store {cp['store']!r}")
    if not verify(cp["key_id"], body, raw):
        raise BadLine(f"is not signed by a trusted key (its key id is {cp['key_id']}; the trusted keys are in "
                      "SEAL_TRUSTED_KEYS_FILE)")
    return {**cp, "signature": raw.hex()}


def checkpoint_message(cp: dict, prev: dict | None, reader: IndexReader) -> dict:
    """What WS-10 publishes on `seal.checkpoints` for this line (its
    `service.checkpoint_message`; a test compares the two), with the consistency
    proof from the line before it. The proof is checked first: what is outside
    cannot be corrected. BadLine if it does not hold."""
    size, prev_size = cp["tree_size"], prev["tree_size"] if prev else 0
    if prev is not None:
        if prev_size > size:
            raise BadLine("has fewer leaves than the line before it")
        proof = reader.consistency_proof(prev_size, size)
        if not sealing.verify_consistency(prev_size, size, bytes.fromhex(prev["root_hash"]),
                                          bytes.fromhex(cp["root_hash"]), proof):
            raise BadLine("is not shown to follow from the line before it: leaves.bin or nodes.bin does not fit the "
                          "signed roots")
    else:
        proof = []
    msg = {"v": 1, "tenant_id": cp["tenant_id"], "kind": cp["kind"], "tree_size": size, "root_hash": cp["root_hash"],
           "time_ms": cp["time_ms"], "key_id": cp["key_id"], "signature": cp["signature"], "prev_tree_size": prev_size,
           "consistency_proof": sealing.proof_to_hex(proof), "store": cp["store"]}
    if "map_root" in cp:
        msg.update(map_root=cp["map_root"], map_size=cp["map_size"], map_from=cp["map_from"])
    return msg


def root_from_leaves(leaves: Path, size: int) -> str:
    """The root over the first `size` leaves, from `leaves.bin` alone (hex)."""
    done: list[tuple[int, bytes]] = []       # complete subtrees, (height, hash), highest first
    with open(leaves, "rb") as f:
        for _ in range(size):
            node = f.read(sealing.HASH_SIZE)
            if len(node) != sealing.HASH_SIZE:
                raise TileError(f"{LEAVES} has fewer than {size} leaves")
            height = 0
            while done and done[-1][0] == height:
                node = sealing.node_hash(done.pop()[1], node)
                height += 1
            done.append((height, node))
    root = done.pop()[1] if done else sealing.EMPTY_ROOT
    while done:
        root = sealing.node_hash(done.pop()[1], root)
    return root.hex()


def _on_disk(path: Path) -> None:
    """Wait until what was just read of this file is on disk, not only in memory: a
    power cut could otherwise take back a record that something was sent under.
    The file is opened for reading only and nothing in it changes. Where the system
    does not sync such a file (Windows, some network file systems) this does nothing."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in (errno.EBADF, errno.EINVAL, errno.EROFS, errno.ENOTSUP):
            raise
    finally:
        os.close(fd)


def write_file(path: Path, obj: Any) -> None:
    """Replace a file as a whole: after a crash it is the old one or the new one."""
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(sealing.canonical_json(obj) + b"\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    if os.name != "nt":
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


# --- which lines are there -----------------------------------------------------

def merge(ranges: list[list[int]], first: int, last: int) -> list[list[int]]:
    """`ranges` ([first, last] of line numbers, ascending, apart) with one more."""
    out: list[list[int]] = []
    for lo, hi in sorted([*ranges, [first, last]]):
        if out and lo <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out


def missing(ranges: list[list[int]], count: int) -> list[tuple[int, int]]:
    """The ranges of line numbers from 1 to `count` that are not in `ranges`."""
    out, at = [], 1
    for lo, hi in ranges:
        if lo > at:
            out.append((at, min(lo - 1, count)))
        at = max(at, hi + 1)
    if at <= count:
        out.append((at, count))
    return [(lo, hi) for lo, hi in out if lo <= hi]


def _apart(ranges: list[list[int]]) -> bool:
    """Whether these are pairs of line numbers as `merge` leaves them."""
    end = -1
    for lo, hi in ranges:
        if lo < max(1, end + 2) or hi < lo:
            return False
        end = hi
    return True


class Sent(NamedTuple):
    """What `sent.json` says."""

    record: TailRecord | None = None         # the newest one it has sent under
    raw: bytes = b""                         # its slot
    lines: list[list[int]] = []              # noqa: RUF012 -- never changed in place
    behind_since_ms: int | None = None
    newest: tuple[int, str] | None = None    # the highest line that has an object, and its name (`newest.Checker`)


class _Tenant:
    """One tenant in one pass."""

    def __init__(self, tenant_id: str, directory: Path):
        self.tenant_id = tenant_id
        self.dir = directory                 # on seal-outside
        self.sent = Sent()
        self.reader: IndexReader | None = None
        self.record: TailRecord | None = None
        self.raw = b""
        self.reason: str | None = None       # why something is not there yet
        self.loaded = False                  # `sent` is what sent.json says (or there is none)
        self.sendable = False

    @property
    def count(self) -> int:
        return self.record.held.checkpoints if self.record else 0

    def waiting(self) -> list[tuple[int, int]]:
        return missing(self.sent.lines, self.count)


class Courier:
    """One pass over every tenant: :meth:`run_once`. The caller waits between
    passes (:func:`next_wait` over `failures`)."""

    def __init__(self, store: Path, outside: Path, bucket: Bucket, verify: VerifyFn, *, clock: Callable[[], int]):
        self.store = Path(store)
        self.outside = Path(outside)
        self.bucket = bucket
        self.verify = verify
        self.clock = clock
        self.hold: str | None = None         # set: check everything, send nothing, and say this
        self.failures = 0                    # passes in a row in which the bucket failed
        self.more = False                    # the last pass left lines that the next one can send at once
        self.sent_objects = 0
        self.reasons: dict[str, str] = {}    # tenant -> why it is not ok
        self.states: dict[str, str] = {}     # tenant -> what the last pass returned
        self.behind_since: dict[str, int] = {}
        self._said: dict[str, tuple[str, str | None]] = {}
        self.beat: Callable[[], None] = lambda: None
        self._readers: dict[str, IndexReader] = {}
        self._bad: dict[str, dict[str, Any]] = {}    # tenant -> lines that will never go: {"lines", "why"}
        self.now: Callable[[], float] = time.monotonic
        self._until = float("inf")                   # `now` at which the older lines of the present tenant end
        self._down: str | None = None
        self._in_a_row = 0
        self._failed_in: dict[str, int] = {}         # tenant -> the last pass in which the storage failed on it
        self._pass = 0
        self._failed = False

    # --- one pass -------------------------------------------------------------
    def run_once(self) -> dict[str, str]:
        """Look at every tenant's log, send what is missing, and say how each one
        stands: `ok` (everything its record counts is there), `behind`, or
        `conflict`. An error is that tenant's reason; no error ends the pass.

        One object that the storage fails on says nothing about the others: the next
        tenant is tried. After GIVE_UP failures in a row the storage is taken as down
        for the rest of the round. Tenants that failed come last in the next pass, so a
        few bad objects do not keep the others from their turn."""
        self._pass += 1
        self._down, self._failed, self.more = self.hold, False, False
        try:
            tenants = [_Tenant(t, self.outside / tenant_dir_name(t)) for t in self._tenants()]
        except OSError as exc:
            return self._store_unreadable(f"the store cannot be read ({type(exc).__name__})")
        for t in tenants:
            self._guarded(t, self._look)
        tenants.sort(key=lambda t: self._failed_in.get(t.tenant_id, 0))
        for step in (self._send_newest, self._send_rest):
            self._down, self._in_a_row = self.hold, 0
            for t in tenants:
                self._guarded(t, step)
        self.failures = self.failures + 1 if self._failed else 0
        states = {t.tenant_id: self._finish(t) for t in tenants}
        self._say_what_changed(states)
        self.more = self.more and self._down is None
        return states

    def _guarded(self, t: _Tenant, step: Callable[[_Tenant], None]) -> None:
        self.beat()
        try:
            step(t)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            # nothing was compared and nothing is known to be there: the next pass tries again
            t.sendable = False
            t.reason = t.reason or f"{type(exc).__name__}: {str(exc)[:300]}"
            self._readers.pop(t.tenant_id, None)

    def _store_unreadable(self, reason: str) -> dict[str, str]:
        states = dict.fromkeys(self._known(), BEHIND)
        self.reasons = dict.fromkeys(states, reason)
        for tenant_id in states:
            self.behind_since.setdefault(tenant_id, self.clock())
        self._say_what_changed(states)
        if not states:
            _log.warn("the store cannot be read", reason=reason)
        return states

    def _tenants(self) -> list[str]:
        """Every tenant with a log in the store, and every one that something was
        sent for: a log that is gone is a finding, not a tenant less."""
        return sorted({*self._ids(self.store, TENANT_FILE), *self._known()})

    def _known(self) -> list[str]:
        out = []
        for path in sorted(self.outside.glob(f"*/{SENT}")):
            try:
                tenant_id = json.loads(path.read_bytes())["tenant_id"]
                if tenant_dir_name(tenant_id) == path.parent.name:
                    out.append(tenant_id)
            except (OSError, ValueError, KeyError, TypeError, RecursionError):
                continue                     # `_load` says what is wrong with it, if the store has the tenant
        return out

    @staticmethod
    def _ids(root: Path, name: str) -> Iterator[str]:
        for d in sorted(root.iterdir()):
            if len(d.name) != TENANT_DIR_HEX or not d.is_dir():
                continue                     # the lock file, the allow-list, the store's marker
            try:
                tenant_id = (d / name).read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue                     # a log that is being created: its tenant file comes first
            if tenant_id and tenant_dir_name(tenant_id) == d.name:
                yield tenant_id

    # --- looking --------------------------------------------------------------
    def _look(self, t: _Tenant) -> None:
        """Read what was sent and what the store says now, and compare the two."""
        t.sent = self._load(t)
        t.loaded = True
        directory = self.store / tenant_dir_name(t.tenant_id)
        if not directory.is_dir():
            if t.sent.record is not None:
                self._conflict(t, "the store has no log of this tenant any more", None)
            return
        t.reader = self._readers.setdefault(t.tenant_id, IndexReader(self.store, t.tenant_id))
        slots = seal_state.read_slots(directory)
        found = seal_state.newest(slots, t.tenant_id, STORE_KIND, self.verify) if slots is not None else None
        if found is None:
            t.reason = "the log has no valid tail record, so no checkpoint counts yet"
            return
        t.record, t.raw = found.record, found.raw
        held = found.record.held
        if t.sent.record is not None and t.sent.raw != found.raw:
            why = self._not_earlier(t.reader, t.sent.record.held, held)
            if why is not None:
                self._conflict(t, why, found.raw)
        if t.waiting():
            if held.last_checkpoint != self._line_hash(t.reader, held.checkpoints):
                self._readers.pop(t.tenant_id, None)
                raise TileError(f"line {held.checkpoints} of checkpoints.jsonl is not the one that the tail record names")
            _on_disk(directory / seal_state.TAIL)
            t.sendable = True

    @staticmethod
    def _line_hash(reader: IndexReader, number: int) -> str | None:
        for _, line in reader.checkpoint_lines(number, 1) if number else ():
            return hashlib.sha256(line).hexdigest()
        return None

    def _not_earlier(self, reader: IndexReader, small: Held, large: Held) -> str | None:
        """Why the record sent under is not an earlier state of the log that holds
        `large`; None if it is. A reason that comes from a proof is not a verdict:
        `nodes.bin` is never synced, and one damaged hash makes it fail for an
        honest log. Only the root over the leaves themselves decides."""
        line = self._line_hash(reader, small.checkpoints) if small.checkpoints <= large.checkpoints else None
        proof: list[bytes] | None
        try:
            proof = reader.consistency_proof(small.size, large.size) if small.size <= large.size else []
        except TileError:
            proof = None
        if proof is not None and seal_state.not_earlier(small, large, line=line, proof=proof) is None:
            return None
        root = root_from_leaves(reader.dir / LEAVES, small.size) if small.size <= large.size else ""
        return seal_state.not_earlier(small, large, line=line, root=root)

    def _conflict(self, t: _Tenant, why: str, now: bytes | None) -> None:
        """Keep the record that was sent under next to the one that is there now,
        and start again with the history that is there now. The note comes first: a
        stop in between finds the same conflict again and writes the same file."""
        digest = hashlib.sha256(t.sent.raw).hexdigest()[:16]
        path = t.dir / f"conflict-{digest}.json"
        if not path.exists():
            write_file(path, {"v": 1, "tenant_id": t.tenant_id, "found_ms": self.clock(), "reason": why,
                          "sent_under": _text(t.sent.raw), "in_the_store": _text(now) if now is not None else None})
            _log.error("CONFLICT: the newest checkpoint outside is not an earlier state of this store. Entries may have "
                       "been removed or replaced. Sending goes on, so both histories are in the bucket. Compare them "
                       "with fengarde-verify --outside", tenant=t.tenant_id, reason=why, note=path.name)
        if now is not None:
            self._bad.pop(t.tenant_id, None)
            t.sent = Sent(behind_since_ms=t.sent.behind_since_ms)
            self._save(t)

    # --- sending --------------------------------------------------------------
    def _send_newest(self, t: _Tenant) -> None:
        self._until = float("inf")
        waiting = t.waiting()
        if t.sendable and waiting and waiting[-1][1] == t.count:
            self._send_range(t, t.count, t.count, 1)

    def _send_rest(self, t: _Tenant) -> None:
        if not t.sendable:
            return
        never = self._bad.get(t.tenant_id, {"lines": []})
        skip = t.sent.lines
        for lo, hi in never["lines"]:
            skip = merge(skip, lo, hi)
        budget = MAX_PER_PASS
        self._until = self.now() + MAX_S_PER_PASS
        for lo, hi in missing(skip, t.count - 1):
            budget = self._send_range(t, lo, hi, budget)
            if budget <= 0:
                self.more = self.more or t.sendable      # not after a failure: that one waits
                break
        if t.reason is None and self._bad.get(t.tenant_id):
            t.reason = self._bad[t.tenant_id]["why"]

    def _send_range(self, t: _Tenant, lo: int, hi: int, budget: int) -> int:
        """Send the lines `lo` to `hi`, at most `budget` of them; returns what is
        left of it, 0 after a failure of the bucket or when the time is up. At least
        one is tried, so that also the slowest storage gets on. A line that must not
        go out is left out and named; the ones after it still go."""
        assert t.reader is not None
        prev: dict | BadLine | None = None
        start = max(1, lo - 1)
        seen = start - 1
        for number, line in t.reader.checkpoint_lines(start, hi - start + 1):
            seen = number
            if number >= lo and (budget <= 0 or self._down is not None):
                t.reason = t.reason or self._down
                return 0
            self.beat()
            try:
                cp: dict | BadLine = parse_line(line, t.tenant_id, self.verify)
            except BadLine as exc:
                cp = exc
            if number >= lo:
                if isinstance(cp, BadLine) or isinstance(prev, BadLine):
                    self._never(t, number, cp, prev)
                else:
                    try:
                        budget -= self._send_line(t, number, line, cp, prev)
                        if self.now() >= self._until:
                            budget = 0
                    except BadLine as exc:   # the files may be repaired: WS-10 rebuilds nodes.bin
                        t.reason = f"line {number} of checkpoints.jsonl {exc}; it is not sent"
                    except BucketError as exc:
                        self._failed, t.sendable, t.reason = True, False, str(exc)
                        if exc.down:
                            self._failed_in[t.tenant_id] = self._pass
                            self._in_a_row += 1
                            if self._in_a_row >= GIVE_UP:
                                self._down = str(exc)
                        return 0
            prev = cp
        if seen < hi:
            raise TileError(f"checkpoints.jsonl ends before line {hi}, which the tail record counts")
        return budget

    def _never(self, t: _Tenant, number: int, cp: dict | BadLine, prev: dict | BadLine | None) -> None:
        """A line that cannot go out as long as this process runs (its keys are read
        once): remember it, so that no pass checks it again."""
        why = f"{cp}" if isinstance(cp, BadLine) else f"follows line {number - 1}, which {prev}"
        bad = self._bad.setdefault(t.tenant_id, {"lines": [], "why": ""})
        bad["lines"] = merge(bad["lines"], number, number)
        total = sum(hi - lo + 1 for lo, hi in bad["lines"])
        bad["why"] = f"{total} line(s) of checkpoints.jsonl are not sent; line {number} {why}"
        t.reason = bad["why"]

    def _send_line(self, t: _Tenant, number: int, line: bytes, cp: dict, prev: dict | None) -> int:
        """Put one line there and note it; returns how many objects that took."""
        assert t.reader is not None and t.record is not None
        if cp["tree_size"] > t.record.held.size:
            raise BadLine("has more leaves than the tail record counts")
        size = cp["tree_size"]
        new = prev is None or prev["tree_size"] != size or not self._repeats(t.reader, number, line, size)
        if new:
            body = sealing.canonical_json(checkpoint_message(cp, prev, t.reader))
            name = object_name(t.tenant_id, size, body)
            self.bucket.put(name, body)
            self._in_a_row = 0
            if t.sent.newest is None or number > t.sent.newest[0]:
                t.sent = t.sent._replace(newest=(number, name))
            self.sent_objects += 1
        t.sent = t.sent._replace(record=t.record, raw=t.raw, lines=merge(t.sent.lines, number, number))
        self._save(t)
        return int(new)

    @staticmethod
    def _repeats(reader: IndexReader, number: int, line: bytes, size: int) -> bool:
        """Whether an older line has the same bytes, and so says the same: it is
        there already, or will be, under the line before *that* one. Sizes never go
        down, so only the lines of the same size have to be looked at."""
        hi = number - 1
        while hi >= 1:
            lo = max(1, hi - 255)
            for _, old in reversed(list(reader.checkpoint_lines(lo, hi - lo + 1))):
                if old == line:
                    return True
                try:
                    if json.loads(json.loads(old)["body"])["tree_size"] != size:
                        return False
                except (ValueError, KeyError, TypeError, RecursionError):
                    return False
            hi = lo - 1
        return False

    # --- how it stands ----------------------------------------------------------
    def _finish(self, t: _Tenant) -> str:
        """The tenant's state after this pass, and since when it is behind."""
        behind = t.reason is not None or bool(t.waiting())
        since = t.sent.behind_since_ms or self.behind_since.get(t.tenant_id) or self.clock()
        if behind:
            self.behind_since[t.tenant_id] = since
        else:
            self.behind_since.pop(t.tenant_id, None)
        want = since if behind else None
        if t.loaded and t.sent.behind_since_ms != want and (t.sent.record is not None or t.dir.is_dir()):
            t.sent = t.sent._replace(behind_since_ms=want)
            try:
                self._save(t)
            except OSError as exc:
                t.reason, behind = t.reason or f"seal-outside cannot be written ({type(exc).__name__})", True
        notes = len(list(t.dir.glob(CONFLICT_FILES)))
        if notes:
            self.reasons[t.tenant_id] = f"{notes} conflict note(s) in {t.dir.name}" + (f"; {t.reason}" if t.reason else "")
            return CONFLICT
        if behind:
            self.reasons[t.tenant_id] = t.reason or "more lines than one pass sends"
            return BEHIND
        self.reasons.pop(t.tenant_id, None)
        return OK

    def _say_what_changed(self, states: dict[str, str]) -> None:
        said = {tenant_id: (state, self.reasons.get(tenant_id)) for tenant_id, state in states.items()}
        for tenant_id, (state, reason) in said.items():
            if self._said.get(tenant_id) == (state, reason):
                continue
            if state == OK:
                _log.info("every counted checkpoint is outside", tenant=tenant_id, state=state)
            elif state == BEHIND:
                _log.warn("checkpoints are waiting to go outside", tenant=tenant_id, state=state, reason=reason)
            else:
                _log.error("the history outside and the store do not fit", tenant=tenant_id, state=state, reason=reason)
        self._said, self.states = said, states

    def behind_ms(self) -> int:
        """How long the tenant that is behind for the longest time has been so."""
        return max((self.clock() - since for since in self.behind_since.values()), default=0)

    # --- sent.json --------------------------------------------------------------
    def _load(self, t: _Tenant) -> Sent:
        """What was sent for this tenant. No crash leaves a damaged file, so one that
        cannot be right becomes a conflict note itself: whether the store was put
        back cannot be told without it. Everything is then sent again, under the same
        names. A record whose signature does not hold is left as it is and raises:
        a retired key may just be missing from the configuration."""
        path = t.dir / SENT
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            return Sent()
        try:
            obj = json.loads(data)
            if obj["v"] != 1 or obj["tenant_id"] != t.tenant_id:
                raise ValueError("it is another tenant's or of another version")
            lines, since, text = obj["lines"], obj["behind_since_ms"], obj["sent_under"]
            if since is not None and (type(since) is not int or since < 0):
                raise ValueError("behind_since_ms is not a time")
            if any(type(n) is not int for pair in lines for n in pair) or not _apart(lines):
                raise ValueError("its line numbers make no sense")
            noted = obj.get("newest")
            newest = (noted["line"], noted["object"]) if noted is not None else None
            if newest is not None and (type(newest[0]) is not int or type(newest[1]) is not str):
                raise ValueError("newest is not a line and a name")
            if text is None:
                if lines:
                    raise ValueError("it names lines, but no record")
                return Sent(behind_since_ms=since)
            raw = text.encode("ascii").ljust(SLOT_SIZE, b"\0")
            slot = tail_record.parse_slot(raw)
            if slot.record is None:
                raise ValueError("its record is damaged")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            note = t.dir / f"conflict-damaged-{hashlib.sha256(data).hexdigest()[:16]}.json"
            os.replace(path, note)
            _log.error("the note of what was sent cannot be right, so it cannot tell whether the store was put back. It "
                       "was set aside, and everything is sent again: check the bucket with fengarde-verify --outside",
                       tenant=t.tenant_id, reason=f"{type(exc).__name__}: {str(exc)[:200]}", note=note.name)
            return Sent()
        tail_record.check(slot, t.tenant_id, STORE_KIND, self.verify)
        return Sent(slot.record, raw, lines, since, newest)

    def _save(self, t: _Tenant) -> None:
        t.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_file(t.dir / SENT, {"v": 1, "tenant_id": t.tenant_id, "sent_under": _text(t.sent.raw) if t.sent.record else None,
                              "lines": t.sent.lines, "behind_since_ms": t.sent.behind_since_ms,
                              "newest": {"line": t.sent.newest[0], "object": t.sent.newest[1]} if t.sent.newest else None})


def _text(raw: bytes) -> str:
    """A slot without the zeros that fill it."""
    return raw.rstrip(b"\0").decode("ascii")


__all__ = ["BEHIND", "CONFLICT", "OK", "Courier", "checkpoint_message", "next_wait", "object_name"]
