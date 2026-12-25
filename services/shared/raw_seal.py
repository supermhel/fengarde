"""Signed batches of raw lines (ADR-013 Amendment 5, step 1): the line hash,
the batch statement, the collector key list, and the check of each.

**Nothing uses this yet.** WS-1 will build statements (step 4), WS-10 will
check and seal them (step 2), `raw_check.py` and the package verifier will
check lines against them (steps 5 and 7). They share this module so that all
of them compute the same bytes.

Pure standard library: no I/O, no clock, no key. Signing is the caller's
`sign`, checking a signature the caller's `verify` (`ed25519_trust.TrustedKeys.verify`).

How the parts hang together:

- A line's record is `{source_type, raw, meta}`; `meta.raw_ref` holds the
  line's number: `{run, seq, salt}`.
- `line_hash` covers the whole record. Its input starts with a scheme tag and
  is a JSON array, so no two records read from JSON share one. A record built in
  Python can hold what JSON cannot tell apart (a tuple and a list, the key 1 and
  the key "1"): hash what came off the wire or what goes onto it.
- A batch has one entry of 40 bytes per line: line hash (32) and `id_tag` (8).
  `root_hash` is the RFC 9162 root over the **whole entries**, tag included.
- The statement is canonical JSON. The collector signs exactly these bytes.
- WS-10's log gets one leaf per statement (`sealing.batch_leaf_input`).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, NamedTuple, Sequence

from shared import sealing
from shared.envelope import valid_tenant_id

LINE_SCHEME = "fengarde.seal.raw-line.v1"
TAG_SCHEME = "fengarde.seal.raw-tag.v1"
STATEMENT_SCHEME = "fengarde.seal.raw-batch.v1"

RECORD_KEYS = ("meta", "raw", "source_type")
REF_KEYS = ("run", "salt", "seq")
COUNTS = ("dropped", "empty", "kernel_drops", "queue_full", "shed")
#: Lists of `{run, lines}`: line numbers, because a line can be spooled in one run and sent in the next.
LINE_LISTS = ("held", "not_handed_on", "parked", "replayed", "spooled")
LISTS = LINE_LISTS + ("not_sealed",)

TAG_SIZE = 8
ENTRY_SIZE = sealing.HASH_SIZE + TAG_SIZE
MAX_BATCH_LINES = 1000
#: A list whose canonical JSON is longer travels beside the statement, which then holds its hash.
MAX_INLINE_LIST = 2000
#: More than every list at MAX_INLINE_LIST plus the fixed fields. Checked before anything is parsed.
MAX_STATEMENT = 16 * 1024
#: The largest integer every JSON reader keeps exactly.
MAX_INT = 2**53 - 1

_FIELDS = frozenset(("scheme", "tenant_id", "collector", "run", "batch", "prev", "first_seq", "count", "root_hash",
                     "opened_ms", "closed_ms", "final", "counts") + LISTS)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _hex(name: str, value: Any, nbytes: int) -> str:
    if not isinstance(value, str) or re.fullmatch("[0-9a-f]{%d}" % (2 * nbytes), value) is None:
        raise ValueError(f"{name} must be {2 * nbytes} lowercase hex characters")
    return value


def _int(name: str, value: Any, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= MAX_INT:
        raise ValueError(f"{name} must be an integer from {minimum} to {MAX_INT}")
    return value


def _keys(name: str, value: Any, keys: Iterable[str]) -> dict:
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"{name} must have exactly the keys {', '.join(sorted(keys))}")
    return value


# --- one line ----------------------------------------------------------------

def _record_json(obj: Any) -> bytes:
    """Like `sealing.canonical_json`, but NaN and infinity are kept as Python's
    JSON writes them: WS-1 passes on whatever `json.loads` accepts, and a record
    without a hash would later look planted."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    except (TypeError, RecursionError) as exc:
        raise ValueError(f"the record cannot be written as JSON ({type(exc).__name__})") from None


def raw_ref(record: Any) -> dict:
    """The checked `meta.raw_ref` of a record. Raises ValueError."""
    if not isinstance(record, dict) or not isinstance(record.get("meta"), dict):
        raise ValueError("a record is an object with a meta object")
    ref = _keys("raw_ref", record["meta"].get("raw_ref"), REF_KEYS)
    _hex("run", ref["run"], 8)
    _int("seq", ref["seq"], 1)
    _hex("salt", ref["salt"], 16)
    return ref


def line_hash(record: dict) -> bytes:
    """The hash of a numbered record. It covers run, number, salt and, through
    one hash over their canonical JSON, `source_type`, `raw` and the rest of
    `meta`. Text and a JSON object with the same characters give different
    hashes (`sealing.raw_sha256` gives them the same one), because the parser
    treats them differently. Fields of `record` beside these three are not
    covered: see `check_line`. Raises ValueError."""
    ref = raw_ref(record)
    if "raw" not in record or not isinstance(record.get("source_type"), str):
        raise ValueError("a record needs raw and a source_type")
    content = _record_json({"source_type": record["source_type"], "raw": record["raw"],
                            "meta": {k: v for k, v in record["meta"].items() if k != "raw_ref"}})
    return hashlib.sha256(sealing.canonical_json(
        [LINE_SCHEME, ref["run"], ref["seq"], ref["salt"], sealing.sha256_hex(content)])).digest()


def id_tag(run: str, ingest_id: str) -> bytes:
    """8 bytes that lead from a list entry to the event's id, also after the
    event was deleted. **Not salted**, so whoever can guess the id can confirm
    the guess. The id itself is in the sealer's log anyway (the document leaf)."""
    if not isinstance(ingest_id, str) or not ingest_id:
        raise ValueError("ingest_id must be a non-empty string")
    return hashlib.sha256(sealing.canonical_json([TAG_SCHEME, _hex("run", run, 8), ingest_id])).digest()[:TAG_SIZE]


def line_entry(record: dict) -> bytes:
    """The 40 bytes a batch holds for this line. Raises ValueError."""
    h = line_hash(record)
    return h + id_tag(record["meta"]["raw_ref"]["run"], record["meta"].get("ingest_id"))


def batch_tree(entries: Iterable[bytes]) -> sealing.MerkleLog:
    """The tree over whole entries. Its root is the statement's `root_hash`,
    its inclusion proofs show one line of a batch."""
    tree = sealing.MerkleLog()
    for e in entries:
        if not isinstance(e, bytes) or len(e) != ENTRY_SIZE:
            raise ValueError(f"a batch entry is {ENTRY_SIZE} bytes")
        tree.append(e)
    return tree


# --- the statement -------------------------------------------------------------

def ranges(numbers: Iterable[int]) -> list[list[int]]:
    """Numbers as sorted `[first, last]` pairs, neighbours joined: the one form a list may have."""
    out: list[list[int]] = []
    for n in sorted(set(numbers)):
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


def _check_ranges(name: str, value: Any, *, empty: bool = False) -> None:
    if not isinstance(value, list) or (not value and not empty):
        raise ValueError(f"{name} must be a list of number ranges")
    after = 0                                   # numbers start at 1, and a range next to the last one must be joined
    for r in value:
        if not isinstance(r, list) or len(r) != 2:
            raise ValueError(f"{name}: a range is [first, last]")
        _int(name, r[0], after + 1 if after else 1)
        _int(name, r[1], r[0])
        after = r[1] + 1


def _check_list(name: str, value: Any) -> None:
    if value is None and name == "held":        # no look at the files since the last statement
        return
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a list")
    before = ""
    for e in value:
        if name == "not_sealed":
            _keys(name, e, ("run", "batches", "lines"))
            _check_ranges(f"{name}.batches", e["batches"])
            _check_ranges(f"{name}.lines", e["lines"], empty=True)
        else:
            _keys(name, e, ("run", "lines"))
            _check_ranges(f"{name}.lines", e["lines"])
        if _hex(f"{name}.run", e["run"], 8) <= before:
            raise ValueError(f"{name} must name each run once, in order")
        before = e["run"]


def _is_detached(value: Any) -> bool:
    return isinstance(value, dict)


def _check_statement(st: Any) -> dict:
    _keys("statement", st, _FIELDS)
    if st["scheme"] != STATEMENT_SCHEME:
        raise ValueError("unknown statement scheme")
    if not valid_tenant_id(st["tenant_id"]):
        raise ValueError("tenant_id is not a tenant id")
    _hex("collector", st["collector"], 8)
    _hex("run", st["run"], 8)
    _int("batch", st["batch"], 1)
    _int("first_seq", st["first_seq"], 1)
    if _int("count", st["count"]) > MAX_BATCH_LINES:
        raise ValueError(f"a batch has at most {MAX_BATCH_LINES} lines")
    _int("last line number", st["first_seq"] + st["count"])
    if st["batch"] == 1 and st["first_seq"] != 1:
        raise ValueError("the first batch of a run starts at line 1")
    if st["prev"] is not None:
        _hex("prev", st["prev"], sealing.HASH_SIZE)
    elif st["batch"] != 1:
        raise ValueError("only the first batch of a run may name no statement before it")
    _hex("root_hash", st["root_hash"], sealing.HASH_SIZE)
    # closed_ms may lie before opened_ms: a clock can be set back, and the statement says what the clock said.
    _int("opened_ms", st["opened_ms"])
    _int("closed_ms", st["closed_ms"])
    if not isinstance(st["final"], bool):
        raise ValueError("final must be true or false")
    for v in _keys("counts", st["counts"], COUNTS).values():
        _int("counts", v)
    for name in LISTS:
        v = st[name]
        if _is_detached(v):
            _keys(name, v, ("bytes", "sha256"))
            _int(f"{name}.bytes", v["bytes"], MAX_INLINE_LIST + 1)
            _hex(f"{name}.sha256", v["sha256"], sealing.HASH_SIZE)
        else:
            _check_list(name, v)
            if len(sealing.canonical_json(v)) > MAX_INLINE_LIST:
                raise ValueError(f"{name} is too long to stand in the statement")
    return st


def build_statement(*, tenant_id: str, collector: str, run: str, batch: int, prev: str | None, first_seq: int,
                    entries: Sequence[bytes], opened_ms: int, closed_ms: int, final: bool, counts: dict,
                    held: list | None = None, not_handed_on: list = (), parked: list = (), replayed: list = (),  # type: ignore[assignment]
                    spooled: list = (), not_sealed: list = ()) -> tuple[bytes, dict]:  # type: ignore[assignment]
    """(the exact bytes the collector signs, the lists that travel beside them).
    Raises ValueError for anything `check_message` would refuse."""
    st: dict[str, Any] = {
        "scheme": STATEMENT_SCHEME, "tenant_id": tenant_id, "collector": collector, "run": run, "batch": batch,
        "prev": prev, "first_seq": first_seq, "count": len(entries), "root_hash": batch_tree(entries).root().hex(),
        "opened_ms": opened_ms, "closed_ms": closed_ms, "final": final, "counts": counts}
    beside: dict[str, list] = {}
    given = {"held": held, "not_handed_on": not_handed_on, "parked": parked, "replayed": replayed,
             "spooled": spooled, "not_sealed": not_sealed}
    for name, v in given.items():
        v = list(v) if v is not None else None
        _check_list(name, v)
        data = sealing.canonical_json(v)
        if v is not None and len(data) > MAX_INLINE_LIST:
            beside[name] = v
            st[name] = {"bytes": len(data), "sha256": sealing.sha256_hex(data)}
        else:
            st[name] = v
    return sealing.canonical_json(_check_statement(st)), beside


def parse_statement(body: Any) -> dict:
    """The fields of a statement's exact bytes. Raises ValueError for anything
    `build_statement` would not have produced, so one statement has one form."""
    if not isinstance(body, bytes) or len(body) > MAX_STATEMENT:
        raise ValueError(f"a statement is at most {MAX_STATEMENT} bytes")
    try:
        st = json.loads(body.decode("ascii"))
        _check_statement(st)
        same = sealing.canonical_json(st) == body
    except (RecursionError, TypeError, AttributeError) as exc:
        raise ValueError(f"not a statement ({type(exc).__name__})") from None
    if not same:
        raise ValueError("the statement is not canonical")
    return st


# --- the collector key list ------------------------------------------------------

class CollectorKey(NamedTuple):
    """One line of `collector-keys.txt`."""
    public_key: bytes
    tenant_id: str
    name: str
    ended_ms: int | None = None
    stolen_since_ms: int | None = None

    @property
    def key_id(self) -> str:
        return sealing.key_id(self.public_key)

    def leaf_input(self) -> bytes:
        return sealing.key_leaf_input(self.tenant_id, self.public_key.hex(), self.name, self.ended_ms,
                                      self.stolen_since_ms)


def _time_ms(value: str) -> int:
    if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value) is None:
        raise ValueError("a time is written 2026-12-24T10:00:00Z")
    ms = int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()) * 1000
    return _int("a time", ms)


def parse_collector_keys(text: str) -> dict[str, CollectorKey]:
    """The key list, by key id. One key per line, fields separated by blanks:

        <public key, 64 hex> <tenant> <name> [ended=<time>] [stolen-since=<time>]

    Empty lines and lines that start with `#` are skipped. One bad line refuses
    the whole list (ValueError with the line number): a skipped one would
    silently turn a collector's statements into those of an unknown key.
    Whether the key is a usable Ed25519 key is checked by `TrustedKeys.add`."""
    out: dict[str, CollectorKey] = {}
    for no, line in enumerate(text.split("\n"), 1):
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        try:
            if len(parts) < 3:
                raise ValueError("expected: public key, tenant, name")
            pub = bytes.fromhex(_hex("the public key", parts[0], 32))
            if not valid_tenant_id(parts[1]):
                raise ValueError("the second field is not a tenant id")
            if _NAME.fullmatch(parts[2]) is None:
                raise ValueError("a name has up to 64 letters, digits, dots, dashes or underscores")
            times: dict[str, int] = {}
            for p in parts[3:]:
                k, sep, v = p.partition("=")
                if not sep or k not in ("ended", "stolen-since") or k in times:
                    raise ValueError("after the name only ended=<time> and stolen-since=<time>, each once")
                times[k] = _time_ms(v)
            key = CollectorKey(pub, parts[1], parts[2], times.get("ended"), times.get("stolen-since"))
            if key.key_id in out:
                raise ValueError("this key (or its id) is on the list already")
        except ValueError as exc:
            raise ValueError(f"collector key list, line {no}: {exc}") from None
        out[key.key_id] = key
    return out


# --- the check ---------------------------------------------------------------------

#: (key id, signed bytes, signature) -> good?
VerifyFn = Callable[[str, bytes, bytes], bool]

#: Why a message is refused. Fixed words, so that an alarm or a metric can name them.
REASONS = ("malformed", "unknown_key", "wrong_tenant", "bad_signature", "key_ended", "key_stolen",
           "lines_do_not_match", "list_does_not_match")


class BatchRefused(ValueError):
    def __init__(self, reason: str, detail: str) -> None:
        assert reason in REASONS
        super().__init__(f"{reason}: {detail}")
        self.reason = reason


class Batch(NamedTuple):
    """A statement whose signature, line list and lists have been checked."""
    statement: dict             # with every list in it, also those that travelled beside it
    body: bytes                 # the signed bytes
    signature: bytes
    entries: tuple[bytes, ...]

    @property
    def sha256(self) -> str:
        """What the next statement names as `prev`."""
        return sealing.sha256_hex(self.body)

    def leaf_input(self) -> bytes:
        st = self.statement
        return sealing.batch_leaf_input(st["tenant_id"], st["collector"], st["run"], st["batch"], self.sha256)


def build_message(body: bytes, signature: bytes, entries: Sequence[bytes], beside: dict) -> dict:
    """The `seal.raw` payload."""
    return {"v": 1, "statement": body.decode("ascii"), "signature": signature.hex(),
            "lines": base64.b64encode(b"".join(entries)).decode("ascii"), "lists": beside}


def check_message(msg: Any, keys: dict[str, CollectorKey], verify: VerifyFn, now_ms: int) -> Batch:
    """Check one `seal.raw` payload; raises BatchRefused, and nothing else for
    any JSON value. `now_ms` is the time at which WS-10 sealed the statement:
    WS-10's clock when it takes the message, and for a later check (steps 5 and
    7) the time of the checkpoint that covers it, **never the clock of whoever
    checks later**. That would refuse every old statement of a stolen key.

    A key marked `ended` is refused for batches closed at or after its end, by
    the collector's clock: statements that waited out an outage still count. So
    whoever still has the private key can sign later and date it back. `ended`
    is for a key whose private half was destroyed; in doubt mark it stolen. A
    key marked `stolen since` is refused by `now_ms`, because a thief can write
    any time into a statement.

    Not checked here: whether the batch follows on the one before it, and so
    also whether the same message was checked before: **a replayed message passes**.
    Both need the state WS-10 keeps (step 2)."""
    try:
        _keys("the message", msg, ("v", "statement", "signature", "lines", "lists"))
        if _int("v", msg["v"]) != 1:
            raise ValueError("unknown message version")
        if not isinstance(msg["statement"], str) or not isinstance(msg["lines"], str) or not isinstance(msg["lists"], dict):
            raise ValueError("a field has the wrong type")
        body = msg["statement"].encode("ascii")
        signature = bytes.fromhex(_hex("signature", msg["signature"], 64))
        st = parse_statement(body)
    except ValueError as exc:                   # UnicodeEncodeError is one
        raise BatchRefused("malformed", str(exc)) from None
    key = keys.get(st["collector"])
    if key is None:
        raise BatchRefused("unknown_key", f"key {st['collector']} is not on the list")
    if key.tenant_id != st["tenant_id"]:
        raise BatchRefused("wrong_tenant", f"key {st['collector']} belongs to another tenant")
    if not verify(st["collector"], body, signature):
        raise BatchRefused("bad_signature", f"key {st['collector']}")
    if key.stolen_since_ms is not None and now_ms >= key.stolen_since_ms:
        raise BatchRefused("key_stolen", f"key {st['collector']} is marked stolen")
    if key.ended_ms is not None and st["closed_ms"] >= key.ended_ms:
        raise BatchRefused("key_ended", f"key {st['collector']} has ended")
    try:
        if len(msg["lines"]) > 4 * (MAX_BATCH_LINES * ENTRY_SIZE // 3 + 1):
            raise ValueError("too long")
        data = base64.b64decode(msg["lines"].encode("ascii"), validate=True)
        if base64.b64encode(data).decode("ascii") != msg["lines"] or len(data) != st["count"] * ENTRY_SIZE:
            raise ValueError("wrong length")
        entries = tuple(data[i:i + ENTRY_SIZE] for i in range(0, len(data), ENTRY_SIZE))
        if batch_tree(entries).root().hex() != st["root_hash"]:
            raise ValueError("another root")
    except ValueError as exc:                   # binascii.Error is one
        raise BatchRefused("lines_do_not_match", str(exc)) from None
    full = dict(st)
    try:
        if set(msg["lists"]) != {n for n in LISTS if _is_detached(st[n])}:
            raise ValueError("other lists than the statement names")
        for name, v in msg["lists"].items():
            data = _record_json(v)
            if len(data) != st[name]["bytes"] or sealing.sha256_hex(data) != st[name]["sha256"]:
                raise ValueError(f"{name} is not the signed list")
            _check_list(name, v)
            full[name] = v
    except ValueError as exc:
        raise BatchRefused("list_does_not_match", str(exc)) from None
    return Batch(full, body, signature, entries)


def check_line(batch: Batch, record: Any, event_id: str) -> str | None:
    """Whether a kept record is a line of this (checked) batch and belongs to
    the event `event_id`. None: yes. Otherwise which rule of the design it
    breaks: "number" (not a line of this batch), "record" (changed since WS-1
    signed it) or "id" (the record of another event). Never raises on bad input."""
    try:
        ref = raw_ref(record)
    except ValueError:
        return "number"
    st = batch.statement
    i = ref["seq"] - st["first_seq"]
    if ref["run"] != st["run"] or not 0 <= i < st["count"]:
        return "number"
    entry = batch.entries[i]
    try:
        _keys("record", record, RECORD_KEYS)      # a field beside these is covered by no hash
        if not hmac.compare_digest(line_hash(record), entry[:sealing.HASH_SIZE]):
            return "record"
    except ValueError:
        return "record"
    try:
        return None if id_tag(ref["run"], event_id) == entry[sealing.HASH_SIZE:] else "id"
    except ValueError:
        return "id"
