"""WS-10: the signed tail record (ADR-013 Amendment 3, Part 1). Pure: no file is
read or written here (`tail_file.py` does that).

After each batch and each checkpoint WS-10 signs what its open log holds
(:class:`Held`): how many leaves, their root, where the input files end, and
how many checkpoint lines there are. The signed bytes are the tag
`fengarde.seal.tail.v1`, a zero byte, and the canonical JSON of the fields. A
checkpoint body is JSON and starts with `{`, so neither can pass as the other.

`tail.sig` has two slots of `SLOT_SIZE` bytes. A slot holds one line,
`<SHA-256 of J, hex> J`, a newline, and zeros up to its end; J is the canonical
JSON of the fields plus `signature`. The hash protects nothing: it tells a torn
slot, which a crash can leave, from a whole one. A whole slot must pass every
check, or the log is refused (`RecordRefused`).

The record is not evidence and is never published: it says what WS-10 had
stored, not that the log was verified.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, NamedTuple, Sequence

from shared import sealing

TAG = b"fengarde.seal.tail.v1"
SLOT_SIZE = 4096
SLOTS = 2
FILE_SIZE = SLOT_SIZE * SLOTS
MAX_INT = 2**63 - 1

EMPTY, TORN, WHOLE = "empty", "torn", "whole"

#: verify(key_id, signed bytes, signature) -> bool
VerifyFn = Callable[[str, bytes, bytes], bool]


class RecordRefused(ValueError):
    """A record, or `tail.sig` itself, that no crash leaves: the log is refused."""


class RecordTooLong(ValueError):
    """The record does not fit its slot (a tenant id far past the allowed 63 characters)."""


class Held(NamedTuple):
    """What an open log holds and has fsynced. Signed and on disk it is the tail
    record; in memory a reopen compares with it.

    The root fixes the leaves, and a leaf's hash fixes its input, so a line of
    `inputs.log` is either the right one or a gap, which has nothing to hash.
    Where the lines end and the highest gap show an input that was dropped or
    supplied: if neither moved, it lies below that gap, where the map vouches for
    nothing. A line of `catchup.log` cannot be a gap: where they end is enough."""

    size: int                     # leaves
    root_hash: str                # their RFC 9162 root, hex
    inputs_bytes: int             # where inputs.log ends
    catchup_bytes: int            # where catchup.log ends
    last_gap: int                 # the highest leaf stored without its input, -1 for none
    checkpoints: int              # lines in checkpoints.jsonl
    last_checkpoint: str | None   # SHA-256 (hex) of the last of them without its newline


class TailRecord(NamedTuple):
    tenant_id: str
    store: str
    key_id: str
    seq: int                      # counts the records of this log from 1
    held: Held


class Slot(NamedTuple):
    state: str                    # EMPTY, TORN or WHOLE
    record: TailRecord | None = None
    signature: bytes = b""


FIELDS = frozenset({"tenant_id", "store", "key_id", "seq", *Held._fields})


def _int(name: str, value: Any, minimum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= MAX_INT:
        raise ValueError(f"{name} must be an integer from {minimum}")
    return value


def _hex(name: str, value: Any, nbytes: int) -> str:
    if not isinstance(value, str) or len(value) != 2 * nbytes or not set(value) <= set("0123456789abcdef"):
        raise ValueError(f"{name} must be {2 * nbytes} lower-case hex digits")
    return value


def _fields(rec: TailRecord) -> dict:
    """The record's fields, each checked (ValueError)."""
    h = rec.held
    if not isinstance(rec.tenant_id, str) or not rec.tenant_id:
        raise ValueError("tenant_id must be a non-empty string")
    if rec.store not in sealing.CHECKPOINT_STORES:
        raise ValueError(f"store must be one of {sealing.CHECKPOINT_STORES}")
    if (h.last_checkpoint is None) != (h.checkpoints == 0):
        raise ValueError("last_checkpoint is null exactly when there is no checkpoint line")
    return {
        "tenant_id": rec.tenant_id, "store": rec.store, "key_id": _hex("key_id", rec.key_id, 8),
        "seq": _int("seq", rec.seq, 1), "size": _int("size", h.size, 0),
        "root_hash": _hex("root_hash", h.root_hash, sealing.HASH_SIZE),
        "inputs_bytes": _int("inputs_bytes", h.inputs_bytes, 0),
        "catchup_bytes": _int("catchup_bytes", h.catchup_bytes, 0), "last_gap": _int("last_gap", h.last_gap, -1),
        "checkpoints": _int("checkpoints", h.checkpoints, 0),
        "last_checkpoint": (None if h.last_checkpoint is None
                            else _hex("last_checkpoint", h.last_checkpoint, sealing.HASH_SIZE))}


def signed_bytes(rec: TailRecord) -> bytes:
    """Exactly what the key signs: the tag, a zero byte, the canonical fields."""
    return TAG + b"\0" + sealing.canonical_json(_fields(rec))


def encode_slot(rec: TailRecord, signature: bytes) -> bytes:
    """The `SLOT_SIZE` bytes of a slot that holds this record."""
    j = sealing.canonical_json({**_fields(rec), "signature": signature.hex()})
    line = hashlib.sha256(j).hexdigest().encode("ascii") + b" " + j + b"\n"
    if len(line) > SLOT_SIZE:
        raise RecordTooLong(f"the tail record needs {len(line)} bytes, a slot has {SLOT_SIZE}: the tenant id is too long")
    return line.ljust(SLOT_SIZE, b"\0")


def check_fits(tenant_id: str) -> None:
    """RecordTooLong if the longest record of this tenant does not fit a slot."""
    digest = "f" * (2 * sealing.HASH_SIZE)
    held = Held(MAX_INT, digest, MAX_INT, MAX_INT, MAX_INT, MAX_INT, digest)
    encode_slot(TailRecord(tenant_id, max(sealing.CHECKPOINT_STORES, key=len), "f" * 16, MAX_INT, held), bytes(64))


def parse_slot(raw: bytes) -> Slot:
    """The state of one slot, and its record if it is whole. RecordRefused for a
    whole one that is not a canonical record; tenant, store and signature are
    checked by `check`."""
    if len(raw) != SLOT_SIZE:
        raise ValueError(f"a slot has {SLOT_SIZE} bytes, got {len(raw)}")
    if not raw.strip(b"\0"):
        return Slot(EMPTY)
    line, newline, rest = raw.partition(b"\n")
    digest, space, j = line[:64], line[64:65], line[65:]
    if (not newline or rest.strip(b"\0") or space != b" "
            or digest != hashlib.sha256(j).hexdigest().encode("ascii")):
        return Slot(TORN)
    try:
        obj = json.loads(j.decode("ascii"))
        if not isinstance(obj, dict) or set(obj) != FIELDS | {"signature"}:
            raise ValueError("it does not have exactly the fields of a record")
        signature = bytes.fromhex(_hex("signature", obj["signature"], len(obj["signature"]) // 2))
        rec = TailRecord(obj["tenant_id"], obj["store"], obj["key_id"], obj["seq"],
                         Held(*(obj[name] for name in Held._fields)))
        if sealing.canonical_json({**_fields(rec), "signature": signature.hex()}) != j:
            raise ValueError("it is not in canonical form")
    except (ValueError, TypeError, RecursionError) as exc:
        raise RecordRefused(f"a whole slot does not hold a tail record ({type(exc).__name__}: {str(exc)[:200]})") from None
    return Slot(WHOLE, rec, signature)


def check(slot: Slot, tenant_id: str, store: str, verify: VerifyFn) -> None:
    """RecordRefused unless a whole slot's record is this tenant's, for this
    kind of store, and signed by a trusted key."""
    rec = slot.record
    assert rec is not None
    if rec.tenant_id != tenant_id:
        raise RecordRefused(f"the tail record names tenant {rec.tenant_id!r}")
    if rec.store != store:
        raise RecordRefused(f"the tail record names store {rec.store!r}, but this store is {store!r}")
    if not verify(rec.key_id, signed_bytes(rec), slot.signature):
        raise RecordRefused(f"the signature of the tail record does not verify, or its key {rec.key_id} is missing from "
                            "the configuration (a retired key must stay in SEAL_TRUSTED_KEYS_FILE)")


def choose(slots: Sequence[Slot], tenant_id: str, store: str, verify: VerifyFn) -> int | None:
    """The slot whose record counts: the whole one with the higher `seq`; None
    without a whole one. Every whole slot is checked; two with one `seq` are
    refused."""
    whole = [(s.record.seq, i) for i, s in enumerate(slots) if s.record is not None]
    for _, i in whole:
        check(slots[i], tenant_id, store, verify)
    if len({seq for seq, _ in whole}) != len(whole):
        raise RecordRefused("two whole tail records have the same seq")
    return max(whole)[1] if whole else None


def other_slot(good: int) -> int:
    """Where the next record goes: never over the last good one."""
    return (good + 1) % SLOTS
