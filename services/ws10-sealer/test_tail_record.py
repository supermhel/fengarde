"""WS-10 tail record, the pure part (ADR-013 Amendment 3, Part 1; `tail_record.py`).

Covers:
- golden bytes: what is signed, and the slot, built here by hand;
- the slot states: empty, torn (cut at every byte, filled with zeros, bytes
  behind the line) and whole; "not readable" is an I/O error (`test_tail_start.py`);
- a whole slot is refused unless it is canonical with exactly the fields, of this
  tenant and store, and signed by a trusted key; two records with one `seq`;
- the newer record counts, and the next one never goes over it;
- a record that does not fit is refused, a tenant id of 63 characters fits;
- a record's signature is no checkpoint signature (v1 and v2) and the other way
  round, with Ed25519.

Run: python services/ws10-sealer/test_tail_record.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared import sealing  # noqa: E402
from shared import tail_record as tr  # noqa: E402

import insecure_test_signer as its  # noqa: E402
from ed25519_signer import Ed25519Signer, TrustedKeys  # noqa: E402

FAILS: list[str] = []
K1, K2 = its.InsecureTestSigner(b"tail-1"), its.InsecureTestSigner(b"tail-2")
VERIFY = its.verifier(K1)
ROOT, LINE = "ab" * 32, "cd" * 32
HELD = tr.Held(size=5, root_hash=ROOT, inputs_bytes=321, catchup_bytes=77, last_gap=-1, checkpoints=2, last_checkpoint=LINE)


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def refused(fn, *a, exc: type[Exception] = tr.RecordRefused) -> str:
    try:
        fn(*a)
    except exc as e:
        return str(e) or "refused"
    return ""


def record(seq: int = 7, held: tr.Held = HELD, tenant: str = "acme", store: str = "local", signer=K1) -> tr.TailRecord:
    return tr.TailRecord(tenant, store, signer.key_id, seq, held)


def slot(rec: tr.TailRecord, signer=K1) -> bytes:
    return tr.encode_slot(rec, signer.sign(tr.signed_bytes(rec)))


def raw_slot(j: bytes) -> bytes:
    """A slot whose hash fits, around any J."""
    return (hashlib.sha256(j).hexdigest().encode() + b" " + j + b"\n").ljust(4096, b"\0")


def golden() -> None:
    body = ('{"catchup_bytes":77,"checkpoints":2,"inputs_bytes":321,"key_id":"%s","last_checkpoint":"%s","last_gap":-1,'
            '"root_hash":"%s","seq":7,"size":5,"store":"local","tenant_id":"acme"}' % (K1.key_id, LINE, ROOT)).encode()
    check(tr.signed_bytes(record()) == b"fengarde.seal.tail.v1\0" + body, "the signed bytes: tag, zero byte, canonical JSON")
    sig = K1.sign(b"fengarde.seal.tail.v1\0" + body)
    j = body.replace(b'"size":5', b'"signature":"%s","size":5' % sig.hex().encode())
    want = hashlib.sha256(j).hexdigest().encode() + b" " + j + b"\n"
    got = slot(record())
    check(got == want + bytes(4096 - len(want)), "the slot: hash, space, J, newline, zeros up to 4,096")
    check(hashlib.sha256(tr.signed_bytes(tr.TailRecord("acme", "local", "00" * 8, 1, tr.Held(
        0, sealing.EMPTY_ROOT.hex(), 8, 0, -1, 0, None)))).hexdigest()
        == hashlib.sha256(b'fengarde.seal.tail.v1\0{"catchup_bytes":0,"checkpoints":0,"inputs_bytes":8,"key_id":'
                          b'"0000000000000000","last_checkpoint":null,"last_gap":-1,"root_hash":"e3b0c44298fc1c149afbf4'
                          b'c8996fb92427ae41e4649b934ca495991b7852b855","seq":1,"size":0,"store":"local","tenant_id":'
                          b'"acme"}').hexdigest(), "the record of an empty log")
    back = tr.parse_slot(got)
    check(back.state == tr.WHOLE and back.record == record() and back.signature == sig, "a slot reads back")
    check((tr.SLOT_SIZE, tr.SLOTS, tr.FILE_SIZE) == (4096, 2, 8192), "two slots of 4,096 bytes")


def slot_states() -> None:
    good = slot(record())
    end = good.index(b"\n") + 1
    check(tr.parse_slot(bytes(4096)).state == tr.EMPTY, "only zeros: empty")
    for cut in range(1, end):
        if tr.parse_slot(good[:cut] + bytes(4096 - cut)).state != tr.TORN:
            check(False, f"a record cut at byte {cut} is torn")
            break
    older = slot(record(seq=5, held=HELD._replace(size=123456789, inputs_bytes=10**12)))
    for cut in range(1, end):          # written over an older, longer record in the same slot
        if tr.parse_slot(good[:cut] + older[cut:]).state != tr.TORN:
            check(False, f"a record written over an older one and cut at byte {cut} is torn")
            break
    check(tr.parse_slot(good[:-1] + b"x").state == tr.TORN, "something behind the line: torn")
    check(tr.parse_slot(good[:end] + good[:end] + bytes(4096 - 2 * end)).state == tr.TORN, "two lines: torn")
    check(tr.parse_slot(b"\n" + bytes(4095)).state == tr.TORN, "a newline alone: torn")
    check(tr.parse_slot(good.replace(b'"size":5', b'"size":6')).state == tr.TORN, "a changed record without its hash: torn")
    check(refused(tr.parse_slot, good[:-1], exc=ValueError), "a slot of another size is not parsed")


def whole_but_refused() -> None:
    good = json.loads(slot(record()).split(b" ", 1)[1].split(b"\n")[0])
    canon = sealing.canonical_json
    cases = {
        "a missing field": canon({k: v for k, v in good.items() if k != "last_gap"}),
        "a field more": canon({**good, "x": 1}),
        "no signature": canon({k: v for k, v in good.items() if k != "signature"}),
        "not canonical (spaces)": json.dumps(good, sort_keys=True).encode(),
        "not canonical (order)": json.dumps(good, separators=(",", ":"), sort_keys=False).encode()
        .replace(b"{", b'{"size":5,', 1),
        "a duplicate key": canon(good).replace(b"{", b'{"size":4,', 1),
        "a float": canon({**good, "size": 5.0}), "a bool": canon({**good, "size": True}),
        "a negative size": canon({**good, "size": -1}), "seq 0": canon({**good, "seq": 0}),
        "a number out of range": canon({**good, "size": 2**63}),
        "an upper-case root": canon({**good, "root_hash": ROOT.upper()}),
        "a short root": canon({**good, "root_hash": ROOT[:-2]}),
        "a store kind that does not exist": canon({**good, "store": "cloud"}),
        "no last line but two lines": canon({**good, "last_checkpoint": None}),
        "a last line but none": canon({**good, "checkpoints": 0}),
        "an empty tenant": canon({**good, "tenant_id": ""}),
        "a signature that is a number": canon({**good, "signature": 5}),
        "an odd signature": canon({**good, "signature": good["signature"][:-1]}),
        "a list": b"[]", "deep nesting": b"[" * 3000, "not JSON": b"hello", "not ASCII": "\u00e9".encode(),
        "nothing": b""}
    for name, j in cases.items():
        check(refused(tr.parse_slot, raw_slot(j)), f"whole but not a record is refused: {name}")
    for tenant, store, verify, rec, signer, name in (
            ("acme", "local", VERIFY, record(tenant="other"), K1, "names tenant"),
            ("acme", "local", VERIFY, record(store="object-lock"), K1, "names store"),
            ("acme", "local", VERIFY, record(), K2, "does not verify"),
            ("acme", "local", VERIFY, record(signer=K2), K2, "missing from the configuration")):
        why = refused(tr.choose, [tr.parse_slot(slot(rec, signer)), tr.Slot(tr.EMPTY)], tenant, store, verify)
        check(name in why, f"a whole record is refused: {name} ({why})")
    bad = tr.parse_slot(slot(record(seq=1), K2))      # the older one is checked too
    check(refused(tr.choose, [tr.parse_slot(slot(record(seq=2))), bad], "acme", "local", VERIFY),
          "an older whole record that does not verify is refused, not skipped")
    for field, value in (("size", 6), ("root_hash", LINE), ("inputs_bytes", 1), ("catchup_bytes", 1), ("last_gap", 3),
                         ("checkpoints", 3), ("last_checkpoint", ROOT)):
        sig = tr.parse_slot(slot(record())).signature
        changed: dict[str, Any] = {field: value}
        moved = tr.encode_slot(record(held=HELD._replace(**changed)), sig)
        check(refused(tr.choose, [tr.parse_slot(moved)], "acme", "local", VERIFY), f"{field} is signed")
    moved = tr.encode_slot(record(seq=8), tr.parse_slot(slot(record())).signature)
    check(refused(tr.choose, [tr.parse_slot(moved)], "acme", "local", VERIFY), "seq is signed")


def choice() -> None:
    a, b = tr.parse_slot(slot(record(seq=4))), tr.parse_slot(slot(record(seq=5)))
    none, torn = tr.Slot(tr.EMPTY), tr.Slot(tr.TORN)

    def pick(*slots: tr.Slot) -> int | None:
        return tr.choose(slots, "acme", "local", VERIFY)
    check((pick(a, b), pick(b, a)) == (1, 0), "the higher seq counts")
    check((pick(a, torn), pick(torn, a), pick(a, none)) == (0, 1, 0), "the whole one counts beside a torn or empty one")
    check(pick(torn, none) is None and pick(none, none) is None, "no whole record")
    check("same seq" in refused(pick, a, tr.parse_slot(slot(record(seq=4, held=HELD._replace(size=6))))),
          "two records with one seq are refused")
    check((tr.other_slot(0), tr.other_slot(1)) == (1, 0), "the next record goes into the other slot")


def limits() -> None:
    tr.check_fits("a" * 63)
    check(len(slot(record(tenant="a" * 63)).rstrip(b"\0")) <= 760, "a record of an allowed tenant id is small")
    check(refused(tr.check_fits, "a" * 4000, exc=tr.RecordTooLong), "a tenant id that does not fit is refused")
    check(refused(tr.check_fits, "\U0001F600" * 300, exc=tr.RecordTooLong), "also one that grows when it is escaped")
    check(refused(tr.signed_bytes, record(held=HELD._replace(last_gap=-2)), exc=ValueError), "a gap below -1 is not signed")


def not_a_checkpoint() -> None:
    """Domain separation, both ways, with a real signature scheme."""
    key = Ed25519Signer.from_seed(bytes(range(32)))
    trusted = TrustedKeys([key.public_key])
    base = dict(tenant_id="acme", kind="regular", store="local", tree_size=5, root_hash=ROOT, time_ms=1, key_id=key.key_id)
    v1 = sealing.checkpoint_body(**base)                                                     # type: ignore[arg-type]
    v2 = sealing.checkpoint_body_v2(**base, map_root=LINE, map_size=1, map_from=0)           # type: ignore[arg-type]
    rec = record(signer=key)
    body = tr.signed_bytes(rec)
    sig = key.sign(body)
    check(trusted.verify(key.key_id, body, sig), "the record verifies with Ed25519")
    for name, cp in (("v1", v1), ("v2", v2)):
        check(cp.startswith(b"{") and not body.startswith(b"{"), f"a {name} body starts with a brace, a record with the tag")
        check(not trusted.verify(key.key_id, cp, sig), f"a record's signature does not verify as a {name} checkpoint")
        forged = tr.parse_slot(tr.encode_slot(rec, key.sign(cp)))
        check(refused(tr.choose, [forged], "acme", "local", trusted.verify),
              f"a {name} checkpoint's signature does not verify as a record")
    # the fields of a record, handed to the checkpoint code, never give a record's bytes
    fields = json.loads(body.split(b"\0", 1)[1])
    for extra in ({}, {"map_root": LINE, "map_size": 1, "map_from": 0}):
        cp = {**fields, "kind": "regular", "tree_size": 5, "time_ms": 1, **extra}
        check(sealing.checkpoint_body_of(cp) != body and not trusted.verify(key.key_id, sealing.checkpoint_body_of(cp), sig),
              "a record rebuilt as a checkpoint does not verify")
    untagged = tr.encode_slot(rec, key.sign(body.split(b"\0", 1)[1]))
    check(refused(tr.choose, [tr.parse_slot(untagged)], "acme", "local", trusted.verify), "the tag is signed")


def main() -> int:
    for t in (golden, slot_states, whole_but_refused, choice, limits, not_a_checkpoint):
        t()
    if FAILS:
        print(f"FAIL ws10 tail record: {len(FAILS)} check(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print("ok ws10 tail record")
    return 0


if __name__ == "__main__":
    sys.exit(main())
