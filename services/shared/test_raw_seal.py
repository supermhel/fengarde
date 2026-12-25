"""shared/raw_seal.py tests (ADR-013 Amendment 5, step 1). Standard library only.

Covers:
- fixed vectors: line hash, tag, root, statement bytes and both leaf inputs
  against bytes written out by hand here, not built by the module;
- every field of a line, a list entry, a statement and a message, changed once,
  fails; the tag in the list included;
- property tests (fixed seed): odd text, lone surrogates, NaN, large numbers
  and deep JSON survive the bus and keep their hash; two different records
  never share one; random message damage is refused, never another exception;
- the key list: format, one bad line refuses the list, ended and stolen keys;
- long lists travel beside the statement and are bound to it;
- a statement can never pass as a checkpoint, nor a checkpoint as a statement;
- the module is pure: standard library and `shared` only.

The signature here is a stand-in (HMAC). `ws10-sealer/test_raw_batch_leaf.py`
does the same with real Ed25519 keys and the real log.
"""
from __future__ import annotations

import ast
import base64
import copy
import hashlib
import hmac
import json
import random
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shared import raw_seal as rs  # noqa: E402
from shared import seal_tiles, sealing  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def refuses(fn, *a, **k) -> bool:
    try:
        fn(*a, **k)
    except ValueError:
        return True
    return False


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


PUB = bytes(range(32))
KID = hashlib.sha256(PUB).hexdigest()[:16]
RUN = "00112233445566aa"
SALT = "0f" * 16
SECRET = b"stand-in"


def sign(body: bytes) -> bytes:
    return hmac.new(SECRET, body, hashlib.sha512).digest()


def verify(kid: str, body: bytes, sig: bytes) -> bool:
    return kid == KID and hmac.compare_digest(sign(body), sig)


def record(seq: int, raw="<13>hello", ingest_id=None, run=RUN, **meta) -> dict:
    return {"source_type": "generic_syslog", "raw": raw,
            "meta": {"received_at": 1766700000, "ingest_id": ingest_id or f"id-{seq}", "tenant_id": "default", **meta,
                     "raw_ref": {"run": run, "seq": seq, "salt": SALT}}}


COUNTS = {"empty": 0, "shed": 0, "dropped": 0, "queue_full": 0, "kernel_drops": 0}


def statement(entries, **over):
    f: dict[str, Any] = dict(tenant_id="default", collector=KID, run=RUN, batch=1, prev=None, first_seq=1, entries=entries,
             opened_ms=1766700000000, closed_ms=1766700005000, final=False, counts=dict(COUNTS))
    return rs.build_statement(**{**f, **over})


def message(records, **over) -> dict:
    entries = [rs.line_entry(r) for r in records]
    body, beside = statement(entries, **over)
    return json.loads(json.dumps(rs.build_message(body, sign(body), entries, beside)))


KEYS = {KID: rs.CollectorKey(PUB, "default", "edge-1")}
NOW = 1766700010000


def reason(msg, keys=None, now=NOW, ver=verify):
    try:
        rs.check_message(msg, KEYS if keys is None else keys, ver, now)
    except rs.BatchRefused as exc:
        return exc.reason
    return None


def resign(msg: dict, **fields) -> dict:
    """The message with a statement changed and signed again by the key's owner."""
    st = {**json.loads(msg["statement"]), **fields}
    body = sealing.canonical_json(st)
    return {**msg, "statement": body.decode(), "signature": sign(body).hex()}


def main():
    # --- 1. fixed vectors, written out by hand -----------------------------------------
    print("fixed vectors")
    r1 = record(1)
    content = (b'{"meta":{"ingest_id":"id-1","received_at":1766700000,"tenant_id":"default"},'
               b'"raw":"<13>hello","source_type":"generic_syslog"}')
    line_in = (b'["fengarde.seal.raw-line.v1","00112233445566aa",1,"' + b"0f" * 16 + b'","'
               + hashlib.sha256(content).hexdigest().encode() + b'"]')
    tag = sha(b'["fengarde.seal.raw-tag.v1","00112233445566aa","id-1"]')[:8]
    check(rs.line_hash(r1) == sha(line_in), "line hash = hand-written bytes")
    check(rs.id_tag(RUN, "id-1") == tag, "tag = hand-written bytes")
    e1, e2, e3 = (rs.line_entry(record(i)) for i in (1, 2, 3))
    check(e1 == sha(line_in) + tag and len(e1) == 40, "entry = hash and tag, 40 bytes")
    leaf = [sha(b"\0" + e) for e in (e1, e2, e3)]
    root = sha(b"\1" + sha(b"\1" + leaf[0] + leaf[1]) + leaf[2])
    check(rs.batch_tree([e1, e2, e3]).root() == root, "root covers whole entries, RFC 9162")
    check(rs.batch_tree([]).root() == sha(b""), "an empty batch has the empty root")
    body1, beside1 = statement([e1, e2, e3], spooled=[{"run": RUN, "lines": rs.ranges([3, 2])}], final=True)
    hand = (b'{"batch":1,"closed_ms":1766700005000,"collector":"' + KID.encode() + b'","count":3,"counts":{"dropped":0,'
            b'"empty":0,"kernel_drops":0,"queue_full":0,"shed":0},"final":true,"first_seq":1,"held":null,'
            b'"not_handed_on":[],"not_sealed":[],"opened_ms":1766700000000,"parked":[],"prev":null,"replayed":[],'
            b'"root_hash":"' + root.hex().encode() + b'","run":"00112233445566aa","scheme":"fengarde.seal.raw-batch.v1",'
            b'"spooled":[{"lines":[[2,3]],"run":"00112233445566aa"}],"tenant_id":"default"}')
    check(body1 == hand and beside1 == {}, "statement = hand-written bytes")
    # The same numbers as literals: a change of any layout above has to change a line here.
    check(e1.hex() == "78f661817b4bba7a88fa37818b47281af95a5c188f2a2c6e804ce6989300b50b00df1bb3449d3b36", f"entry literal {e1.hex()}")
    check(hashlib.sha256(body1).hexdigest() == "c4096d0994c8da6a9305a23505ffe24a665000dd3aaaaebc3e3059d2f481259f",
          f"statement literal {hashlib.sha256(body1).hexdigest()}")
    batch1 = rs.check_message(rs.build_message(body1, sign(body1), [e1, e2, e3], {}), KEYS, verify, NOW)
    bl = (b'["fengarde.seal.raw-batch-leaf.v1","default","' + KID.encode() + b'","00112233445566aa",1,"'
          + hashlib.sha256(body1).hexdigest().encode() + b'"]')
    check(batch1.leaf_input() == bl, "batch leaf input = hand-written bytes")
    body7, _ = statement([], batch=7, prev="0" * 64, first_seq=77)
    batch7 = rs.check_message(rs.build_message(body7, sign(body7), [], {}), KEYS, verify, NOW)
    check(batch7.leaf_input() == b'["fengarde.seal.raw-batch-leaf.v1","default","' + KID.encode() + b'","00112233445566aa",7,"'
          + hashlib.sha256(body7).hexdigest().encode() + b'"]', "the leaf of batch 7 says 7")
    kl = b'["fengarde.seal.collector-key.v1","default","' + PUB.hex().encode() + b'","edge-1",null,null]'
    check(KEYS[KID].leaf_input() == kl, "key leaf input = hand-written bytes")

    # --- 2. the reader of leaf inputs ----------------------------------------------------
    print("leaf inputs")
    ended = KEYS[KID]._replace(ended_ms=5, stolen_since_ms=0).leaf_input()
    for li in (bl, kl, ended):
        check(seal_tiles.doc_of_input(li) is None, "a new leaf is known, and is no document")
        v = json.loads(li)
        for i in range(1, 6):
            for bad in ("", "x", -1, True, [], {}, 1.5, "A" * 64):
                w = list(v)
                w[i] = bad
                if (v[0] == sealing.KEY_LEAF_SCHEME and i in (1, 3) or i == 1) and isinstance(bad, str) and bad:
                    continue                          # tenant and name are free text in a leaf
                check(refuses(seal_tiles.doc_of_input, sealing.canonical_json(w)), f"leaf {v[0]} field {i} = {bad!r}")
        for w in (v[:5], v + [None], [v]):
            check(refuses(seal_tiles.doc_of_input, sealing.canonical_json(w)), "leaf of another length")
        check(refuses(seal_tiles.doc_of_input, li.replace(b",", b", ", 1)), "leaf that is not canonical")
    for other in (b'["fengarde.seal.raw-batch-leaf.v2","a"]', b'[["x"],1]', b"[{}]", b"[null]", b"[]", b"{}"):
        check(refuses(seal_tiles.doc_of_input, other), f"unknown leaf {other!r}")
    raw_leaf = sealing.raw_leaf_input("default", "id", 1, "0" * 64)
    doc_leaf = sealing.doc_leaf_input("default", "event", "id", "0" * 64)
    check(seal_tiles.doc_of_input(raw_leaf) is None, "raw leaf as before")
    check(seal_tiles.doc_of_input(doc_leaf) == ("default", "event", "id", "0" * 64), "document leaf as before")

    # --- 3. one line: every change fails ----------------------------------------------------
    print("one line")
    base = record(2, raw={"a": 1, "b": ["x", None]}, source="s1", gone=None)
    b2 = rs.check_message(message([record(1), base, record(3)]), KEYS, verify, NOW)
    check(rs.check_line(b2, base, "id-2") is None, "an unchanged line passes")
    check(rs.check_line(b2, json.loads(json.dumps(base)), "id-2") is None, "also after the bus")


    def changed(path, value):
        r = copy.deepcopy(base)
        o = r
        for k in path[:-1]:
            o = o[k]
        if value is KeyError:
            del o[path[-1]]
        else:
            o[path[-1]] = value
        return r


    for path, value, want in (
            (("raw",), {"a": 1, "b": ["x"]}, "record"), (("raw", "a"), 1.0, "record"), (("raw", "a"), "1", "record"),
            (("raw", "a"), True, "record"), (("raw",), '{"a":1,"b":["x",null]}', "record"), (("raw",), KeyError, "record"),
            (("source_type",), "cisco_asa", "record"), (("source_type",), None, "record"),
            (("meta", "received_at"), 1766700001, "record"), (("meta", "source"), KeyError, "record"),
            (("meta", "new"), 1, "record"), (("meta", "new"), None, "record"), (("meta", "gone"), KeyError, "record"), (("meta", "ingest_id"), "id-3", "record"), (("extra",), 1, "record"),
            (("meta", "raw_ref", "salt"), "0e" * 16, "record"), (("meta", "raw_ref", "seq"), 3, "record"),
            (("meta", "raw_ref", "seq"), 4, "number"), (("meta", "raw_ref", "seq"), 0, "number"),
            (("meta", "raw_ref", "seq"), True, "number"), (("meta", "raw_ref", "run"), "f" * 16, "number"),
            (("meta", "raw_ref", "x"), 1, "number"), (("meta", "raw_ref"), KeyError, "number"), (("meta",), None, "number")):
        got = rs.check_line(b2, changed(path, value), "id-2")
        check(got == want, f"line changed at {path}: {got}, expected {want}")
    for eid in ("id-3", "", None, 5):
        check(rs.check_line(b2, base, eid) == "id", f"event id {eid!r}")
    check(all(rs.check_line(b2, x, "id-2") == "number" for x in (None, [], "x", {})), "no record at all")
    check(sealing.raw_sha256('{"a":1}') == sealing.raw_sha256({"a": 1})
          and rs.line_hash(record(1, raw='{"a":1}')) != rs.line_hash(record(1, raw={"a": 1})),
          "text and an object with the same characters differ, which raw_sha256 does not show")
    tree = rs.batch_tree(b2.entries)
    check(sealing.verify_inclusion(1, 3, sealing.leaf_hash(b2.entries[1]), tree.inclusion_proof(1),
                                   bytes.fromhex(b2.statement["root_hash"])), "one line is provable without the others")

    # --- 4. the statement ---------------------------------------------------------------------
    print("statement")
    st1 = json.loads(body1)
    bad_values: dict[str, tuple] = {
        "scheme": ("fengarde.seal.raw-batch.v2", sealing.CHECKPOINT_SCHEME, None),
        "tenant_id": ("", "A", "../x", None, 1), "collector": ("", "A" * 16, "0" * 15, None), "run": ("0" * 17, None, 7),
        "batch": (0, -1, True, "1", 1.0, 2**53), "prev": ("", "0" * 63, 0, False), "first_seq": (0, 2, "1", 2**53),
        "count": (-1, 1001, "3", None, True), "root_hash": ("", None, "0" * 66), "opened_ms": (-1, None, 1.5, 2**53),
        "closed_ms": (-1, "0", True), "final": (0, None, "true"),
        "counts": (None, [], {}, {**COUNTS, "x": 1}, {**COUNTS, "shed": -1}, {**COUNTS, "shed": True})}
    for name in rs.LISTS:
        one = {"run": RUN, "lines": [[1, 2]]}
        if name == "not_sealed":
            one["batches"] = [[1, 1]]
        bad_values[name] = (0, "x", {}, [1], [{}], [{**one, "x": 1}], [{**one, "run": "x"}], [one, one],
                            [{**one, "lines": [[2, 1]]}], [{**one, "lines": [[0, 1]]}], [{**one, "lines": [[1, 2], [3, 4]]}],
                            [{**one, "lines": [[5, 6], [1, 2]]}], [{**one, "lines": [[1]]}], [{**one, "lines": None}],
                            {"sha256": "0" * 64, "bytes": 5}, {"sha256": "x", "bytes": 9999}, {"sha256": "0" * 64})
        if name != "held":
            bad_values[name] += (None,)
        if name != "not_sealed":
            bad_values[name] += ([{**one, "lines": []}],)
    check(set(bad_values) == set(st1) == rs._FIELDS, "every field of the statement is in this list")
    for name, vals in bad_values.items():
        for v in vals:
            check(refuses(rs.parse_statement, sealing.canonical_json({**st1, name: v})), f"statement {name} = {v!r}")
        check(refuses(rs.parse_statement, sealing.canonical_json({k: v for k, v in st1.items() if k != name})), f"no {name}")
    check(refuses(rs.parse_statement, sealing.canonical_json({**st1, "more": 1})), "an extra field")
    check(refuses(rs.parse_statement, sealing.canonical_json({**st1, "batch": 2})), "batch 2 names the one before it")
    for b in (b"", b"null", b"[]", b"\xff", body1 + b" ", body1.replace(b":", b": ", 1), b"[" * 9000, b" " * 20000,
              body1.replace(b'{"batch":1,', b'{"batch":1,"batch":1,'), body1.decode()):
        check(refuses(rs.parse_statement, b), f"not a statement: {b[:20]!r}")
    check(statement([], closed_ms=1, opened_ms=2)[0] != b"", "a clock that was set back is signed as it was")
    check(rs.parse_statement(statement([], batch=9, first_seq=77, prev="0" * 64)[0])["count"] == 0, "an idle statement")
    for over in (dict(batch=2), dict(first_seq=2), dict(collector="x"), dict(counts={}), dict(spooled=[1]), dict(run=None),
                 dict(entries=[b"x"]), dict(entries=[e1] * 1001)):
        check(refuses(statement, **{"entries": [e1], **over}), f"the builder refuses {str(over)[:40]}")
    check(rs.ranges([5, 1, 2, 2, 9, 8]) == [[1, 2], [5, 5], [8, 9]] and rs.ranges([]) == [], "ranges")

    # --- 5. the message: every change fails ---------------------------------------------------
    print("message")
    recs = [record(i) for i in range(1, 6)]
    m = message(recs)
    check(reason(m) is None, "a good message passes")
    for k in m:
        check(reason({x: v for x, v in m.items() if x != k}) == "malformed", f"message without {k}")
    check(reason({**m, "x": 1}) == "malformed" and reason(None) == "malformed" and reason({**m, "v": 2}) == "malformed", "shape")
    check(reason({**m, "statement": m["statement"] + "ü"}) == "malformed", "statement that is not ASCII")
    for field, v in (("closed_ms", 1), ("tenant_id", "other"), ("final", True), ("batch", 2), ("prev", "0" * 64)):
        st = sealing.canonical_json({**json.loads(m["statement"]), field: v, **({"prev": "0" * 64} if field == "batch" else {})})
        want = "wrong_tenant" if field == "tenant_id" else "bad_signature"
        check(reason({**m, "statement": st.decode()}) == want, f"statement changed at {field}, not signed again")
    check(reason({**m, "signature": "0" * 128}) == "bad_signature", "another signature")
    entries = [bytearray(rs.line_entry(r)) for r in recs]
    for i in range(len(entries)):
        for pos in range(rs.ENTRY_SIZE):
            x = copy.deepcopy(entries)
            x[i][pos] ^= 1
            got = reason({**m, "lines": base64.b64encode(b"".join(x)).decode()})
            check(got == "lines_do_not_match", f"entry {i} changed at byte {pos}{' (tag)' if pos >= 32 else ''}: {got}")
    b64 = m["lines"]
    for x in ("", b64[:-4], b64 + "AAAA", b64 + "\n", " " + b64, b64[:-1], "A" * 100000, "ü", b64.replace("=", "")):
        check(reason({**m, "lines": x}) == "lines_do_not_match" or x == b64, f"list {x[:10]!r}")
    swapped = b"".join([bytes(entries[1]), bytes(entries[0])] + [bytes(e) for e in entries[2:]])
    check(reason({**m, "lines": base64.b64encode(swapped).decode()}) == "lines_do_not_match", "two entries swapped")
    check(reason(resign(m, count=4)) == "lines_do_not_match", "a signed count that does not fit")
    idle = message([], batch=2, prev="0" * 64, first_seq=6)
    check(reason(idle) is None and reason(resign(idle, root_hash="0" * 64)) == "lines_do_not_match"
          and reason(resign(idle, root_hash=rs.batch_tree([e1]).root().hex())) == "lines_do_not_match",
          "an empty batch has the empty root and no other")
    check(reason(m) is None, "the same message again passes: replay is step 2's to catch, not this check's")
    check(reason({**m, "lists": {"held": []}}) == "list_does_not_match", "a list that the statement does not name")

    long = [{"run": RUN, "lines": [[i, i] for i in range(1, 2000, 2)]}]
    ns = [{"run": RUN, "batches": [[4, 6]], "lines": []}]
    ml = message(recs, held=long, spooled=long, not_sealed=ns, replayed=[{"run": "0" * 16, "lines": [[1, 1]]}])
    check(set(ml["lists"]) == {"held", "spooled"} and len(ml["statement"]) < rs.MAX_STATEMENT, "long lists travel beside it")
    got = rs.check_message(ml, KEYS, verify, NOW).statement
    check(got["held"] == long and got["spooled"] == long and got["not_sealed"] == ns, "and are put back by the check")
    for lists in ({}, {"held": long}, {**ml["lists"], "parked": long}, {**ml["lists"], "held": long[:0]},
                  {**ml["lists"], "held": [{"run": RUN, "lines": [[1, 2]]}]}, {**ml["lists"], "held": None}):
        check(reason({**ml, "lists": lists}) == "list_does_not_match", "a list missing, added or changed")
    same_length = [{"run": RUN, "lines": long[0]["lines"][:-1] + [[2001, 2001]]}]
    check(reason({**ml, "lists": {**ml["lists"], "held": same_length}}) == "list_does_not_match", "a list of the same length")
    check(refuses(rs.parse_statement, sealing.canonical_json({**st1, "held": long})), "a long list inside the statement")
    check(b64.endswith("=") and not b64.endswith("=="), "the last character of this list has unused bits")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    twin = b64[:-2] + alphabet[alphabet.index(b64[-2]) ^ 1] + "="
    check(base64.b64decode(twin) == base64.b64decode(b64) and reason({**m, "lines": twin}) == "lines_do_not_match",
          "the same bytes written another way")
    junk = sealing.canonical_json("x" * 3000)
    check(reason({**resign(m, held={"bytes": len(junk), "sha256": sealing.sha256_hex(junk)}), "lists": {"held": "x" * 3000}})
          == "list_does_not_match", "a signed list that is no list")
    full = statement([e1], batch=2, prev="0" * 64, **{n: [{"run": f"{i:016x}", "lines": [[10**15, 10**15]]} for i in range(1, 28)]
                                                       for n in rs.LINE_LISTS})[0]
    check(8000 < len(full) <= rs.MAX_STATEMENT, f"a statement with full lists fits ({len(full)} bytes)")

    # --- 6. keys ---------------------------------------------------------------------------------
    print("keys")
    text = (f"# collectors\n\n{PUB.hex()} default edge-1 ended=2026-12-25T00:00:00Z\n"
            f"  {'ab' * 32}\tacme  dmz_2.x stolen-since=2026-01-01T00:00:00Z ended=2025-01-01T00:00:00Z \r\n")
    ks = rs.parse_collector_keys(text)
    check(ks[KID] == rs.CollectorKey(PUB, "default", "edge-1", 1798156800000, None) and len(ks) == 2, "the list is read")
    other = next(k for k in ks.values() if k.tenant_id == "acme")
    check(other.name == "dmz_2.x" and other.stolen_since_ms == 1767225600000 and other.ended_ms == 1735689600000, "both marks")
    check(rs.parse_collector_keys("") == {}, "an empty list")
    P = PUB.hex()
    for bad in ("x", P, f"{P} default", f"{P.upper()} default a" if P != P.upper() else "x", f"{P[:-1]} default a",
                f"{P} Default a", f"{P} default a/b", f"{P} default a ended", f"{P} default a ended=2026", f"{P} default a x=1",
                f"{P} default a ended=2026-13-01T00:00:00Z", f"{P} default a ended=1960-01-01T00:00:00Z",
                f"{P} default a ended=2026-12-25T00:00:00+01:00", f"{P} default a b",
                f"{P} default a ended=2026-12-25T00:00:00Z ended=2026-12-26T00:00:00Z", f"{P} default a\n{P} acme b"):
        check(refuses(rs.parse_collector_keys, text.split("\n")[3] + "\n" + bad), f"key list line {bad[60:]!r}")
    try:
        rs.parse_collector_keys("# x\n\nbad line here")
    except ValueError as exc:
        check("line 3" in str(exc), "the error names the line")
    k0 = KEYS[KID]
    closed = 1766700005000
    check(reason(m, {}) == "unknown_key", "unknown key")
    check(reason(m, {KID: k0._replace(tenant_id="acme")}) == "wrong_tenant", "a key of another tenant")
    check(reason(m, {KID: k0._replace(ended_ms=closed)}) == "key_ended", "closed at the key's end")
    check(reason(m, {KID: k0._replace(ended_ms=closed + 1)}, now=closed + 10**9) is None, "closed before it, arrived late")
    check(reason(resign(m, closed_ms=closed - 1), {KID: k0._replace(ended_ms=closed)}, now=closed + 10**9) is None,
          "the known limit of an ended key: signed later and dated back, it passes")
    check(reason(m, {KID: k0._replace(stolen_since_ms=NOW)}) == "key_stolen", "stolen, by the checker's clock")
    check(reason(m, {KID: k0._replace(stolen_since_ms=NOW + 1)}) is None, "before the theft")
    check(reason(resign(m, closed_ms=1), {KID: k0._replace(stolen_since_ms=NOW)}) == "key_stolen", "an old time does not help a thief")
    check(reason({**m, "signature": "0" * 128}, {KID: k0._replace(stolen_since_ms=0)}) == "bad_signature",
          "a forged message does not read as a stolen key")

    # --- 7. a statement is no checkpoint ------------------------------------------------------------
    print("separate from checkpoints")
    cp: dict[str, Any] = dict(tenant_id="default", kind="regular", store="local", tree_size=3, root_hash="0" * 64,
                              time_ms=1, key_id=KID)
    for b in (sealing.checkpoint_body(**cp), sealing.checkpoint_body_v2(**cp, map_root="0" * 64, map_size=1, map_from=0)):
        check(refuses(rs.parse_statement, b), "a checkpoint does not pass as a statement")
    try:
        sealing.checkpoint_body_of(st1)
        check(False, "a statement passes as a checkpoint")
    except (KeyError, ValueError, TypeError):
        pass

    # --- 8. properties, fixed seed ---------------------------------------------------------------------
    print("properties")
    rng = random.Random(20261225)
    ODD = ["", "\0", "\n", "\x7f", "\u2028", "é", "e\u0301", "\U0001f600", "\ud800", "\udc00", '"', "\\", "<", "ß", "\ufeff", "a"]
    NUM = [0, -0.0, 0.0, 1, 1.0, 1e308, 5e-324, 2**63, 2**80, -1, 0.1, float("nan"), float("inf"), float("-inf")]


    def value(depth):
        k = rng.random()
        if depth <= 0 or k < .35:
            return "".join(rng.choice(ODD) for _ in range(rng.randrange(6)))
        if k < .6:
            return rng.choice(NUM)
        if k < .7:
            return rng.choice([None, True, False])
        if k < .85:
            return [value(depth - 1) for _ in range(rng.randrange(4))]
        return {"".join(rng.choice(ODD) for _ in range(rng.randrange(4))): value(depth - 1) for _ in range(rng.randrange(4))}


    seen: dict[bytes, str] = {}
    for n in range(4000):
        r = record(1, raw=value(4), ingest_id="same", extra=value(2))
        wire = json.dumps(r)
        h = rs.line_hash(r)
        check(rs.line_hash(json.loads(wire)) == h, "the hash survives the bus")
        form = json.dumps(json.loads(wire), sort_keys=True)
        check(seen.setdefault(h, form) == form, "two records with one hash")
    check(len(seen) > 3000, f"the generator makes different records ({len(seen)})")
    deep: object = 1
    for _ in range(200):
        deep = {"d": [deep]}
    check(rs.line_hash(record(1, raw=deep)) == rs.line_hash(json.loads(json.dumps(record(1, raw=deep)))), "400 levels deep")
    for _ in range(200000):
        deep = [deep]
    check(refuses(rs.line_hash, record(1, raw=deep)), "too deep: ValueError, not RecursionError")
    while isinstance(deep, list):                                   # taken apart by hand: freeing it in one go recurses
        deep = deep[0]
    check(refuses(rs.line_hash, record(1, raw={1, 2})) and refuses(rs.line_hash, record(1, raw=b"x")), "not JSON at all")

    for n in range(6000):                                           # damaged messages: refused, and nothing but BatchRefused
        x = copy.deepcopy(ml if n % 2 else m)
        k = rng.choice(list(x))
        how = rng.randrange(4)
        if how == 0:
            x[k] = value(3)
        elif how == 1 and isinstance(x[k], str) and x[k]:
            i = rng.randrange(len(x[k]))
            x[k] = x[k][:i] + chr((ord(x[k][i]) + rng.randrange(1, 90)) % 128) + x[k][i + 1:]
        elif how == 2:
            st = json.loads(x["statement"])
            st[rng.choice(list(st))] = value(3)
            try:
                x = resign(x, **st)                                 # signed by the owner: only the shape can refuse it
            except ValueError:
                continue
        else:
            x["lists"] = {rng.choice(list(rs.LISTS)): value(3)}
        if x == (ml if n % 2 else m):
            continue
        got = reason(x)                                             # any other exception ends this test
        if how != 2:
            check(got is not None, f"damage {n} at {k} was not refused")

    # --- 9. pure -----------------------------------------------------------------------------------------
    tree_ = ast.parse((HERE / "raw_seal.py").read_text(encoding="utf-8"))
    mods = {(a.name if isinstance(nd, ast.Import) else nd.module or "").split(".")[0]
            for nd in ast.walk(tree_) if isinstance(nd, (ast.Import, ast.ImportFrom)) for a in nd.names}
    check(mods - {"shared"} <= set(sys.stdlib_module_names), f"standard library only: {mods}")
    check(not {n.id for n in ast.walk(tree_) if isinstance(n, ast.Name)} & {"open", "print"}, "no I/O")


if __name__ == "__main__":
    main()
    if FAILS:
        print(f"\n[FAIL] raw_seal: {len(FAILS)} check(s) failed")
        sys.exit(1)
    print("\n[OK] raw_seal: line hash, statement, key list and message check (ADR-013 Amendment 5, step 1)")
