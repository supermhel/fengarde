"""Raw-line batches against the real log and real Ed25519 keys (ADR-013
Amendment 5, step 1). WS-10 does not consume `seal.raw` yet; this shows that
its store can hold what step 2 will put into it.

Covers:
- `shared.raw_seal.check_message` with `TrustedKeys.verify` and an RFC 8032 key:
  good, another key's signature, a key that is not on the list; the pinned
  signature of a pinned statement;
- a batch leaf and a key leaf are stored as inputs, not as a gap: `map_from`
  stays, the map keeps documents only, the log reopens, their proofs verify;
- a batch or key leaf of another tenant is neither stored nor accepted when read;
- an existing log is unchanged: the same leaves give the same files, byte for
  byte, as the code before this step, and such a store opens.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from shared import raw_seal as rs  # noqa: E402
from shared import seal_tiles as st  # noqa: E402
from shared import sealing  # noqa: E402

import ed25519_signer as ed  # noqa: E402
import log_store  # noqa: E402
import seal_index  # noqa: E402
import sealer as sl  # noqa: E402
from fault_disk import temp_store  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


# RFC 8032 section 7.1, tests 1 and 2: the collector's key and the sealer's
COLLECTOR = Ed25519PrivateKey.from_private_bytes(
    bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
SEALER = Ed25519PrivateKey.from_private_bytes(
    bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"))
PUB = COLLECTOR.public_key().public_bytes_raw()
KID = sealing.key_id(PUB)
RUN = "00112233445566aa"
T0 = 1_766_700_000_000


def record(seq: int) -> dict:
    return {"source_type": "generic_syslog", "raw": f"<13>line {seq}",
            "meta": {"received_at": T0 // 1000, "ingest_id": f"id-{seq}", "tenant_id": "default", "trace_id": "t",
                     "raw_ref": {"run": RUN, "seq": seq, "salt": "0f" * 16}}}


def batch(n: int, prev: str | None, key=COLLECTOR) -> dict:
    entries = [rs.line_entry(record(i)) for i in range(10 * n - 9, 10 * n + 1)]
    body, beside = rs.build_statement(
        tenant_id="default", collector=KID, run=RUN, batch=n, prev=prev, first_seq=10 * n - 9, entries=entries,
        opened_ms=T0, closed_ms=T0 + 5000, final=False, held=[], counts=dict.fromkeys(rs.COUNTS, 0))
    return rs.build_message(body, key.sign(body), entries, beside)


def reason(msg: dict, keys: dict, trust: ed.TrustedKeys) -> str | None:
    try:
        rs.check_message(msg, keys, trust.verify, T0)
    except rs.BatchRefused as exc:
        return exc.reason
    return None


def files(root: Path) -> dict[str, str]:
    d = log_store.tenant_dir(root, "default")
    return {n: hashlib.sha256((d / n).read_bytes()).hexdigest()[:16]
            for n in ("leaves.bin", "inputs.log", "map.bin", "checkpoints.jsonl")}


def old_log(s: sl.Sealer) -> None:
    for n in range(3):
        s.append("default", [sealing.raw_leaf_input("default", f"r{n}", 1766700000, f"{n:064x}"),
                             sealing.doc_leaf_input("default", "event", f"e{n}", f"{n:064x}"),
                             sealing.doc_leaf_input("default", "event", "same", f"{n:064x}")], T0 + n)
        s.checkpoint("default", T0 + n)


def main() -> None:
    signer = ed.Ed25519Signer(SEALER)
    trust = ed.TrustedKeys([signer.public_key])

    def keys() -> sl.KeyMap:
        return sl.KeyMap(signer, trust.verify)

    print("real signatures")
    listed = rs.parse_collector_keys(f"{PUB.hex()} default edge-1\n")
    collectors = ed.TrustedKeys([k.public_key for k in listed.values()])
    m1 = batch(1, None)
    b1 = rs.check_message(m1, listed, collectors.verify, T0)
    check(m1["signature"][:32] == "5f7695cce2a2a0aaad3b0e40b7b0258a", f"pinned signature {m1['signature'][:32]}")
    check(rs.check_line(b1, record(4), "id-4") is None, "line 4 is in the batch")
    check(reason(batch(1, None, key=SEALER), listed, collectors) == "bad_signature", "signed by another key")
    check(reason(m1, {}, collectors) == "unknown_key", "a key that is not on the list")
    check(reason(m1, listed, trust) == "bad_signature", "the sealer's trust list knows no collector")

    print("the log holds the new leaves")
    b2 = rs.check_message(batch(2, b1.sha256), listed, collectors.verify, T0)
    with temp_store() as td:
        root = Path(td)
        s = sl.Sealer(root, keys())
        doc = sealing.doc_leaf_input("default", "event", "id-4", "ab" * 32)
        leaves = [listed[KID].leaf_input(), b1.leaf_input(), doc, b2.leaf_input()]
        s.append("default", leaves, T0)
        cp = s.checkpoint("default", T0)
        check((cp["map_from"], cp["map_size"], cp["tree_size"]) == (0, 1, 4),
              f"no gap, one document: {cp['map_from']}, {cp['map_size']}, {cp['tree_size']}")
        s.close()
        lines = (log_store.tenant_dir(root, "default") / st.INPUTS).read_bytes().split(b"\n")[1:-1]     # the first is a header
        check([st.parse_input_line(x)[1] for x in lines] == leaves, "every input is stored as it was given")
        s = sl.Sealer(root, keys())                      # the full verify at the start
        s.append("default", [sealing.doc_leaf_input("default", "event", "id-5", "cd" * 32)], T0 + 1)
        cp = s.checkpoint("default", T0 + 1)
        s.close()
        check((cp["map_from"], cp["map_size"], cp["tree_size"]) == (0, 2, 5), "and it goes on after a restart")
        reader = st.IndexReader(root, "default")
        for i, leaf in enumerate(leaves):
            proof = reader.inclusion_proof(i, 5)
            check(sealing.verify_inclusion(i, 5, sealing.leaf_hash(leaf), proof, bytes.fromhex(cp["root_hash"])),
                  f"leaf {i} is proven by the checkpoint")

    print("one tenant's log takes no other tenant's batch or key")
    for name, leaf in (("batch", b1.leaf_input()), ("key", listed[KID].leaf_input())):
        check(seal_index.storable("default", leaf), f"a {name} leaf of this tenant is stored")
        check(not seal_index.storable("acme", leaf), f"a {name} leaf of another tenant is not")
        for tenant, refused in (("default", False), ("acme", True)):
            idx = seal_index.DocIndex.__new__(seal_index.DocIndex)
            idx.tenant_id = tenant
            try:
                idx._check_input([sealing.leaf_hash(leaf)].__getitem__, 0, leaf, catchup=False)
                rejected = False
            except seal_index.IndexCorrupt:
                rejected = True
            check(rejected == refused, f"a stored {name} leaf read in the log of {tenant}: refused={rejected}")

    print("an existing log is unchanged")
    with temp_store() as td:
        root = Path(td)
        s = sl.Sealer(root, keys())
        old_log(s)
        s.close()
        got = files(root)
        check(got == {  # computed with main at 0ccc81dd
            "leaves.bin": "ebc5fd1f176336bc", "inputs.log": "b04f913640980ced",
            "map.bin": "2534e4fb609fbe32", "checkpoints.jsonl": "c49493aed07a8049"},
            f"the same files as before: {json.dumps(got)}")
        s = sl.Sealer(root, keys())
        check(s.tenant("default").size == 9, "it opens")
        s.append("default", [b1.leaf_input()], T0 + 9)
        cp = s.checkpoint("default", T0 + 9)
        check((cp["map_from"], cp["map_size"]) == (0, 4), "and takes a batch leaf")
        s.close()


if __name__ == "__main__":
    main()
    if FAILS:
        print(f"[FAIL] ws10 raw batch leaf: {len(FAILS)} check(s) failed")
        sys.exit(1)
    print("[OK] ws10 raw batch leaf: Ed25519 statements, batch and key leaves stored without a gap, old logs unchanged")
