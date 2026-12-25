"""Contract test: WS-3's side of evidence sealing (ADR-013 WP-3), zero infra.

Leaves out (`seal.leaves`):
  * one leaf per event/alert message, with the routed tenant, doc type and id,
    and `doc_sha256` = hash of the document without `triage` (UNSEALED_FIELDS);
  * not for incidents, entities, graphs or unroutable documents; a document
    that is not canonical JSON (NaN) is counted, not sealed;
  * published after the write and before the ack: a failed write publishes
    nothing, a failed publish leaves the message unacked, and the redelivery
    publishes the same leaf hash again; a create-only 409 still publishes;
  * an alert triaged by the API and then re-emitted keeps a leaf that matches
    the stored document (triage is outside the hash);
  * `WS3_SEAL_LEAVES=0` switches it off; build_handlers wires leaves only on
    the event/alert topics.

Checkpoints and receipts in (`seal.checkpoints`, `seal.receipts`):
  * stored create-only in the tenant's seal-* index; a redelivery is
    idempotent; a different checkpoint at the same tree_size (a fork) is kept
    beside the first; a re-receipted leaf with a later tree_size is the same
    receipt; every malformed field drops the message (counted), and one bad
    receipt entry rejects the whole message;
  * the batch path acks a receipt message only when all its documents are stored.

End to end on one memory bus with the real WS-10 service and an Ed25519 key:
WS-3 indexes events and alerts -> seal.leaves -> WS-10 -> seal.checkpoints and
seal.receipts -> WS-3 indexes them. For every stored event and alert, a
verifier using only what WS-3 stored (plus WS-10's leaves.bin and the public
key) finds the receipt by the recomputed hash, the covering checkpoint, checks
its signature and an inclusion proof; a document changed in the store
afterwards to content no sealed version had has no receipt, and an analyst's
triage does not break the match. (A rollback to an earlier sealed version
still has a receipt: catching it is WP-4's verifier, which reports versions.)

Review fixes (#319): a batch seals only the payload it wrote for each id; a
write that stored nothing gets no leaf; the first failed publish stops the
batch; seal bulk requests carry at most WS3_BULK_MAX documents.

Run: python services/ws3-indexer/test_seal.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"

import main as ws3  # noqa: E402
from router import route_with_tenant  # noqa: E402
import seal  # noqa: E402
from shared import runner, sealing  # noqa: E402
from shared.bus import Bus  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402

FAILS: list[str] = []
NOW = int(time.time() * 1000)


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def event(ingest_id: str, tenant: str | None = None, **extra) -> dict:
    siem = {"sector": "common", "ingest_id": ingest_id}
    if tenant:
        siem["tenant"] = tenant
    return {"time": NOW, "class_uid": 3002, "siem": siem, **extra}


def alert(alert_id: str, tenant: str | None = None, **extra) -> dict:
    a = {"alert_id": alert_id, "time": NOW, "rule_id": "r1", "severity": 5, "event_ids": ["e1"], **extra}
    if tenant:
        a["tenant_id"] = tenant
    return a


def drain(bus, topic: str, group: str = "test-reader") -> list[dict]:
    msgs = list(bus.consume(topic, group=group))
    for m in msgs:
        bus.ack(m, group=group)
    return [m.payload for m in msgs]


class FlakyBus:
    """Wraps a bus; `produce` to seal.leaves raises while `down` is set."""

    def __init__(self, bus):
        self.bus = bus
        self.down = False

    def produce(self, topic, key, payload):
        if self.down and topic == seal.LEAF_TOPIC:
            raise ConnectionError("bus down")
        return self.bus.produce(topic, key=key, payload=payload)


class BulkStore(MemoryStore):
    """MemoryStore + a `bulk_write` with OpenSearch's per-item statuses
    (create on an existing id -> 409). `fail_ids` -> 400 for those ids."""

    def __init__(self):
        super().__init__()
        self.fail_ids: set[str] = set()

    def mget_versioned(self, keys):
        return {k: self.get_versioned(*k) for k in keys if self.get_versioned(*k) is not None}

    def bulk_write(self, items):
        out = []
        for op, index, doc_id, doc, version in items:
            if doc_id in self.fail_ids:
                out.append({"status": 400, "error_type": "forced"})
            elif version is not None:
                out.append({"status": 200 if self.index_cas(index, doc_id, doc, version) else 409})
            elif op == "create":
                out.append({"status": 201 if self.index_if_absent(index, doc_id, doc) else 409})
            else:
                self.index(index, doc_id, doc)
                out.append({"status": 200})
        return out


# --- 1. the leaf itself -------------------------------------------------------

def test_leaf_shape_and_unsealed_fields():
    pub = seal.LeafPublisher(Bus(), clock=lambda: 42)
    e = event("ing-1", tenant="acme")
    leaf = pub.leaf_for(e)
    check(leaf == {"v": 1, "tenant_id": "acme", "doc_type": "event", "doc_id": "ing-1",
                   "doc_sha256": sealing.doc_sha256(e), "recorded_at_ms": 42},
          f"event leaf has the routed tenant, type, id and the document hash: {leaf}")
    a = alert("a-1")
    leaf = pub.leaf_for(a)
    check(leaf["tenant_id"] == "default" and leaf["doc_type"] == "alert" and leaf["doc_id"] == "a-1",
          f"an alert with no tenant seals under 'default': {leaf}")
    triaged = {**a, "triage": {"status": "closed", "note": "fp"}}
    check(pub.leaf_for(triaged)["doc_sha256"] == leaf["doc_sha256"] == sealing.doc_sha256(a),
          "triage is outside the sealed hash (UNSEALED_FIELDS)")
    check(seal.UNSEALED_FIELDS == ("triage",), f"the unsealed list is exactly ('triage',): {seal.UNSEALED_FIELDS}")
    check(pub.leaf_for({**a, "severity": 6})["doc_sha256"] != leaf["doc_sha256"],
          "every other field is sealed")
    ai = {"alert_id": "ai-x", "time": NOW, "level": "high", "classification": "c", "tenant_id": "acme"}
    check(pub.leaf_for(ai)["doc_type"] == "alert", "a WS-5 enriched ai-* alert is sealed as an alert")
    # an event and an alert may share an id: doc_type keeps their leaves apart
    check(sealing.doc_leaf_input("t", "event", "x", "0" * 64) != sealing.doc_leaf_input("t", "alert", "x", "0" * 64),
          "doc_type is part of the leaf input")


def test_not_sealed():
    pub = seal.LeafPublisher(Bus())
    for doc, what in [({"incident_id": "i1", "first_seen": NOW, "member_alert_ids": ["a"]}, "incident"),
                      ({"incident_id": "i1", "nodes": [], "edges": []}, "incident graph"),
                      ({"entity_id": "u1", "entity_type": "user"}, "entity"),
                      ({"siem": {"sector": "nope", "ingest_id": "x"}}, "unroutable event"),
                      ({"alert_id": "a", "tenant_id": "Acme"}, "invalid tenant"),
                      ("not a dict", "non-dict")]:
        check(pub.leaf_for(doc) is None, f"{what} is not sealed")
    check(pub.leaf_for(event("nan", score=float("nan"))) is None and pub.stats["leaves_unhashable"] == 1,
          f"a NaN document is counted, not sealed: {pub.stats}")


def test_switch():
    old = os.environ.get("WS3_SEAL_LEAVES")
    try:
        for v, want in [("0", False), ("false", False), ("off", False), ("1", True), ("", True)]:
            os.environ["WS3_SEAL_LEAVES"] = v
            check(seal.leaves_enabled() is want, f"WS3_SEAL_LEAVES={v!r} -> {want}")
        os.environ.pop("WS3_SEAL_LEAVES")
        check(seal.leaves_enabled(), "default on")
        os.environ["WS3_SEAL_LEAVES"] = "0"
        bus = Bus()
        store = MemoryStore()
        bus.produce("scored.events", key="k", payload=event("off-1"))
        ws3.run(bus, store)
        check(drain(bus, seal.LEAF_TOPIC) == [], "run() publishes no leaf when switched off")
    finally:
        if old is None:
            os.environ.pop("WS3_SEAL_LEAVES", None)
        else:
            os.environ["WS3_SEAL_LEAVES"] = old


def test_wiring():
    pub = seal.LeafPublisher(Bus())
    handlers = ws3.build_handlers(BulkStore(), leaves=pub)
    for t, (group, h) in handlers.items():
        check(group == "cg-index", f"{t} on cg-index")
        want = pub if t in ws3.SEALED_TOPICS else None
        if isinstance(h, ws3.SealIndexHandler):
            check(t in seal.SEAL_TOPICS and h.leaves is None, f"{t}: seal handler, publishes no leaves")
        else:
            check(h.leaves is want, f"{t}: leaves wired only on event/alert topics")
    check(set(seal.SEAL_TOPICS) <= set(handlers), "seal.checkpoints and seal.receipts are consumed")
    check(set(ws3.SEALED_TOPICS) == {"normalized.events", "scored.events", "alerts", "ai.results"},
          "sealed topics are the event and alert topics")
    for t in ("seal.leaves", "seal.checkpoints", "seal.receipts"):
        check(t in ws3._ALL_BUS_TOPICS, f"the reaper trims {t}")
    check(ws3.build_handlers(BulkStore())["alerts"][1].leaves is None, "no publisher given -> no leaves")


# --- 2. ordering: write, leaf, ack -------------------------------------------

def test_per_message_order_and_redelivery():
    bus = Bus()
    flaky = FlakyBus(bus)
    store = MemoryStore()
    pub = seal.LeafPublisher(flaky)
    handlers = {"scored.events": ("cg-index", ws3.BatchIndexHandler(store, leaves=pub))}
    bus.produce("scored.events", key="k", payload=event("r-1"))
    flaky.down = True
    counts = runner.run_once(bus, handlers)["scored.events"]
    check(counts["failed"] == 1 and counts["acked"] == 0, f"failed publish -> not acked: {counts}")
    index, doc_id = ws3.route(event("r-1"))
    check(store.get(index, doc_id) is not None, "the write happened before the publish")
    check(drain(bus, seal.LEAF_TOPIC) == [], "no leaf went out")
    flaky.down = False
    bus.produce("scored.events", key="k", payload=event("r-1"))  # the redelivery: same payload
    counts = runner.run_once(bus, handlers)["scored.events"]
    leaves = drain(bus, seal.LEAF_TOPIC)
    check(counts["acked"] == 1 and len(leaves) == 1 and leaves[0]["doc_sha256"] == sealing.doc_sha256(event("r-1")),
          f"the redelivery rewrites idempotently, publishes the leaf, then acks: {counts} {leaves}")


def test_batch_order():
    bus = Bus()
    flaky = FlakyBus(bus)
    store = BulkStore()
    pub = seal.LeafPublisher(flaky)
    h = ws3.BatchIndexHandler(store, create_only=True, leaves=pub)
    store.fail_ids = {"b-bad"}
    res = h.handle_batch([event("b-ok"), event("b-bad"), {"siem": {"sector": "x"}}])
    leaves = drain(bus, seal.LEAF_TOPIC)
    check(res[0] is None and res[1] is not None and res[2] is None, f"ok acked, failed write unacked, unroutable dropped: {res}")
    check([x["doc_id"] for x in leaves] == ["b-ok"], f"a leaf only for the written message: {leaves}")
    # create-only 409 (already stored, e.g. an earlier delivery whose publish failed) still publishes
    res = h.handle_batch([event("b-ok")])
    check(res == [None] and [x["doc_id"] for x in drain(bus, seal.LEAF_TOPIC)] == ["b-ok"],
          "a create-only 409 still publishes its leaf (same hash: WS-10 dedupes)")
    flaky.down = True
    res = h.handle_batch([event("b-2"), event("b-3")])
    check(all(isinstance(r, ConnectionError) for r in res), f"bus down -> every written message unacked: {res}")
    check(pub.stats["leaf_publish_errors"] == 1,
          f"the first failed publish stops the batch (no retry storm on a down bus): {pub.stats}")


def test_scored_and_normalized_versions():
    """The normalized copy and the scored copy are two versions: two leaves, and the
    stored (scored) document matches one of them."""
    bus = Bus()
    store = MemoryStore()
    n = event("v-1")
    s = event("v-1")
    s["siem"]["score"] = 7
    bus.produce("normalized.events", key="k", payload=n)
    bus.produce("scored.events", key="k", payload=s)
    ws3.run(bus, store)
    hashes = {x["doc_sha256"] for x in drain(bus, seal.LEAF_TOPIC)}
    index, doc_id = ws3.route(s)
    stored = store.get(index, doc_id)
    check(len(hashes) == 2 and seal.sealed_sha256(stored) in hashes,
          f"two versions, two leaves; the stored copy is one of them ({len(hashes)})")


def test_triaged_alert_reemitted():
    bus = Bus()
    store = BulkStore()
    pub = seal.LeafPublisher(bus)
    h = ws3.BatchIndexHandler(store, leaves=pub)
    a = alert("t-1", tenant="acme")
    h.handle_batch([a])
    index, doc_id = ws3.route(a)
    doc, version = store.get_versioned(index, doc_id)
    store.index_cas(index, doc_id, {**doc, "triage": {"status": "investigating"}}, version)
    h.handle_batch([dict(a)])                                         # WS-4 re-emits the same alert
    stored = store.get(index, doc_id)
    leaves = drain(bus, seal.LEAF_TOPIC)
    check(stored.get("triage") == {"status": "investigating"}, "the CAS merge kept the triage")
    check({x["doc_sha256"] for x in leaves} == {seal.sealed_sha256(stored)},
          "the stored, triaged alert still matches its leaf")


def test_batch_seals_only_written_versions():
    """Review S1: repeats of one id in a read pass coalesce to ONE write, and the
    leaf is for that written payload, never for an earlier version the store
    never held (which would be a valid rollback target)."""
    bus = Bus()
    pub = seal.LeafPublisher(bus)
    store = BulkStore()
    h = ws3.BatchIndexHandler(store, leaves=pub)
    for rnd, ids in enumerate((["e1"], ["e1", "e2"], ["e1", "e2", "e3"])):
        # round 0: new alert id (per-document CAS path); later rounds: stored
        # already (one _mget + one conditional bulk write)
        versions = [alert("a-s1", event_ids=ids[:k + 1] + [f"r{rnd}"]) for k in range(len(ids))]
        res = h.handle_batch(versions)
        leaves = drain(bus, seal.LEAF_TOPIC)
        _index, stored = store.find_alert("a-s1")
        check(res == [None] * len(versions) and len(leaves) == 1
              and leaves[0]["doc_sha256"] == seal.sealed_sha256(stored) == seal.sealed_sha256(versions[-1]),
              f"round {rnd}: one leaf, for the stored (last) version: {res} {leaves}")
    e1, e2 = event("s1-a", score=1), event("s1-a", score=2)
    res = h.handle_batch([e1, event("s1-b"), e2])
    leaves = drain(bus, seal.LEAF_TOPIC)
    check(res == [None] * 3 and [(x["doc_id"], x["doc_sha256"]) for x in leaves]
          == [("s1-b", sealing.doc_sha256(event("s1-b"))), ("s1-a", sealing.doc_sha256(e2))],
          f"an upsert repeat seals only the last payload, in message order: {leaves}")
    hc = ws3.BatchIndexHandler(store, create_only=True, leaves=pub)
    n1, n2 = event("s1-c", note="first"), event("s1-c", note="second")
    res = hc.handle_batch([n1, n2])
    leaves = drain(bus, seal.LEAF_TOPIC)
    check(res == [None, None] and [x["doc_sha256"] for x in leaves] == [sealing.doc_sha256(n1)],
          f"a create-only repeat seals the first payload, the one stored: {leaves}")


def test_skipped_write_not_sealed():
    """Review N2: a write that stored nothing (the id is only in another tenant's index,
    CAS exhausted outside strict mode) is acked as before, without a leaf. An alert found
    under another day is written there, so it is sealed like any other write."""
    store = MemoryStore()
    a = alert("a-drift")
    index, doc_id = ws3.route(a)
    store.index("alerts-2001.01.01", doc_id, a)                       # stored under another day
    moved = ws3._index_alert_preserving_triage(store, index, doc_id, alert("a-drift", event_ids=["e1", "e9"]))
    check(moved is False and store.indices() == ["alerts-2001.01.01"]
          and store.get("alerts-2001.01.01", doc_id)["event_ids"] == ["e1", "e9"],
          f"found under another day: updated there: {moved} {store.indices()}")
    b = alert("b-foreign", "acme")
    store.index("alerts-globex-2001.01.01", "b-foreign", b)
    other = ws3._index_alert_preserving_triage(store, ws3.route(b)[0], "b-foreign", dict(b, event_ids=["e9"]))
    check(other is ws3.NOT_WRITTEN and not other and store.get("alerts-globex-2001.01.01", "b-foreign") == b,
          f"another tenant's index is never written to: {other}")
    bus = Bus()
    pub = seal.LeafPublisher(bus)
    saved = ws3._index_alert_preserving_triage
    ws3._index_alert_preserving_triage = lambda *a, **k: ws3.NOT_WRITTEN  # type: ignore[assignment]
    try:
        h = ws3.BatchIndexHandler(MemoryStore(), leaves=pub)
        res = h.handle_batch([alert("a-skip")])
        h(alert("a-skip-2"))
        stats = ws3.run(_bus_with("alerts", alert("a-skip-3")), MemoryStore(), leaves=pub)
    finally:
        ws3._index_alert_preserving_triage = saved  # type: ignore[assignment]
    check(res == [None] and drain(bus, seal.LEAF_TOPIC) == [] and stats["duplicates"] == 1,
          f"NOT_WRITTEN: acked (batch, per message, run()) and counted a duplicate, no leaf: {res} {stats}")


def _bus_with(topic: str, payload: dict):
    b = Bus()
    b.produce(topic, key="k", payload=payload)
    return b


# --- 3. checkpoints and receipts in --------------------------------------------

def cp(tenant="acme", tree_size=3, root="a" * 64, **over) -> dict:
    m = {"v": 1, "tenant_id": tenant, "kind": "regular", "tree_size": tree_size, "root_hash": root,
         "time_ms": NOW, "key_id": "0123456789abcdef", "signature": "ab" * 64, "prev_tree_size": 0,
         "consistency_proof": [], "store": "local"}
    m.update(over)
    return m


def rc(tenant="acme", tree_size=3, leaves=None, **over) -> dict:
    m = {"v": 1, "tenant_id": tenant, "tree_size": tree_size,
         "leaves": leaves if leaves is not None else
         [{"leaf_kind": "doc", "doc_type": "event", "id": "e1", "sha256": "1" * 64, "leaf_index": 0},
          {"leaf_kind": "doc", "doc_type": "alert", "id": "e1", "sha256": "2" * 64, "leaf_index": 1}]}
    m.update(over)
    return m


def docs(store, prefix: str) -> list[tuple[str, str, dict]]:
    return [(i, d, store.get(i, d)) for i in store.indices() if i.startswith(prefix)
            for d in store._indices[i]]


def test_checkpoints_indexed():
    store = MemoryStore()
    h = ws3.SealIndexHandler(store, seal.CHECKPOINT_TOPIC)
    h(cp())
    h(cp())                                                           # redelivery
    stored = docs(store, "seal-checkpoints-")
    check(len(stored) == 1, f"a redelivered checkpoint is stored once: {stored}")
    index, doc_id, doc = stored[0]
    check(index.startswith("seal-checkpoints-acme-") and doc_id.startswith("3-")
          and len(doc_id.split("-", 1)[1]) == 64,
          f"tenant index, id {{tree_size}}-{{digest}}: {index} {doc_id}")
    check(set(doc) == {"tenant_id", "kind", "store", "tree_size", "root_hash", "time_ms", "key_id",
                       "signature", "prev_tree_size", "consistency_proof"}, f"only contract fields stored: {doc}")
    h(cp(root="b" * 64))                                              # a fork at the same size
    forks = [d for _i, _d, d in docs(store, "seal-checkpoints-") if d["tree_size"] == 3]
    check({d["root_hash"] for d in forks} == {"a" * 64, "b" * 64},
          "a different checkpoint at the same tree_size is kept beside the first, never over it")
    h(cp(tenant="default", tree_size=1, prev_tree_size=0, extra="ignored"))
    check(any(i.startswith("seal-checkpoints-2") for i in store.indices()),
          f"the default tenant's index has no tenant part: {store.indices()}")
    check(seal.doc_type_for("seal-checkpoints-2026.01.01") is None, "seal indices are not sealed themselves")


def test_checkpoint_shape_rejected():
    bad = [cp(v=2), cp(tenant="Acme"), cp(tenant=7), cp(kind="other"), cp(store="s3"),
           cp(tree_size=0), cp(tree_size=True), cp(tree_size="3"), cp(prev_tree_size=3),
           cp(prev_tree_size=-1), cp(root="A" * 64), cp(root="a" * 63), cp(key_id="0123"),
           cp(signature="xyz"), cp(signature="ab"), cp(time_ms=0), cp(time_ms=10 ** 20),
           cp(consistency_proof="a" * 64), cp(consistency_proof=["a" * 64] * 65),
           cp(consistency_proof=["g" * 64]), "nope", None]
    store = MemoryStore()
    h = ws3.SealIndexHandler(store, seal.CHECKPOINT_TOPIC)
    for m in bad:
        h(m)
    check(store.indices() == [] and h.stats["seal_invalid"] == len(bad),
          f"every malformed checkpoint is dropped and counted ({h.stats['seal_invalid']}/{len(bad)}, {store.indices()})")
    try:
        seal.checkpoint_doc(cp(root="SECRET-" + "a" * 57))
    except seal.InvalidSeal as exc:
        check("SECRET" not in str(exc), "the reason names the field, never the content")


def test_receipts_indexed():
    store = MemoryStore()
    h = ws3.SealIndexHandler(store, seal.RECEIPT_TOPIC, clock=lambda: NOW)
    h(rc())
    h(rc())
    h(rc(tree_size=9))                                                # re-receipted duplicates, later size
    stored = docs(store, "seal-receipts-")
    check(len(stored) == 2, f"two leaves, two receipts, however often they come: {len(stored)}")
    check({(d["doc_type"], d["doc_id"], d["leaf_index"], d["tree_size"]) for _i, _d, d in stored}
          == {("event", "e1", 0, 3), ("alert", "e1", 1, 3)},
          "the first receipt is kept; an event and an alert with one id stay apart")
    check(all(i.startswith("seal-receipts-acme-") and d.startswith(f"{doc['leaf_index']}-")
              for i, d, doc in stored), "tenant index, id {leaf_index}-{digest}")
    h(rc(leaves=[{"leaf_kind": "raw", "id": "ing-9", "sha256": "3" * 64, "leaf_index": 2}]))
    check(len(docs(store, "seal-receipts-")) == 3, "a raw leaf (WP-5) is accepted")
    h(rc(tenant="beta"))
    check(any(i.startswith("seal-receipts-beta-") for i in store.indices()), "one index per tenant")


def test_receipt_shape_rejected():
    good = {"leaf_kind": "doc", "doc_type": "event", "id": "e1", "sha256": "1" * 64, "leaf_index": 0}
    bad = [rc(v=0), rc(tenant="-x"), rc(tree_size=0), rc(leaves=[]), rc(leaves="x"),
           rc(leaves=[good] * 1001), rc(leaves=[good, "x"]),
           rc(leaves=[good, {**good, "leaf_kind": "other"}]),
           rc(leaves=[good, {**good, "doc_type": "incident"}]),
           rc(leaves=[good, {**good, "leaf_kind": "raw"}]),
           rc(leaves=[good, {**good, "id": ""}]), rc(leaves=[good, {**good, "id": "x" * 513}]),
           rc(leaves=[good, {**good, "sha256": "1" * 63}]),
           rc(leaves=[good, {**good, "leaf_index": 3}]), rc(leaves=[good, {**good, "leaf_index": -1}])]
    store = MemoryStore()
    h = ws3.SealIndexHandler(store, seal.RECEIPT_TOPIC)
    for m in bad:
        h(m)
    check(store.indices() == [] and h.stats["seal_invalid"] == len(bad),
          f"a malformed receipt is dropped whole, its good entries included ({h.stats['seal_invalid']}/{len(bad)})")
    check(len(seal.receipt_docs(rc(leaves=[good] * 1000), NOW)) == 1000, "1,000 entries (WS-10's chunk) pass")
    for field, value in (("sha256", "x"), ("leaf_index", "0")):
        try:
            seal.receipt_docs(rc(leaves=[{**good, field: value}]), NOW)
            check(False, f"a bad {field} is rejected")
        except seal.InvalidSeal as exc:
            check(str(exc).startswith(f"leaves[].{field} "), f"the reason gives the field path: {exc}")


def test_seal_batch_path():
    store = BulkStore()
    h = ws3.SealIndexHandler(store, seal.RECEIPT_TOPIC, clock=lambda: NOW)
    first = rc()
    ids = [d for _i, d, _doc in seal.receipt_docs(first, NOW)]
    store.fail_ids = {ids[1]}
    res = h.handle_batch([first, rc(tenant="beta"), cp()])
    check(res[0] is not None and res[1] is None and res[2] is None,
          f"one failed document leaves its message unacked; the invalid one is dropped: {res}")
    store.fail_ids = set()
    res = h.handle_batch([first, first])
    check(res == [None, None] and len(docs(store, "seal-receipts-acme-")) == 2,
          f"the redelivery stores the missing receipt, the stored one 409s (success): {res}")
    try:
        ws3.SealIndexHandler(store, "alerts")
        check(False, "a SealIndexHandler for a non-seal topic is refused")
    except ValueError:
        pass


def test_seal_bulk_requests_bounded():
    """Review S2: a receipts backlog never becomes one oversized /_bulk request:
    at most WS3_BULK_MAX documents per request, and the receipts consumer reads
    fewer messages per pass (a message can carry 1,000 documents)."""

    class CountingStore(BulkStore):
        def __init__(self):
            super().__init__()
            self.sizes: list[int] = []

        def bulk_write(self, items):
            self.sizes.append(len(items))
            return super().bulk_write(items)

    store = CountingStore()
    h = ws3.SealIndexHandler(store, seal.RECEIPT_TOPIC, clock=lambda: NOW, batch_max=500)
    check(h.batch_max == 5 and h.docs_per_request == 500,
          f"receipts: 5 messages per pass, 500 documents per request: {h.batch_max} {h.docs_per_request}")
    check(ws3.SealIndexHandler(store, seal.CHECKPOINT_TOPIC, batch_max=500).batch_max == 500,
          "checkpoints keep the normal batch size")
    big = [rc(tree_size=5000, leaves=[{"leaf_kind": "doc", "doc_type": "event", "id": f"e{m}-{k}",
                                       "sha256": "1" * 64, "leaf_index": m * 1000 + k} for k in range(1000)])
           for m in range(3)]
    res = h.handle_batch(big)
    check(res == [None] * 3 and store.sizes == [500] * 6,
          f"3,000 documents go out as six requests of 500: {res} {store.sizes}")


# --- 4. end to end with WS-10 --------------------------------------------------

SKIPPED: list[str] = []


def test_end_to_end_with_ws10():
    # WS-10 signs with PyCA `cryptography`. CI's coverage job (quality) installs
    # no service dependencies, so this one test is skipped there, visibly. The
    # gate itself cannot pass without it: every ws10-sealer suite in
    # run_all_tests.sh imports `cryptography` directly and fails when it is missing.
    try:
        import cryptography  # noqa: F401
    except ImportError:
        SKIPPED.append("end to end with WS-10 (cryptography not installed)")
        return
    ws10_dir = SERVICES / "ws10-sealer"
    sys.path.insert(0, str(ws10_dir))
    try:
        import log_store  # noqa: E402
        import service as svc  # noqa: E402
        from ed25519_signer import Ed25519Signer, TrustedKeys  # noqa: E402
        from sealer import KeyMap, Sealer  # noqa: E402
    finally:
        sys.path.remove(str(ws10_dir))

    tmp = Path(tempfile.mkdtemp(prefix="ws3-seal-e2e-"))
    signer = Ed25519Signer.generate()
    trusted = TrustedKeys([signer.public_key])
    sealer = Sealer(tmp, KeyMap(signer, trusted.verify))
    clock = [NOW]
    bus = Bus()
    sealer_svc = svc.SealerService(sealer, bus, clock=lambda: clock[0])
    store = MemoryStore()

    docs_in = [("scored.events", event(f"e2e-{i}", tenant="acme" if i % 2 else None)) for i in range(6)]
    docs_in += [("alerts", alert("e2e-a1", tenant="acme")), ("alerts", alert("e2e-a2"))]
    docs_in += [("incidents", {"incident_id": "i1", "first_seen": NOW, "member_alert_ids": ["e2e-a1"]})]
    for topic, d in docs_in:
        bus.produce(topic, key="k", payload=d)
    stats = ws3.run(bus, store)                                       # WS-3: index + seal.leaves
    counts = runner.run_once(bus, {svc.TOPIC_IN: (svc.GROUP, sealer_svc)})[svc.TOPIC_IN]
    check(counts == {"acked": 8, "failed": 0, "deadlettered": 0},
          f"WS-10 took one leaf per event/alert, none for the incident: {counts}")
    clock[0] = NOW + 61_000
    sealer_svc.tick()                                                 # cut + publish checkpoints
    stats = ws3.run(bus, store)                                       # WS-3: index checkpoints + receipts
    check(stats["seal_invalid"] == 0 and stats["seal_docs"] == 8 + 2,
          f"8 receipts and 2 checkpoints (acme, default) indexed: {stats}")

    receipts = [d for _i, _d, d in docs(store, "seal-receipts-")]
    checkpoints = [d for _i, _d, d in docs(store, "seal-checkpoints-")]

    def verify(index: str, doc_id: str) -> bool:
        """What WP-4's package builder will do, from WS-3's store and leaves.bin only."""
        doc = store.get(index, doc_id)
        _idx, _id, tenant = route_with_tenant(doc)
        doc_type = seal.doc_type_for(index)
        h = seal.sealed_sha256(doc)
        hit = [r for r in receipts if (r["tenant_id"], r["doc_type"], r["doc_id"], r["sha256"])
               == (tenant, doc_type, doc_id, h)]
        if not hit:
            return False
        leaf_index = hit[0]["leaf_index"]
        cover = [c for c in checkpoints if c["tenant_id"] == tenant and c["tree_size"] > leaf_index]
        if not cover:
            return False
        c = min(cover, key=lambda x: x["tree_size"])
        body = sealing.checkpoint_body_of(c)      # v2 (map fields) since ADR-013 Amendment 1
        if not TrustedKeys([signer.public_key]).verify(c["key_id"], body, bytes.fromhex(c["signature"])):
            return False
        raw = (log_store.tenant_dir(tmp, tenant) / log_store.LEAVES).read_bytes()
        tree = sealing.MerkleLog.from_leaf_hashes(raw[i:i + 32] for i in range(0, len(raw), 32))
        leaf = sealing.leaf_hash(sealing.doc_leaf_input(tenant, doc_type, doc_id, h))
        return sealing.verify_inclusion(leaf_index, c["tree_size"], leaf,
                                        tree.inclusion_proof(leaf_index, c["tree_size"]),
                                        bytes.fromhex(c["root_hash"]))

    sealed = [(i, d) for i in store.indices() if seal.doc_type_for(i) for d in store._indices[i]]
    check(len(sealed) == 8, f"8 sealed documents stored: {sealed}")
    check(all(verify(i, d) for i, d in sealed), "every stored event and alert verifies against a signed checkpoint")

    a_index, a_id = ws3.route(alert("e2e-a1", tenant="acme"))
    doc, version = store.get_versioned(a_index, a_id)
    store.index_cas(a_index, a_id, {**doc, "triage": {"status": "closed"}}, version)
    check(verify(a_index, a_id), "an analyst's triage does not break the match (unsealed field)")
    e_index, e_id = ws3.route(event("e2e-1", tenant="acme"))
    tampered = dict(store.get(e_index, e_id))
    tampered["class_uid"] = 9999
    store.index(e_index, e_id, tampered)                              # a change made through OpenSearch
    check(not verify(e_index, e_id), "a document changed in the store after sealing has no receipt")


def main() -> int:
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
            except Exception as exc:  # noqa: BLE001
                FAILS.append(f"{name} raised {exc!r}")
    if FAILS:
        print(f"[FAIL] ws3 sealing (ADR-013 WP-3): {len(FAILS)} failure(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    e2e = ("end to end with WS-10: every stored event and alert verifies, a tampered one does not"
           if not SKIPPED else "[SKIP] " + "; ".join(SKIPPED))
    print("[OK] ws3 sealing (ADR-013 WP-3): leaves after the write and before the ack, triage unsealed, "
          "versions sealed, checkpoints/receipts indexed create-only per tenant (forks kept), shape checks, "
          + e2e)
    return 0


if __name__ == "__main__":
    sys.exit(main())
