"""WS-3 contract test: the tenant allow-list (shared/tenant_gate.py). Memory bus and store.

Run: python services/ws3-indexer/test_tenant_allowlist_gate.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import tracemalloc
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
os.environ["BUS_BACKEND"] = "memory"

import main as ws3  # noqa: E402
import seal  # noqa: E402
from shared import sealing  # noqa: E402
from shared.bus import Bus  # noqa: E402
from shared.tenant_gate import REASON, TenantGate  # noqa: E402
from storage.memory import MemoryStore  # noqa: E402

FAILS: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


class Log:
    def __getattr__(self, level):
        return lambda message, **kw: None


class Spy(MemoryStore):
    """Records every write."""

    def __init__(self):
        super().__init__()
        self.written: list = []

    def index(self, index, doc_id, doc):
        self.written.append(index)
        return super().index(index, doc_id, doc)

    def index_if_absent(self, index, doc_id, doc):
        self.written.append(index)
        return super().index_if_absent(index, doc_id, doc)

    def index_cas(self, index, doc_id, doc, version):
        self.written.append(index)
        return super().index_cas(index, doc_id, doc, version)


class BulkSpy(Spy):
    def bulk_write(self, ops):
        for op, index, doc_id, doc, _version in ops:
            (self.index_if_absent if op == "create" else self.index)(index, doc_id, doc)
        return [{"status": 200} for _ in ops]


def event(tenant, n=1):
    siem = {"sector": "common", "source_type": "linux_ssh", "ingest_id": f"e-{tenant}-{n}"}
    if tenant is not None:
        siem["tenant"] = tenant
    return {"class_uid": 3002, "time": 1750000000000, "siem": siem}


def shapes(tenant):
    """(topic, document) for every non-seal shape the router knows."""
    return [
        ("normalized.events", event(tenant)),
        ("scored.events", event(tenant, 2)),
        # a listed top-level tenant_id must not vouch for an event of another tenant
        ("scored.events", dict(event(tenant, 3), tenant_id="acme")),
        ("alerts", {"alert_id": "a-1", "tenant_id": tenant, "time": 1750000000000}),
        ("ai.results", {"alert_id": "a-2", "tenant_id": tenant, "time": 1750000000000}),
        ("incidents", {"incident_id": "i-1", "tenant_id": tenant, "first_seen": 1750000000000}),
        ("entity.updates", {"entity_id": "n-1", "entity_type": "user", "tenant_id": tenant}),
        ("incident.graph", {"incident_id": "i-1", "nodes": [], "edges": [], "tenant_id": tenant}),
    ]


def drain(bus, topic):
    out = []
    for msg in bus.consume(topic, group="cg-test"):
        out.append(msg.payload)
        bus.ack(msg, "cg-test")
    return out


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


def build(env, store, **gate_kw):
    bus = Bus()
    gate = TenantGate("t", env, log=Log(), **gate_kw)
    handlers = ws3.build_handlers(store, leaves=seal.LeafPublisher(bus), gate=gate, bus_factory=lambda: bus)
    return bus, gate, handlers


def deliver(handlers, topic, doc):
    handler = handlers[topic][1]
    if hasattr(handler, "handle_batch"):
        assert handler.handle_batch([doc]) == [None]
    else:
        handler(doc)


def test_listed_and_unlisted():
    for store in (Spy(), BulkSpy()):
        kind = type(store).__name__
        bus, gate, handlers = build({"FENGARDE_TENANTS": "acme"}, store)
        for topic, doc in shapes("evil"):
            deliver(handlers, topic, doc)
            dead = drain(bus, topic + ".deadletter")
            check([(d["topic"], d["group"], d["reason"]) for d in dead] == [(topic, "cg-index", REASON)],
                  f"{kind} {topic}: dead-lettered")
        check(not store.written, f"{kind}: nothing stored for an unlisted tenant: {store.written}")
        check(not drain(bus, seal.LEAF_TOPIC), f"{kind}: no seal leaf for an unlisted tenant")
        check(gate.metrics()["unknown_tenant_deadlettered"] == 8, f"{kind}: counted")

        for _ in range(2):                       # redelivery
            for topic, doc in shapes("acme"):
                deliver(handlers, topic, doc)
            if _ == 0:
                first = sorted(set(store.written))
        check(sorted(set(store.written)) == first and len(first) >= 5, f"{kind}: listed tenant stored, idempotent")
        check(drain(bus, seal.LEAF_TOPIC), f"{kind}: listed tenant gets seal leaves")
        check(not any(drain(bus, t + ".deadletter") for t in ws3.TOPICS), f"{kind}: nothing dead-lettered")


def test_removed_tenant_keeps_its_proof():
    """A tenant leaves the list while the service runs: its late receipt and
    checkpoint are still stored, its new events are refused."""
    checkpoint = {"v": 1, "tenant_id": "globex", "kind": sorted(sealing.CHECKPOINT_KINDS)[0],
                  "store": sorted(sealing.CHECKPOINT_STORES)[0], "tree_size": 1, "prev_tree_size": 0,
                  "root_hash": "a" * 64, "time_ms": 1750000000000, "key_id": "b" * 16, "signature": "c" * 128,
                  "consistency_proof": []}
    receipt = {"v": 1, "tenant_id": "globex", "tree_size": 1, "leaves": [
        {"leaf_kind": "doc", "doc_type": "event", "id": "e-globex-1", "sha256": "d" * 64, "leaf_index": 0}]}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "tenants.txt"
        path.write_text("acme\nglobex\n", encoding="utf-8")
        for store in (Spy(), BulkSpy()):
            kind = type(store).__name__
            path.write_text("acme\nglobex\n", encoding="utf-8")
            clock = Clock()
            bus, gate, handlers = build({"FENGARDE_TENANTS_FILE": str(path)}, store, clock=clock)
            path.write_text("acme\n", encoding="utf-8")
            clock.now = 6
            deliver(handlers, "scored.events", event("globex"))
            check(not store.written and len(drain(bus, "scored.events.deadletter")) == 1,
                  f"{kind}: a removed tenant's new event is refused")
            deliver(handlers, seal.CHECKPOINT_TOPIC, checkpoint)
            deliver(handlers, seal.RECEIPT_TOPIC, receipt)
            check(sorted(i.rsplit("-", 1)[0] for i in store.written)
                  == ["seal-checkpoints-globex", "seal-receipts-globex"],
                  f"{kind}: its late checkpoint and receipt are stored: {store.written}")
            check(not any(drain(bus, t + ".deadletter") for t in seal.SEAL_TOPICS) and gate.deadlettered == 1,
                  f"{kind}: nothing sealed is dead-lettered")


def test_mixed_batch_and_batch_path():
    store = BulkSpy()
    bus, _gate, handlers = build({"FENGARDE_TENANTS": "acme"}, store)
    batch = [event("evil"), event("acme"), event(None, 5), event("Acme", 6)]
    check(handlers["scored.events"][1].handle_batch(batch) == [None] * 4, "every message of a mixed batch is acked")
    check(len(store.written) == 1 and len(drain(bus, "scored.events.deadletter")) == 3,
          f"only the listed one is stored: {store.written}")

    class Failing:
        """An inner handler that fails the second message it is given, or all."""
        batch_max, boom, seen = 10, False, []

        def __call__(self, payload):
            pass

        def handle_batch(self, payloads):
            self.seen = [p["siem"]["ingest_id"] for p in payloads]
            if self.boom:
                raise OSError("store down")
            return [None, OSError("second")][:len(payloads)]

    inner = Failing()
    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme"}, log=Log())
    wrapped = ws3._gated(inner, gate, lambda: bus, "scored.events", "cg-index")
    mixed = [event("evil", 1), event("acme", 2), event("evil", 3), event("acme", 4)]
    got = wrapped.handle_batch(mixed)
    check(inner.seen == ["e-acme-2", "e-acme-4"] and [type(r).__name__ for r in got]
          == ["NoneType", "NoneType", "NoneType", "OSError"], f"each result stays at its message's position: {got}")
    drain(bus, "scored.events.deadletter")
    inner.boom = True
    got = wrapped.handle_batch(mixed)
    check([type(r).__name__ for r in got] == ["NoneType", "OSError", "NoneType", "OSError"],
          f"a batch that raises leaves only the listed messages unacked: {got}")

    class Down:
        def produce(self, *a, **kw):
            raise OSError("bus down")

        def depth(self, topic):
            return 0

    inner.boom = False
    got = ws3._gated(inner, gate, Down, "scored.events", "cg-index").handle_batch(mixed[:2])
    check([type(r).__name__ for r in got] == ["OSError", "NoneType"],
          f"a failed dead-letter write is not acked: {got}")

    store = MemoryStore()
    bus = Bus()
    for tenant in ("acme", "evil"):
        bus.produce("scored.events", key=tenant, payload=event(tenant))
    stats = ws3.run(bus, store, leaves=False, gate=TenantGate("t", {"FENGARDE_TENANTS": "acme"}, log=Log()))
    check(stats["indexed"] == 1, f"run(): only the listed tenant is indexed: {stats}")


def test_real_ai_results_pass():
    """The shape WS-5's own worker produces: no tenant field, no alert_id."""
    import importlib.util

    ws5_dir = HERE.parent / "ws5-ai"
    sys.path.append(str(ws5_dir))
    spec = importlib.util.spec_from_file_location("ws5_main_for_ws3", ws5_dir / "main.py")
    ws5 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ws5)
    worker = ws5.AiWorker()
    results = [worker.handle({"event": event("acme", n), "tier": tier, "event_id": f"e-{n}", "reason": []})
               for n, tier in enumerate(("llm", "classifier"))]
    check(all("tenant_id" not in r and "siem" not in r and "alert_id" not in r for r in results),
          "ai.results carries no tenant field")
    for store in (Spy(), BulkSpy()):
        bus, gate, handlers = build({"FENGARDE_TENANTS": "acme"}, store)
        for result in results:
            deliver(handlers, "ai.results", result)
        for result in results:
            bus.produce("ai.results", key="k", payload=result)
        ws3.run(bus, store, leaves=False, gate=gate)
        check(gate.deadlettered == 0 and not drain(bus, "ai.results.deadletter"),
              f"real ai.results are not refused: {gate.deadlettered}")
        deliver(handlers, "ai.results", dict(results[0], tenant_id="evil"))
        check(gate.deadlettered == 1, "an ai.results with a tenant field is judged")


def test_seal_topics_are_not_gated():
    """On the wiring itself: a list without `default`, a seal message for a tenant
    that was never listed, stored through the handler build_handlers returns."""
    for store in (Spy(), BulkSpy()):
        _bus, _gate, handlers = build({"FENGARDE_TENANTS": "acme"}, store)
        for topic in seal.SEAL_TOPICS:
            check(not isinstance(handlers[topic][1], ws3.TenantGatedHandler), f"{topic} is not behind the gate")
        for topic in ws3.TOPICS:
            check(isinstance(handlers[topic][1], ws3.TenantGatedHandler), f"{topic} is behind the gate")


def test_unusable_list_refuses_start():
    import shared.runner

    served: list = []
    with mock.patch.dict(os.environ, {"FENGARDE_TENANTS": "NOT VALID"}), \
            mock.patch.object(shared.runner, "serve", lambda *a, **kw: served.append(1)):
        try:
            ws3.main()
            code = None
        except SystemExit as exc:
            code = exc.code
    check(code == 2 and not served, f"an unusable list refuses the start: {code}")


def test_no_list():
    store = Spy()
    bus, gate, handlers = build({}, store)
    for topic, doc in shapes("evil"):
        deliver(handlers, topic, doc)
    check(store.written and not any(drain(bus, t + ".deadletter") for t in ws3.TOPICS),
          "no list configured: indexed as before")
    check(gate.metrics()["tenant_allow_list_enforced"] == 0, "the metric says enforcement is off")


def test_flood():
    class Sink:
        def produce(self, topic, key, payload):
            pass

        def depth(self, topic):
            return 0

    store = Spy()
    gate = TenantGate("t", {"FENGARDE_TENANTS": "acme", "FENGARDE_TENANT_DEADLETTER_MAX": "100000"}, log=Log())
    handler = ws3.build_handlers(store, gate=gate, bus_factory=Sink)["scored.events"][1]
    handler(event("warmup"))
    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    for i in range(20_000):
        handler(event(f"made-up-{i}"))
    grown = tracemalloc.get_traced_memory()[0] - before
    tracemalloc.stop()
    check(gate.deadlettered == 20_001 and not store.written, "20,000 made-up ids: no index")
    check(grown < 256 * 1024, f"memory stays bounded: {grown} bytes")


def test_daemon_wiring():
    """main()'s own handlers (indexer and webhooks) and metrics, with serve() captured."""
    import shared.runner
    import triage_api
    import webhooks

    bus, serves, sent, reaper = Bus(), [], [], {}
    with mock.patch.dict(os.environ, {"FENGARDE_TENANTS": "acme,default"}), \
            mock.patch.object(shared.runner, "serve", lambda h, **kw: serves.append((h, kw))), \
            mock.patch.object(shared.runner, "start_stream_reaper", lambda *a, **kw: reaper.update(kw)), \
            mock.patch.object(triage_api, "serve", lambda *a, **kw: None), \
            mock.patch.object(webhooks, "load_webhook_configs", lambda: [object()]), \
            mock.patch.object(webhooks, "dispatch_alert", lambda configs, p: sent.append(p["tenant_id"])), \
            mock.patch("shared.bus.Bus", lambda: bus), \
            mock.patch.object(ws3.seal, "leaves_enabled", lambda: False), \
            mock.patch.object(ws3, "make_store", BulkSpy):
        import threading
        with mock.patch.object(threading.Thread, "start", lambda self: self.run()):
            ws3.main()
        webhook = next(h for h, kw in serves if kw.get("service_name") == "ws3-webhooks")["alerts"][1]
        for tenant in ("evil", "acme"):
            webhook({"alert_id": f"a-{tenant}", "tenant_id": tenant})
        webhook({"tenant_id": "evil"})           # no alert_id: not alert-shaped for the router
    check(sent == ["acme"], f"no webhook for an unlisted tenant: {sent}")
    handlers, kwargs = next((h, kw) for h, kw in serves if kw.get("service_name") == "ws3-indexer")
    read_with = {topic: [group] for topic, (group, _h) in handlers.items()}
    read_with["alerts"].append("cg-webhook")
    check(reaper.get("own_groups") == read_with,
          f"the stream reaper registers every group WS-3 reads with before it trims: {reaper.get('own_groups')}")
    handlers["alerts"][1].handle_batch([{"alert_id": "a-x", "tenant_id": "evil"}])
    metrics = kwargs["metrics_provider"]()
    check("alerts" in metrics["bulk"] and "scored.events" in metrics["bulk"],
          f"the bulk counters of the handlers behind the gate are still reported: {list(metrics['bulk'])}")
    check(metrics.get("unknown_tenant_deadlettered") == 3 and metrics.get("tenant_allow_list_enforced") == 1,
          f"counted in the metrics: {metrics}")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    if FAILS:
        sys.exit(f"[FAIL] ws3 tenant allow-list: {len(FAILS)} check(s)")
    print("[OK] ws3 tenant allow-list: unlisted tenants dead-lettered unstored on every topic, off without a list, "
          "20,000 made-up ids bounded")
