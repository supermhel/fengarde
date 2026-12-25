"""WS-3: the `incident.members` records are stored once each and never touch an incident.

WS-8's real handler writes them to the memory bus, WS-3's real wiring stores them. Checked on
the per-document and the bulk path: live list + stored records = every alert, a full replay
adds nothing, two tenants with the same alert id, a tenant that is not on the list, messages
of another shape, and records that were sent before this WS-3 knew the topic. An attack that
returns after its track expired is stored beside the old incident (roadmap E35).

Run: python services/ws3-indexer/test_incident_members.py
"""
from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import main as ws3  # noqa: E402
from router import route, template_for  # noqa: E402
from shared.bus import Bus  # noqa: E402
from shared.runner import run_once  # noqa: E402
from test_seal import BulkStore  # noqa: E402
from test_tenant_allowlist_gate import Spy, build, deliver, drain  # noqa: E402

FAILS: list[str] = []
T0 = 1_750_000_000_000
CAP, N = 20, 100
TOPIC = "incident.members"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _ws8_handler(bus, now=None):
    """WS-8's production handler with a small cap, loaded beside WS-3 (both have a main.py)."""
    ws8_dir = HERE.parent / "ws8-correlation"
    if str(ws8_dir) not in sys.path:
        sys.path.append(str(ws8_dir))
    spec = importlib.util.spec_from_file_location("ws8_main_for_ws3", ws8_dir / "main.py")
    ws8 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ws8)
    return ws8.make_handler(bus, ws8.Correlator(member_cap=CAP, now_fn=now or (lambda: T0 / 1000 + 3600)))


def _alerts(tenant="acme"):
    return [{"alert_id": f"a-{i:03d}", "tenant_id": tenant, "time": T0 + i * 1000, "rule_id": "r", "score": 5,
             "mitre": {"tactic": "TA0043" if i == 0 else "TA0006"}, "actor": {"user": {"name": "mallory"}}}
            for i in range(N)]


def _stored(store, family):
    """{index: {doc_id: doc}} of one index family."""
    return {i: copy.deepcopy(docs) for i, docs in store._indices.items() if template_for(i) == family and docs}


def _record(**kw):
    return {"v": 1, "incident_id": "acme:actor:mallory:20254", "tenant_id": "acme", "alert_id": "a-000",
            "alert_time": T0, "incident_day": 1_749_945_600_000, **kw}


INCIDENT = {"incident_id": "acme:actor:mallory:20254", "tenant_id": "acme", "first_seen": T0, "last_seen": T0,
            "member_alert_ids": ["a-1"], "member_count": 1, "tactics": ["TA0006"]}


def test_every_alert_is_found_again_and_a_replay_adds_nothing():
    for store, batch_path in ((Spy(), False), (BulkStore(), False), (Spy(), True)):
        who = f"{type(store).__name__}{', run()' if batch_path else ''}"
        bus = Bus()
        correlate = _ws8_handler(bus)
        handlers = ws3.build_handlers(store)

        def index(bus=bus, store=store, handlers=handlers, batch_path=batch_path, who=who):
            if batch_path:
                ws3.run(bus, store, leaves=False)
                return
            for topic in ("incidents", "incident.graph", TOPIC):
                group, handler = handlers[topic]
                if hasattr(handler, "handle_batch"):
                    results = handler.handle_batch([m.payload for m in bus.consume(topic, group=group)])
                    check(not any(results), f"{who}: {topic} not stored: {[r for r in results if r][:2]}")
                else:
                    counts = run_once(bus, {topic: (group, handler)})[topic]
                    check(not counts["failed"] and not counts["deadlettered"], f"{who}: {topic} {counts}")

        for al in _alerts():
            correlate(al)
        index()
        members = _stored(store, "incident-members")
        check(list(members) == ["incident-members-acme-2025.06.15"], f"{who}: indices {list(members)}")
        docs = [d for ds in members.values() for d in ds.values()]
        [incident] = [d for ds in _stored(store, "incidents").values() for d in ds.values()]
        ids = [d["alert_id"] for d in docs]
        check(len(ids) == len(set(ids)) == N - CAP, f"{who}: {len(ids)} records for {N - CAP} alerts that left")
        check(set(ids) | set(incident["member_alert_ids"]) == {a["alert_id"] for a in _alerts()},
              f"{who}: list and records are not every alert")
        check({d["incident_id"] for d in docs} == {incident["incident_id"]}, f"{who}: records of another incident")
        check(incident["members_left"] is True and incident["members_recorded"] is True, f"{who}: {incident}")

        drain(bus, TOPIC)
        for al in _alerts():                          # everything is delivered again
            correlate(al)
        check(drain(bus, TOPIC), f"{who}: the replay sent nothing, the test lost its subject")
        index()
        check(_stored(store, "incident-members") == members, f"{who}: the replay changed the records")
        check([d for ds in _stored(store, "incidents").values() for d in ds.values()] == [incident],
              f"{who}: the replay changed the incident")


def test_an_attack_that_returns_leaves_the_old_incident_alone():
    """A log of one day, uploaded in two parts more than a horizon apart: the old incident, its graph, its report and
    its records stay as they are, and the new incident is stored beside them."""
    for store in (Spy(), BulkStore()):
        who = type(store).__name__
        bus, now = Bus(), [T0 / 1000 + 3600]
        correlate = _ws8_handler(bus, lambda now=now: now[0])
        handlers = ws3.build_handlers(store)

        def upload(alerts, correlate=correlate, bus=bus, handlers=handlers):
            for al in alerts:
                correlate(al)
            for topic in ("incidents", "incident.graph", TOPIC):
                for payload in drain(bus, topic):
                    deliver(handlers, topic, payload)

        upload(_alerts())
        [old_id] = [i for docs in _stored(store, "incidents").values() for i in docs]
        store.index("reports", f"{old_id}:incident-report", {"report_id": f"{old_id}:incident-report", "body": "x"})
        old = copy.deepcopy(store._indices)
        now[0] += 86_400 + 1800
        for _ in range(256):                             # memory backend: expired tracks go with a sweep
            correlate({"alert_id": "x", "tenant_id": "acme", "time": T0, "mitre": {}, "actor": {"user": {"name": "z"}}})
        upload([dict(a, alert_id="again-" + a["alert_id"]) for a in _alerts()])
        for index, docs in old.items():
            for doc_id, doc in docs.items():
                check(store._indices[index].get(doc_id) == doc, f"{who}: {index} {doc_id} was changed or is gone")
        for family, size in (("incidents", 2), ("incident-graphs", 2), ("incident-members", 2 * (N - CAP))):
            docs = [d for ds in _stored(store, family).values() for d in ds.values()]
            check(len(docs) == size, f"{who}: {len(docs)} {family}, expected {size}")
            check(len({d["incident_id"] for d in docs}) == 2, f"{who}: {family} of one incident only")


def test_a_stored_record_is_never_replaced():
    for store in (Spy(), BulkStore()):
        handlers = ws3.build_handlers(store)
        deliver(handlers, TOPIC, _record())
        deliver(handlers, TOPIC, _record(alert_time=T0 + 5))
        [doc] = [d for ds in _stored(store, "incident-members").values() for d in ds.values()]
        check(doc["alert_time"] == T0, f"{type(store).__name__}: a second delivery replaced the record: {doc}")


def test_a_record_never_replaces_an_incident():
    """Whatever arrives on the new topic, the incident document stays; and a record that lands on
    another topic does not reach it either."""
    broken = [_record(incident_day=None), _record(incident_day=True), _record(incident_day=-1), _record(alert_id=""),
              _record(alert_id=None), _record(incident_day="2025"), _record(incident_day=10 ** 18),
              {k: v for k, v in _record().items() if k != "alert_id"},
              dict(INCIDENT, member_alert_ids=[]), dict(INCIDENT, nodes=[]), dict(_record(), nodes=[]),
              _record(tenant_id="Not Valid"), {}, "text", None]
    for store in (Spy(), BulkStore()):
        who = type(store).__name__
        handlers = ws3.build_handlers(store)
        deliver(handlers, "incidents", INCIDENT)
        before = _stored(store, "incidents")
        for topic in (TOPIC, "incidents", "alerts"):
            deliver(handlers, topic, _record())
        check(_stored(store, "incidents") == before, f"{who}: a record replaced the incident")
        check(sum(len(d) for d in _stored(store, "incident-members").values()) == 1, f"{who}: stored under one id")
        everything = copy.deepcopy(store._indices)
        handler = handlers[TOPIC][1]
        for payload in broken:
            if hasattr(handler, "handle_batch"):
                bad, good = handler.handle_batch([payload, _record()])
                check(isinstance(bad, ValueError) and good is None, f"{who}: {payload!r} -> {bad!r}, {good!r}")
            else:
                try:
                    handler(payload)
                    check(False, f"{who}: {payload!r} was accepted")
                except ValueError:
                    pass
        check(store._indices == everything, f"{who}: a malformed message changed the store")

    bus, store = Bus(), Spy()
    bus.produce(TOPIC, key="k", payload=broken[7])
    handlers = ws3.build_handlers(store)
    group, handler = handlers[TOPIC]
    run_once(bus, {TOPIC: (group, handler)}, max_redeliveries=0)
    check(len(drain(bus, TOPIC + ".deadletter")) == 1, "a malformed message must end in the dead letters, not vanish")
    store.index("incidents-acme-2025.06.15", INCIDENT["incident_id"], INCIDENT)
    bus.produce(TOPIC, key="k", payload=broken[7])
    stats = ws3.run(bus, store, leaves=False)
    check(stats["unroutable"] == 1 and _stored(store, "incidents") ==
          {"incidents-acme-2025.06.15": {INCIDENT["incident_id"]: INCIDENT}}, f"run(): {stats}")


def test_two_tenants_with_the_same_ids():
    same = _record(incident_id="i-1")
    for store in (Spy(), BulkStore()):
        handlers = ws3.build_handlers(store)
        for tenant in ("acme", "globex", "default"):
            deliver(handlers, TOPIC, dict(same, tenant_id=tenant))
        got = _stored(store, "incident-members")
        check(sorted(got) == ["incident-members-2025.06.15", "incident-members-acme-2025.06.15",
                              "incident-members-globex-2025.06.15"], f"{type(store).__name__}: {sorted(got)}")
        check(len({i for docs in got.values() for i in docs}) == 3, "the document id must differ per tenant")
    a, b = route(_record(incident_id="x", alert_id="y:z"))[1], route(_record(incident_id="x:y", alert_id="z"))[1]
    check(a != b, "ids that join to the same text must not share a document")


def test_tenant_not_on_the_list():
    for store in (Spy(), BulkStore()):
        bus, _gate, handlers = build({"FENGARDE_TENANTS": "acme"}, store)
        deliver(handlers, TOPIC, _record(tenant_id="evil"))
        check(not store._indices, f"{type(store).__name__}: stored a record of an unlisted tenant")
        [dead] = drain(bus, TOPIC + ".deadletter")
        check(dead["topic"] == TOPIC, f"{dead}")
        deliver(handlers, TOPIC, _record())
        check(len(_stored(store, "incident-members")) == 1, "the listed tenant is stored")


def test_records_sent_before_ws3_knew_the_topic():
    """A new WS-8 beside an old WS-3: the records wait on the bus, whatever the clean-up does,
    and the new WS-3 reads them from the first one on. Once read they may go."""
    check(TOPIC in ws3._ALL_BUS_TOPICS, "nobody cleans the topic up: it would grow without end")
    bus, store = Bus(), Spy()
    correlate = _ws8_handler(bus)
    for al in _alerts():
        correlate(al)
    for _ in range(3):
        check(bus.trim_acked(TOPIC) == 0, "records were deleted before anyone read them")
    handlers = {TOPIC: ws3.build_handlers(store)[TOPIC]}
    check(handlers[TOPIC][0] == "cg-index", "the one reader group of the topic")
    counts = run_once(bus, handlers)[TOPIC]
    check(counts == {"acked": N - CAP, "failed": 0, "deadlettered": 0}, f"{counts}")
    check(sum(len(d) for d in _stored(store, "incident-members").values()) == N - CAP, "records are missing")
    check(bus.trim_acked(TOPIC) == N - CAP, "read records must leave the bus")


def main():
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    if FAILS:
        print(f"[FAIL] ws3 incident members: {len(FAILS)} problem(s)")
        for f in FAILS[:25]:
            print("   -", f)
        sys.exit(1)
    print("[OK] ws3 incident members (list + records = every alert, stored once, never over an incident, "
          "per tenant, kept on the bus until read) PASS")


if __name__ == "__main__":
    main()
