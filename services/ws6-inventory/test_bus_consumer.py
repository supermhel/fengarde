"""M7 Track Y follow-up: WS-6's assets.updates -> raw.events bus consumer.

Zero-infra (BUS_BACKEND=memory), proves the full loop this branch exists for:
an assets.updates observation reaches InventoryStore, and a genuinely new
device is republished onto raw.events in the exact shape
services/ws2-normalization/parsers/inventory_diff.py consumes -- round-tripped
through that real parser here, not asserted by resemblance.

Run with:
    python services/ws6-inventory/test_bus_consumer.py
"""
from __future__ import annotations

import importlib.util
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
sys.path.insert(0, str(SERVICES / "ws2-normalization"))
os.environ["BUS_BACKEND"] = "memory"
os.environ["INVENTORY_BASELINE_SECONDS"] = "0"

from shared.bus import Bus, _MemoryBus  # noqa: E402
from shared.ocsf import validate  # noqa: E402
from store import InventoryStore  # noqa: E402
from bus_consumer import make_handler  # noqa: E402
from parsers.inventory_diff import InventoryDiffParser  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class _FlakyBus(_MemoryBus):
    """Gap-hunt #1: a Bus whose first produce() raises (simulated transient
    producer failure), succeeding thereafter -- lets the test prove a failing
    produce can no longer silently swallow the new-device alert."""

    def __init__(self):
        super().__init__()
        self.produce_attempts = 0

    def produce(self, topic, key, payload):
        self.produce_attempts += 1
        if self.produce_attempts == 1:
            raise RuntimeError("simulated transient produce failure")
        return super().produce(topic, key, payload)


def run_produce_failure_alert_not_lost():
    """Gap-hunt #1 (CRITICAL): before the fix, upsert committed the asset row
    FIRST, then produced; a transient produce() failure left the device on
    file, the redelivery saw is_new_device=False and ACKed cleanly, and the
    one new-device alert was permanently lost (0 messages ever published).

    Now the produce happens BEFORE the commit: a failure rolls the upsert
    back (device stays unknown), so the redelivery announces it -- the alert
    MUST eventually be published exactly once."""
    store = InventoryStore(":memory:")
    bus = _FlakyBus()
    handler = make_handler(store, bus)
    obs = {"mac": "AA:BB:CC:DE:07:01", "ip": "10.20.0.77",
           "hostname": "plc-gap7", "seen_at": "2026-08-10T09:00:00+00:00",
           "tenant_id": "acme"}

    raised = False
    try:
        handler(obs)  # first delivery: produce raises
    except RuntimeError:
        raised = True
    check(raised, "a transient produce failure must propagate (message stays unacked)")
    check(store.get("AA:BB:CC:DE:07:01", tenant_id="acme") is None,
          "a failed produce must NOT leave the device on file (row rolled back)")
    check(len(list(bus.consume("raw.events", group="cg-test"))) == 0,
          "a failed produce publishes nothing")

    # Redelivery of the SAME observation: the row was rolled back, so the
    # device is still unknown -> announce runs again -> the alert is published.
    handler(obs)
    out = list(bus.consume("raw.events", group="cg-test"))
    check(len(out) == 1,
          f"redelivery after a produce failure must publish exactly the one "
          f"lost alert, got {len(out)}")
    check(out[0].key == "AA:BB:CC:DE:07:01", "published partition key is the device mac")
    check(store.get("AA:BB:CC:DE:07:01", tenant_id="acme") is not None,
          "after a successful publish the device is on file")

    # A genuine repeat sighting still does NOT republish (the "known device" path
    # must be preserved even after a produce failure was recovered).
    handler({"mac": "AA:BB:CC:DE:07:01", "ip": "10.20.0.78",
             "seen_at": "2026-08-10T09:05:00+00:00", "tenant_id": "acme"})
    check(len(list(bus.consume("raw.events", group="cg-test"))) == 0,
          "a genuine repeat sighting after the alert is not republished")


def run_one_observation_keeps_one_ingest_id():
    """HA recovery test (2026-12-24): without an ingest_id in the notification, ws2 made up a new one for each
    delivery. A delivery that could not be acknowledged before a Redis failover became a second event, and so a
    second alert, for one new device."""
    obs = {"mac": "AA:BB:CC:DE:08:01", "ip": "10.20.0.80", "hostname": "plc-80", "device_type": "plc",
           "sector": "ot", "seen_at": "2026-08-10T09:00:00+00:00", "tenant_id": "acme"}

    def announce(observation: dict) -> dict:
        bus = _MemoryBus()
        make_handler(InventoryStore(":memory:"), bus)(observation)
        return list(bus.consume("raw.events", group="cg-test"))[0].payload

    sent = announce(obs)
    ids = {InventoryDiffParser().parse(sent)["siem"]["ingest_id"] for _ in range(2)}
    check(ids == {sent["meta"].get("ingest_id")},
          f"two deliveries of one notification must give one event id, got {ids}")
    check(announce(obs)["meta"]["ingest_id"] == sent["meta"]["ingest_id"],
          "the same observation announced again (its write was rolled back) keeps its id")
    for change in ({"mac": "AA:BB:CC:DE:08:02"}, {"tenant_id": "other"}, {"seen_at": "2026-09-10T09:00:00+00:00"}):
        check(announce({**obs, **change})["meta"]["ingest_id"] != sent["meta"]["ingest_id"],
              f"another device, tenant or sighting is another event: {change}")


def run_a_sighting_without_a_time_is_announced():
    """An assets.updates producer may send no seen_at. The device is stored at once and never announced again, so its
    one notification must pass the real WS-2, which refuses a record without a time."""
    spec = importlib.util.spec_from_file_location("ws2_main", HERE.parent / "ws2-normalization" / "main.py")
    ws2 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ws2)
    for i, seen in enumerate(({}, *({"seen_at": v} for v in (None, "", 0, True, "0001-01-01T00:00:00Z")))):
        bus = _MemoryBus()
        make_handler(InventoryStore(":memory:"), bus)(
            {"mac": f"AA:BB:CC:DE:09:0{i}", "ip": "10.20.0.90", "device_type": "plc", "sector": "ot",
             "tenant_id": "acme", **seen})
        event, errors = ws2.normalize_one(list(bus.consume("raw.events", group="cg-test"))[0].payload)
        check(event is not None and not errors, f"{seen}: ws2 refused the notification: {errors}")
        check(event is not None and abs(event["time"] / 1000 - time.time()) < 60, f"{seen}: not dated by its receipt")


def run() -> None:
    store = InventoryStore(":memory:")
    bus = Bus()
    handler = make_handler(store, bus)

    # A genuinely new device publishes a notification.
    handler({"mac": "AA:BB:CC:10:10:10", "ip": "10.20.0.9",
              "hostname": "plc-9", "device_type": "plc", "sector": "ot",
              "seen_at": "2026-08-05T10:00:00+00:00", "tenant_id": "acme"})
    out = list(bus.consume("raw.events", group="cg-test"))
    check(len(out) == 1, f"exactly one raw.events message published, got {len(out)}")
    msg = out[0]
    check(msg.key == "AA:BB:CC:10:10:10", "partition key is the device mac")
    check(msg.payload["source_type"] == "inventory_diff",
          "published envelope routes to the inventory_diff parser")
    check(msg.payload["meta"].get("tenant_id") == "acme",
          "tenant_id from the observation is propagated into meta")
    received = msg.payload["meta"].get("received_at")
    check(isinstance(received, int) and abs(received - time.time()) < 60,
          f"meta carries the receipt time in epoch seconds, got {received!r}")

    # The published envelope round-trips through the REAL parser into a
    # valid OCSF event -- not just shape-checked by hand here.
    event = InventoryDiffParser().parse(msg.payload)
    check(event is not None, "the published envelope parses")
    check(validate(event) == [], f"parsed event is valid OCSF: {validate(event)}")
    check(event["src_endpoint"]["mac"] == "AA:BB:CC:10:10:10",
          "parsed event carries the same mac")
    check(event["severity_id"] == 4, "OT sector raises severity as the parser defines")

    # The SAME device seen again does not republish.
    handler({"mac": "AA:BB:CC:10:10:10", "ip": "10.20.0.9",
              "seen_at": "2026-08-05T10:05:00+00:00", "tenant_id": "acme"})
    check(len(list(bus.consume("raw.events", group="cg-test"))) == 0,
          "a repeat sighting of a known device does not republish")

    # A non-OT observation (no sector/device_type) still republishes as new,
    # but is NOT fabricated as an OT device -- severity stays non-High.
    handler({"mac": "AA:BB:CC:20:20:20", "ip": "10.20.0.11",
              "seen_at": "2026-08-05T10:00:00+00:00"})
    out2 = list(bus.consume("raw.events", group="cg-test"))
    check(len(out2) == 1, "a plain (non-OT) new device still republishes")
    event2 = InventoryDiffParser().parse(out2[0].payload)
    check(event2 is not None and validate(event2) == [], "plain observation still parses to valid OCSF")
    check(event2["severity_id"] != 4,
          "sector is never fabricated as ot -- severity is not escalated for an unlabeled device")
    # InventoryStore resolves an absent tenant_id to the real "default" tenant
    # (its own tenant model, not a null/empty value -- see store.py's
    # _validated_tenant), so stamping THAT resolved value here is consistent
    # with what was actually stored, not a fabrication of upstream context.
    check(out2[0].payload["meta"].get("tenant_id") == "default",
          "an observation with no explicit tenant is stamped with the store's resolved default")

    # Cold start inside a baseline window: no publish at all.
    os.environ["INVENTORY_BASELINE_SECONDS"] = "3600"
    store2 = InventoryStore(":memory:")
    bus2 = Bus()
    handler2 = make_handler(store2, bus2)
    for i in range(3):
        handler2({"mac": f"AA:BB:CC:30:30:{i:02X}", "ip": "10.20.0.50",
                   "seen_at": "2026-08-05T10:00:00+00:00"})
    check(len(list(bus2.consume("raw.events", group="cg-test"))) == 0,
          "cold start inside the baseline window publishes nothing")
    os.environ["INVENTORY_BASELINE_SECONDS"] = "0"

    # Missing mac: dropped, not published, no exception.
    store3 = InventoryStore(":memory:")
    bus3 = Bus()
    handler3 = make_handler(store3, bus3)
    handler3({"ip": "10.20.0.99"})
    check(len(list(bus3.consume("raw.events", group="cg-test"))) == 0,
          "an observation with no mac is dropped, not published")

    # Gap-hunt #1: a produce failure must not permanently lose the new-device alert.
    run_produce_failure_alert_not_lost()

    run_dash_and_lower_case_mac_announced()

    run_one_observation_keeps_one_ingest_id()
    run_a_sighting_without_a_time_is_announced()


def run_dash_and_lower_case_mac_announced():
    """2026-12-16 (#338 review M2): ws6 accepts a dash-separated MAC, but the
    inventory_diff parser takes colons only. The notification used to carry
    the spelling that arrived, so a dash MAC was dropped by the parser after
    the device was already on file: its one new-device alert was lost. It now
    goes out in the store's canonical form, as the partition key too."""
    store = InventoryStore(":memory:")
    bus = Bus()
    handler = make_handler(store, bus)
    for raw, canon in (("aa-bb-cc-40-40-0a", "AA:BB:CC:40:40:0A"), ("aa:bb:cc:40:40:0b", "AA:BB:CC:40:40:0B")):
        handler({"mac": raw, "ip": "10.20.0.60", "seen_at": "2026-08-05T10:00:00+00:00"})
        out = list(bus.consume("raw.events", group="cg-test"))
        check(len(out) == 1, f"{raw}: one notification published, got {len(out)}")
        if len(out) != 1:
            continue
        check(out[0].key == canon, f"{raw}: partition key is the canonical mac, got {out[0].key!r}")
        check(out[0].payload["raw"]["mac"] == canon, f"{raw}: notification mac is canonical")
        event = InventoryDiffParser().parse(out[0].payload)
        check(event is not None and event["src_endpoint"]["mac"] == canon,
              f"{raw}: the real parser accepts the notification (dash MACs used to be dropped here)")
        check(store.get(canon) is not None, f"{raw}: the device is stored under the same canonical key")


def main() -> None:
    run()
    if FAILS:
        print(f"[FAIL] ws6 bus_consumer: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] ws6 bus_consumer (assets.updates -> raw.events, real parser round-trip, "
          "produce-failure alert recovery)")


if __name__ == "__main__":
    main()
