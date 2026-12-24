"""Docker-free test of the HA recovery verdict (tools/ha_recovery_live.py) and its traffic (tools/ha_recovery_probe.py).

A clean synthetic round must pass; the same round with one defect planted must fail, for every kind of loss and
doubling the live test claims to see. The traffic check runs the probe's two message shapes through the real WS-2,
WS-4 and WS-8 code on the memory bus: if a rule change stopped them from alerting, the live test would report losses
that are not there.
"""
from __future__ import annotations

import copy
import importlib.util
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "services")]

import ha_recovery_live as live  # noqa: E402
import ha_recovery_probe as probe  # noqa: E402

TAG, SLOT, N = "har1", 7, 25
RECOVERED = 1000.0


def clean_run() -> dict:
    ids = [(i, k) for i in range(N) for k in "ab"]
    alert = {(i, k): f"{probe.ROOT_RULE if k == 'a' else probe.MAILBOX_RULE}:default:{TAG}-{i}-{k}" for i, k in ids}
    ips = [probe.source_ip(SLOT, i) for i in range(N)]
    macs = [probe.device_mac(SLOT, i) for i in range(N)]
    counted = {f"{i}-{k}": 1 for i, k in ids}
    incident = {ip: {f"default:ip:{ip}:1": 2} for ip in ips}
    device_alerts = {m: [f"{probe.DEVICE_RULE}:default:{m}"] for m in macs}
    after = [int((RECOVERED + 1) * 1000)]
    return {
        "scenario": "restart-node-down", "tag": TAG, "slot": SLOT, "marks": {"kill": 980.0, "stop": 990.0},
        "ledger": {"units": [{"i": i, "ip": ips[i], "acked_at": [985.0, 985.1]} for i in range(N)],
                   "sightings": [{"i": i, "second": s, "mac": macs[i], "acked_at": [985.0]}
                                 for i in range(N) for s in (False, True)],
                   "sender_failures": []},
        "seen": {"topics": {t: dict(counted) for t in probe.COUNTED}, "alerts": {a: 1 for a in alert.values()},
                 "device_alerts": device_alerts, "announcements": {m: 1 for m in macs},
                 "sightings_on_bus": {f"{m}|{ip}": 1 for i, m in enumerate(macs) for ip in probe.device_ips(i)},
                 "incidents": incident, "entities": {ip: 1 for ip in ips}, "syslog": [0, 1],
                 "timeline": {o: list(after) for o in live.OUTPUT_OF.values()}, "deadletters": {},
                 "direct_lost": [], "drained": True, "drain_s": 5.0, "backlog": {},
                 "store": {"events": {f"{TAG}-{i}-{k}": 1 for i, k in ids},
                           "alerts": {**{a: 1 for a in alert.values()}, **{a[0]: 1 for a in device_alerts.values()}},
                           "incidents": {i: 1 for v in incident.values() for i in v}}},
        "inventory": {m: {"ip_current": probe.device_ips(i)[1],
                          "history": [[probe.device_ips(i)[0], "a", "b"], [probe.device_ips(i)[1], "b", None]]}
                      for i, m in enumerate(macs)},
        "services": {s: {"status": "running", "health": "healthy"} for s in live.SERVICES},
        "outages": {"kill": {"seconds": 6.0, "began_at": 994.0, "recovered_at": RECOVERED, "reasons": {}}},
        "syslog_sent": [(0, 990.0), (1, 995.0), (2, 996.0)]}


MAC = probe.device_mac(SLOT, 3)
IP = probe.source_ip(SLOT, 3)
ALERT = f"{probe.ROOT_RULE}:default:{TAG}-3-a"

# (number the defect must show up in, how to plant it)
DEFECTS = [
    ("bus_events_lost", lambda r: r["seen"]["topics"]["raw.events"].pop("3-a")),
    ("normalized_lost", lambda r: r["seen"]["topics"]["normalized.events"].pop("3-a")),
    ("ai_lost", lambda r: r["seen"]["topics"]["ai.results"].pop("3-a")),
    ("sealed_lost", lambda r: r["seen"]["topics"]["seal.receipts"].pop("3-a")),
    ("alerts_lost", lambda r: r["seen"]["alerts"].pop(ALERT)),
    ("events_unstored", lambda r: r["seen"]["store"]["events"].pop(f"{TAG}-3-a")),
    ("alerts_unstored", lambda r: r["seen"]["store"]["alerts"].pop(ALERT)),
    ("stored_twice", lambda r: r["seen"]["store"]["alerts"].update({ALERT: 2})),
    ("entities_lost", lambda r: r["seen"]["entities"].pop(IP)),
    ("incidents_lost", lambda r: r["seen"]["incidents"].pop(IP)),
    ("incidents_lost", lambda r: r["seen"]["incidents"][IP].update({f"default:ip:{IP}:1": 1})),
    ("incidents_doubled", lambda r: r["seen"]["incidents"][IP].update({f"default:ip:{IP}:2": 2})),
    ("incidents_unstored", lambda r: r["seen"]["store"]["incidents"].pop(f"default:ip:{IP}:1")),
    ("bus_sightings_lost", lambda r: r["seen"]["sightings_on_bus"].pop(f"{MAC}|{probe.device_ips(3)[0]}")),
    ("devices_lost", lambda r: r["inventory"].pop(MAC)),
    ("wrong_address", lambda r: r["inventory"][MAC].update({"ip_current": probe.device_ips(3)[0]})),
    ("intervals_lost", lambda r: r["inventory"][MAC]["history"].pop(0)),
    ("intervals_doubled", lambda r: r["inventory"][MAC]["history"].append(r["inventory"][MAC]["history"][0])),
    ("announcements_lost", lambda r: r["seen"]["announcements"].pop(MAC)),
    ("announcements_doubled", lambda r: r["seen"]["announcements"].update({MAC: 2})),
    ("device_alerts_lost", lambda r: r["seen"]["device_alerts"].pop(MAC)),
    ("device_alerts_doubled", lambda r: r["seen"]["device_alerts"][MAC].append("another")),
    ("direct_lost", lambda r: r["seen"]["direct_lost"].append(4)),
    (None, lambda r: r["seen"].update({"drained": False, "backlog": {"assets.updates/cg-inventory": [9, 0]}})),
    (None, lambda r: r["seen"]["timeline"].update({"announcements": [int((RECOVERED - 1) * 1000)]})),
    (None, lambda r: r["services"]["ws6-inventory"].update({"health": "unhealthy"})),
    (None, lambda r: r["outages"]["kill"].update({"seconds": live.MAX_OUTAGE_S["restart-node-down"] + 1})),
    (None, lambda r: r["outages"]["kill"].update({"recovered_at": None})),
    (None, lambda r: r["ledger"]["sender_failures"].append("units: boom")),
    (None, lambda r: r["ledger"].update({"units": r["ledger"]["units"][:3]})),
    (None, lambda r: r["marks"].update({"stop": 984.0})),       # nothing acknowledged between failover and restart
]


def test_verdict() -> None:
    clean = clean_run()
    bad, numbers = live.verdict(clean)
    assert bad == [], bad
    assert numbers["resume_s"]["ws6-inventory"] == 1.0, numbers
    assert (numbers["syslog_sent"], numbers["syslog_lost"]) == (3, 1), "a lost UDP line is reported"
    for number, plant in DEFECTS:
        run = copy.deepcopy(clean)
        plant(run)
        bad, numbers = live.verdict(run)
        assert bad, f"planted defect not seen: {number}"
        assert number is None or numbers[number] == 1, (number, numbers)
    print(f"[ok] verdict: the clean round passes and each of {len(DEFECTS)} planted defects fails it")


def test_second_copies_on_the_bus_are_allowed() -> None:
    run = clean_run()
    run["seen"]["topics"]["raw.events"]["3-a"] = 2      # at-least-once: the consumers must absorb it
    run["seen"]["alerts"][ALERT] = 2                    # one id published twice is one alert
    bad, numbers = live.verdict(run)
    assert bad == [] and numbers["bus_copies"] == 1, (bad, numbers)
    print("[ok] verdict: a second copy on the bus is counted, not judged")


def test_outage() -> None:
    a = ["1"]
    changes = [[0, "ok", "x", a], [10, "unreachable", "x", a], [14, "ok", "y", a], [14.5, "readonly", "y", a],
               [40, "noreplicas", "y", a], [41, "ok", "y", a], [41.5, "ok", "y", ["2"]], [60, "unreachable", "y", a]]
    gap = live.outage(changes, 9.5)
    assert gap["recovered_at"] == 41 and gap["seconds"] == 31.0, gap                 # the half second at 14 s is no recovery
    assert gap["reasons"] == {"unreachable": 4.0, "readonly": 25.5, "noreplicas": 1.0}, gap
    assert live.outage(changes, 20)["seconds"] == 21.0, "an outage already running counts from the mark"
    assert live.outage(changes, 50)["recovered_at"] is None
    assert live.outage(changes[:1], 5)["seconds"] == 0.0
    print("[ok] outage: begins at the mark, ends at the first write that holds, split by reason")


def _load(name: str):
    folder = ROOT / "services" / name
    for loaded in [m for m in sys.modules if m.split(".")[0] in ("main", "engine", "parsers", "correlator", "authz")]:
        del sys.modules[loaded]
    sys.path.insert(0, str(folder))
    try:
        spec = importlib.util.spec_from_file_location(f"har_{name.replace('-', '_')}", folder / "main.py")
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(folder))


def test_traffic_alerts_as_expected() -> None:
    from shared.bus import _MemoryBus
    from shared.runner import run_once
    bus, now = _MemoryBus(), time.time()
    for i in range(3):
        for topic, key, payload in probe.unit_messages(TAG, SLOT, i, now):
            bus.produce(topic, key, payload)
        _topic, key, obs = probe.sighting(SLOT, i, False, now)
        bus.produce("raw.events", key, {"source_type": "inventory_diff", "raw": {k: v for k, v in obs.items()
                                                                                 if k != "tenant_id"},
                                        "meta": {"tenant_id": "default"}})
    normalizer = _load("ws2-normalization")
    normalizer.run(bus)
    detector = _load("ws4-detection")
    detector.run(bus, detector.Detector())
    alerts = [e.to_message().payload for e in bus._streams["alerts"]]
    correlator = _load("ws8-correlation")
    run_once(bus, {"alerts": ("cg-correlate", correlator.make_handler(bus, correlator.make_correlator()))})
    wanted = {f"{rule}:default:{TAG}-{i}-{k}" for i in range(3)
              for rule, k in ((probe.ROOT_RULE, "a"), (probe.MAILBOX_RULE, "b"))}
    got = {a["alert_id"] for a in alerts if a["rule_id"] != probe.DEVICE_RULE}
    assert got == wanted, got ^ wanted
    devices = [a["src_endpoint"]["mac"] for a in alerts if a["rule_id"] == probe.DEVICE_RULE]
    assert sorted(devices) == [probe.device_mac(SLOT, i) for i in range(3)], devices
    incidents = {p["entity_value"]: p["member_count"] for p in (m.payload for m in bus.drain("incidents"))}
    assert incidents == {probe.source_ip(SLOT, i): 2 for i in range(3)}, incidents
    print("[ok] traffic: one unit gives two alerts and one incident, one new device gives one alert")


def test_addresses_do_not_collide() -> None:
    ips = {probe.source_ip(slot, i) for slot in range(87) for i in range(1500)}
    assert len(ips) == 87 * 1500 and all(ip.startswith(("198.18.", "198.19.")) for ip in ips)
    macs = {probe.device_mac(slot, i) for slot in (1, 2, 0xFFFFFF) for i in (0, 1, 255, 256, 65535)}
    assert len(macs) == 15
    print("[ok] addresses: runs on one stack do not share a source address or a device")


def test_a_hanging_sender_does_not_flow() -> None:
    """The round ends once traffic flows again. A call that hangs on a dead master returns nothing, not even an error,
    and once counted as "still flowing": the round then stopped inside the outage it was to measure."""
    sender = probe.Sender("s", None, threading.Event())
    sender.flowing_since = 100.0
    assert sender.flowing_for(130.0) == 30.0, "idle between two prompt calls: flowing"
    sender.calling_since = 129.5
    assert sender.flowing_for(130.0) == 30.0, "a call under way for half a second is still prompt"
    sender.calling_since = 125.0
    assert sender.flowing_for(130.0) == 0.0, "a call that hangs for 5 s is not"
    print("[ok] flow signal: a sender stuck in a call does not count as flowing")


if __name__ == "__main__":
    test_a_hanging_sender_does_not_flow()
    test_verdict()
    test_second_copies_on_the_bus_are_allowed()
    test_outage()
    test_traffic_alerts_as_expected()
    test_addresses_do_not_collide()
    print("PASS")
