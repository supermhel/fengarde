"""HA recovery test: what is lost or doubled after a Redis failover, and after the whole cluster is restarted then.

Host half; tools/ha_recovery_probe.py is the in-network half (traffic, write sampler, counting). Builds on the two
`make ha-verify` tools: container names, master discovery and strict skips come from tools/chaos_failover_test.py,
promotion timing from tools/ha_promotion.py. Those two ask whether the bus survives a master kill; this one asks
whether every SERVICE does, by counting numbered messages at each service's output, not by looking at health.

Scenarios (each round starts with redis-1 as master, as after a fresh `make ha-up`):
  failover           kill the master under traffic; start it again once the promoted node has taken writes
  cluster-restart    the same, then, with the old master back as a replica, stop and start all Redis and Sentinel nodes
  restart-node-down  the same restart while the old master is still down, so it comes back together with the others
  stack-restart      like restart-node-down, but every container of the stack is restarted (as after a host
                     reboot, but without a power loss: the disk cache survives)

Everything runs on ONE Docker host, so a pass says nothing about separate machines or a network partition.

A round fails on any acknowledged message missing at any stage, anything counted twice that must be single (address
interval, new-device notification or alert, incident, stored document), a service that produces nothing after writes
work again, a backlog that does not drain, or a write outage over the scenario's bound.

Needs the HA profile with INVENTORY_BASELINE_SECONDS=0 (`INVENTORY_BASELINE_SECONDS=0 make ha-up`): with the default
hour of baseline a first sighting raises no notification. Without it the test skips; FENGARDE_E2E_STRICT=1 turns the
skip into a failure. It kills and restarts containers, so do not point it at a stack that is in use.

  python tools/ha_recovery_live.py --scenario failover --rounds 5 --out results/
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chaos_failover_test as cft  # noqa: E402
import ha_promotion  # noqa: E402
import ha_recovery_probe as probe  # noqa: E402

SCENARIOS = ("failover", "cluster-restart", "restart-node-down", "stack-restart")
FIRST_MASTER_IP = "172.28.0.11"
REDIS = tuple(cft.IP_CONTAINER.values())
CLUSTER = (*REDIS, *ha_promotion.SENTINELS)
PROBE = "siem-ha-recovery-probe"
SERVICES = ("ws1-collectors", "ws2-normalization", "ws3-indexer", "ws4-detection", "ws5-ai", "ws6-inventory",
            "ws7-dashboard", "ws8-correlation", "ws9-resolver", "ws10-sealer")
# Which entries on the bus only that service writes; the first one after writes work again is its recovery time.
OUTPUT_OF = {"ws1-collectors": "syslog", "ws2-normalization": "normalized.events", "ws3-indexer": "seal.leaves",
             "ws4-detection": "rule_alerts", "ws5-ai": "ai.results", "ws6-inventory": "announcements",
             "ws8-correlation": "incidents", "ws9-resolver": "entity.updates", "ws10-sealer": "seal.receipts"}
# Longest time without an acknowledged write, from the kill or from the moment the restarted containers run.
MAX_OUTAGE_S = {"failover": 15.0, "cluster-restart": 15.0, "restart-node-down": 15.0, "stack-restart": 15.0}


def container(service: str) -> str:
    return cft.WS4.replace("ws4-detection", service)


# ---- verdict (pure, tested without Docker in tools/test_ha_recovery.py) ----------------------------------------

def outage(changes: list, since: float, stable_s: float = 2.0) -> dict:
    """The write outage that begins at or after `since`: how long, until when, and seconds per refusal reason.

    `changes` is the sampler's list of [time, result, master, Sentinel answers]. It ends at the first `ok` that holds
    for `stable_s`; one that never does is reported with recovered_at None.
    """
    began, recovered = None, None
    reasons: dict[str, float] = {}
    end = changes[-1][0] if changes else since
    for n, (at, result, _master, _answers) in enumerate(changes):
        until = changes[n + 1][0] if n + 1 < len(changes) else end
        if at < since and until <= since:
            continue
        if result == "ok":
            if began is None:
                continue
            ok_until = next((later[0] for later in changes[n:] if later[1] != "ok"), float("inf"))
            if ok_until - at >= stable_s:
                recovered = at
                break
        else:
            if began is None:
                began = max(at, since)
            reasons[result] = reasons.get(result, 0.0) + (until - max(at, since))
    if began is None:
        return {"seconds": 0.0, "began_at": None, "recovered_at": since, "reasons": {}}
    return {"seconds": round((recovered or end) - began, 2), "began_at": began, "recovered_at": recovered,
            "reasons": {k: round(v, 2) for k, v in reasons.items()}}


def _some(items: list) -> str:
    return ", ".join(str(i) for i in items[:3]) + (", ..." if len(items) > 3 else "")


def verdict(run: dict) -> tuple[list[str], dict]:
    """(what is wrong, the numbers) for one round. `run` holds ledger, seen, inventory, services, outages, scenario."""
    ledger, seen, bad = run["ledger"], run["seen"], []
    topics, store = seen["topics"], seen["store"]

    def check(items: list, what: str) -> int:
        if items:
            bad.append(f"{len(items)} {what}: {_some(items)}")
        return len(items)

    bad.extend(f"the traffic generator failed: {f}" for f in ledger["sender_failures"])
    units = ledger["units"]
    ids = [f"{run['tag']}-{u['i']}-{k}" for u in units for k in "ab"]
    keys = {i: i[len(run["tag"]) + 1:] for i in ids}                      # "12-a", the form the probe counts in
    alert_of = {i: f"{probe.ROOT_RULE if i.endswith('a') else probe.MAILBOX_RULE}:default:{i}" for i in ids}
    if len(units) < 20 or len(ledger["sightings"]) < 40:
        bad.append(f"too little traffic to judge: {len(units)} units, {len(ledger['sightings'])} sightings")

    n: dict = {"events": len(ids)}
    marks = run["marks"]
    if "stop" in marks:
        # What a restart can lose is what was acknowledged after the failover: without any, the round proves nothing.
        for what, items in (("raw events", units), ("sightings", ledger["sightings"])):
            between = sum(1 for item in items for t in item["acked_at"] if marks["kill"] + 1 < t < marks["stop"])
            n[f"{what.split()[-1]}_between"] = between
            if not between:
                bad.append(f"no {what} were acknowledged between the failover and the restart: nothing was tested")
    n["bus_events_lost"] = check([i for i in ids if not topics["raw.events"].get(keys[i])],
                                 "acknowledged raw events are gone from the bus")
    for name, what, topic in (("normalized_lost", "events missing in normalized.events (ws2)", "normalized.events"),
                              ("ai_lost", "alerts missing in ai.results (ws5)", "ai.results"),
                              ("sealed_lost", "events missing in seal.receipts (ws10)", "seal.receipts")):
        n[name] = check([i for i in ids if not topics[topic].get(keys[i])], what)
    n["alerts_lost"] = check([i for i in ids if not seen["alerts"].get(alert_of[i])], "alerts missing on the bus (ws4)")
    n["events_unstored"] = check([i for i in ids if not store["events"].get(i)], "events not in OpenSearch (ws3)")
    n["alerts_unstored"] = check([i for i in ids if not store["alerts"].get(alert_of[i])],
                                 "alerts not in OpenSearch (ws3)")
    n["stored_twice"] = check([d for kind in ("events", "alerts", "incidents") for d, c in store[kind].items() if c > 1],
                              "documents stored twice")
    n["entities_lost"] = check([u["ip"] for u in units if not seen["entities"].get(u["ip"])],
                               "source addresses missing in entity.updates (ws9)")
    incidents = {u["ip"]: seen["incidents"].get(u["ip"], {}) for u in units}
    n["incidents_lost"] = check([ip for ip, found in incidents.items() if max(found.values(), default=0) < 2],
                                "attacks without an incident on the bus that holds both alerts (ws8)")
    n["incidents_doubled"] = check([ip for ip, found in incidents.items() if len(found) > 1],
                                   "attacks split over more than one incident (ws8)")
    n["incidents_unstored"] = check([i for found in incidents.values() for i in found if not store["incidents"].get(i)],
                                    "incidents not in OpenSearch (ws3)")

    sent: dict[int, set] = {}
    for s in ledger["sightings"]:
        sent.setdefault(s["i"], set()).add(s["second"])
    n["devices"], n["sightings"] = len(sent), len(ledger["sightings"])
    slot, inventory = run["slot"], run["inventory"]
    gone, no_asset, wrong_ip, lost_interval, extra_interval = ([] for _ in range(5))
    not_announced: list[str] = []
    twice_announced: list[str] = []
    no_alert: list[str] = []
    two_alerts: list[str] = []
    for i, which in sorted(sent.items()):
        mac, addresses = probe.device_mac(slot, i), probe.device_ips(i)
        expected = [addresses[0]] if which == {False} else list(addresses)
        gone += [f"{mac} {ip}" for ip in expected if not seen["sightings_on_bus"].get(f"{mac}|{ip}")]
        asset = inventory.get(mac)
        if asset is None:
            no_asset.append(mac)
        else:
            if asset["ip_current"] != expected[-1]:
                wrong_ip.append(mac)
            have = [h[0] for h in asset["history"]]
            lost_interval += [f"{mac} {ip}" for ip in expected if ip not in have]
            if len(have) > len(set(have)) or sum(1 for h in asset["history"] if h[2] is None) > 1:
                extra_interval.append(mac)
        announced = seen["announcements"].get(mac, 0)
        (not_announced if announced == 0 else twice_announced if announced > 1 else []).append(mac)
        alerts = [a for a in seen["device_alerts"].get(mac, [])]
        (no_alert if not alerts else two_alerts if len(alerts) > 1 else []).append(mac)
    n["bus_sightings_lost"] = check(gone, "acknowledged sightings are gone from the bus")
    n["devices_lost"] = check(no_asset, "devices missing in the inventory (ws6)")
    n["wrong_address"] = check(wrong_ip, "devices with an outdated current address (ws6)")
    n["intervals_lost"] = check(lost_interval, "address intervals missing in the inventory (ws6)")
    n["intervals_doubled"] = check(extra_interval, "devices with a doubled address interval (ws6)")
    n["announcements_lost"] = check(not_announced, "new devices without a notification on the bus (ws6)")
    n["announcements_doubled"] = check(twice_announced, "new devices announced twice (ws6)")
    n["device_alerts_lost"] = check(no_alert, "new devices without an alert on the bus")
    n["device_alerts_doubled"] = check(two_alerts, "new devices with two different alerts")

    n["direct_lost"] = check(seen["direct_lost"], "acknowledged sampler writes are gone")
    # At-least-once allows a second copy on the bus; the consumers must absorb it. Counted, not judged.
    n["bus_copies"] = (sum(c - 1 for c in topics["raw.events"].values()) +
                       sum(c - 1 for c in seen["sightings_on_bus"].values()))
    if not seen["drained"]:
        bad.append(f"backlog not drained after {seen['drain_s']} s: {seen['backlog']}")
    if seen["deadletters"]:
        n["deadletters"] = seen["deadletters"]
    for name, state in run["services"].items():
        if state["status"] != "running" or state["health"] not in ("healthy", "none"):
            bad.append(f"{name} is {state['status']}/{state['health']} at the end")
    for name, gap in run["outages"].items():
        n[f"outage_{name}_s"], n[f"outage_{name}_reasons"] = gap["seconds"], gap["reasons"]
        limit = MAX_OUTAGE_S[run["scenario"]]
        if gap["recovered_at"] is None:
            bad.append(f"writes never worked again after the {name}")
        elif gap["seconds"] > limit:
            bad.append(f"no write was accepted for {gap['seconds']} s after the {name} (bound {limit:.0f} s)")
    last = list(run["outages"].values())[-1]["recovered_at"]
    n["resume_s"] = {}
    if last is not None:
        for name, output in OUTPUT_OF.items():
            after = [t / 1000 for t in seen["timeline"].get(output, []) if t / 1000 >= last]
            if after:
                n["resume_s"][name] = round(min(after) - last, 2)
            else:
                bad.append(f"{name} produced nothing after writes worked again")
    arrived = set(seen["syslog"])
    n["syslog_sent"] = len(run["syslog_sent"])
    n["syslog_lost"] = sum(1 for k, _ in run["syslog_sent"] if k not in arrived)   # UDP has no acknowledgement
    return bad, n


# ---- the live run --------------------------------------------------------------------------------------------

def _names(label: str) -> list[str]:
    r = cft.sh("docker", "ps", "--filter", f"label=com.docker.compose.project={label}", "--format", "{{.Names}}")
    return r.stdout.split()


def _inspect(name: str, fmt: str) -> str:
    return cft.sh("docker", "inspect", "-f", fmt, name).stdout.strip()


def _env(name: str) -> dict[str, str]:
    pairs = _inspect(name, "{{range .Config.Env}}{{println .}}{{end}}").splitlines()
    return dict(p.split("=", 1) for p in pairs if "=" in p)


def _redis_cli(node: str, *args: str) -> str:
    quoted = " ".join(args)
    r = cft.sh("docker", "exec", node, "sh", "-c", f'redis-cli -a "$REDIS_PASSWORD" --no-auth-warning {quoted}')
    return r.stdout.strip()


def stop_all(names: list[str]) -> None:
    """Stop them all at once, each with its normal SIGTERM."""
    with ThreadPoolExecutor(len(names)) as pool:
        list(pool.map(lambda n: cft.sh("docker", "stop", n), names))


def start_all(names: list[str]) -> list[str]:
    """Start them all at once and in no order, as the daemon does after a reboot. Returns those that would not start."""
    left = list(names)
    for _ in range(20):
        with ThreadPoolExecutor(len(left)) as pool:
            left = [n for n, r in zip(left, pool.map(lambda n: cft.sh("docker", "start", n), left)) if r.returncode]
        if not left:
            break
        time.sleep(1)
    return left


def first_node_leads(deadline_s: float = 120.0) -> bool:
    """Put redis-1 back as master with two attached replicas, the state of a fresh stack."""
    if start_all(list(CLUSTER)) or (ha_promotion.replicas_attached(cft.WS4) or 0) < 2:
        return False
    if cft.discover_master() == FIRST_MASTER_IP:
        return True
    first = cft.IP_CONTAINER[FIRST_MASTER_IP]
    _redis_cli(first, "config", "set", "replica-priority", "1")
    try:
        end = time.monotonic() + deadline_s
        while time.monotonic() < end:
            time.sleep(11)   # Sentinel reads a replica's priority with INFO, every 10 s
            cft.sh("docker", "exec", ha_promotion.SENTINELS[0], "redis-cli", "-p", "26379", "sentinel", "failover",
                   os.getenv("REDIS_SENTINEL_MASTER", "mymaster"))
            for _ in range(20):
                time.sleep(0.5)
                if cft.discover_master() == FIRST_MASTER_IP:
                    return (ha_promotion.replicas_attached(cft.WS4) or 0) >= 2
        return False
    finally:
        _redis_cli(first, "config", "set", "replica-priority", "100")


class Syslog(threading.Thread):
    """Five numbered syslog lines a second to WS-1's published UDP port, across the whole round."""

    def __init__(self, tag: str):
        super().__init__(daemon=True)
        self.tag, self.halt = tag, threading.Event()
        self.sent: list = []

    def run(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            while not self.halt.wait(0.2):
                k = len(self.sent)
                stamp = time.strftime("%b %d %H:%M:%S")
                try:
                    sock.sendto(f"<13>{stamp} edge01 harecovery: {self.tag}-syslog-{k}-".encode(), ("127.0.0.1", 5514))
                except OSError:      # the port is closed while WS-1 restarts: sent, and lost, like any UDP line
                    pass
                self.sent.append((k, round(time.time(), 3)))


READ_INVENTORY = """
import json,sqlite3,sys
db=sqlite3.connect('file:/data/inventory.db?mode=ro',uri=True); out={}
for mac,ip in db.execute("SELECT mac,ip_current FROM assets WHERE tenant_id='default' AND mac LIKE ?",(sys.argv[1],)):
    out[mac]={'ip_current':ip,'history':[]}
for mac,ip,a,b in db.execute("SELECT mac,ip,from_ts,to_ts FROM ip_history WHERE tenant_id='default' AND mac LIKE ? "
                               "ORDER BY from_ts",(sys.argv[1],)):
    out.setdefault(mac,{'ip_current':None,'history':[]})['history'].append([ip,a,b])
print(json.dumps(out))
"""


def _exec_json(*args: str, timeout: int = 400):
    r = cft.sh("docker", "exec", *args, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"docker exec {' '.join(args[:3])} failed: {r.stderr.strip()[-600:]}")
    return json.loads(r.stdout.strip().splitlines()[-1])


def _start_probe(tag: str, slot: int) -> None:
    env = {**_env(cft.WS4), "OPENSEARCH_URL": _env(container("ws3-indexer")).get("OPENSEARCH_URL", "")}
    network = next(n for n in _inspect(cft.WS4, "{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}")
                   .split() if n.endswith("_ha"))
    passed = [k for k in ("BUS_BACKEND", "REDIS_URL", "REDIS_PASSWORD", "REDIS_SENTINEL_HOSTS", "REDIS_SENTINEL_MASTER",
                          "OPENSEARCH_URL") if k in env]
    cft.sh("docker", "rm", "-f", PROBE)
    # -e NAME without a value: the password stays out of the process list.
    subprocess.run(["docker", "create", "--name", PROBE, "--network", network, "--read-only", "--tmpfs", "/tmp",
                    *[a for k in passed for a in ("-e", k)],
                    "-v", f"{Path(probe.__file__).resolve()}:/probe.py:ro", _inspect(cft.WS4, "{{.Image}}"),
                    "python", "/probe.py", "load", "--tag", tag, "--slot", str(slot)],
                   check=True, capture_output=True, text=True, env=dict(os.environ) | {k: env[k] for k in passed})
    cft.sh("docker", "start", PROBE)


def _probe_says(word: str, wait_s: float) -> bool:
    end = time.monotonic() + wait_s
    while time.monotonic() < end:
        if word in cft.sh("docker", "logs", PROBE).stdout:
            return True
        time.sleep(0.2)
    return False


def _traffic_flows(for_s: float, wait_s: float) -> bool:
    """Wait until the probe's own senders have been acknowledged for `for_s`. They hold one long-lived bus client each,
    like the services do, and that client needs longer to follow a failover than a new connection does. Never returns
    before `for_s`, so a stretch that began before the kill or the restart does not count on its own."""
    began = time.monotonic()
    while time.monotonic() < began + wait_s:
        seen = cft.sh("docker", "exec", PROBE, "cat", str(probe.FLOWING)).stdout.strip()
        if seen and float(seen) >= for_s and time.monotonic() - began >= for_s:
            return True
        time.sleep(0.5)
    return False


def _settled_health(services: list[str], wait_s: float) -> dict[str, dict]:
    """Each service's container state, once all are healthy or after `wait_s`."""
    end = time.monotonic() + wait_s
    while True:
        out = {}
        for service in services:
            status, health = _inspect(container(service), "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}"
                                                          "{{else}}none{{end}}").split()
            out[service] = {"status": status, "health": health}
        if time.monotonic() >= end or all(s["health"] in ("healthy", "none") for s in out.values()):
            return out
        time.sleep(2)


def round_(scenario: str, before_s: float, after_s: float) -> dict:
    tag, slot = f"har{int(time.time())}", int(time.time() // 60) & 0xFFFFFF
    services = [s for s in SERVICES if cft.sh("docker", "inspect", container(s)).returncode == 0]
    restarts = {s: int(_inspect(container(s), "{{.RestartCount}}") or 0) for s in services}
    everything = [n for n in _names(_inspect(cft.WS4, '{{index .Config.Labels "com.docker.compose.project"}}'))]
    _start_probe(tag, slot)
    if not _probe_says("READY", 40):
        raise RuntimeError("the probe never became ready: " + cft.sh("docker", "logs", PROBE).stderr[-500:])
    syslog = Syslog(tag)
    syslog.start()
    time.sleep(before_s)

    old = cft.IP_CONTAINER[cft.discover_master() or FIRST_MASTER_IP]
    kill_epoch = time.time()
    cft.sh("docker", "kill", old)
    killed = ha_promotion.killed_at(old) or kill_epoch
    promotion = ha_promotion.measure(killed, wait_s=90)
    marks = {"kill": killed}
    problems = []
    if promotion is None:
        problems.append("no Sentinel promoted a replica within 90 s of the kill")
    elif promotion >= ha_promotion.FAIL_AT_S:
        problems.append(f"promotion took {promotion:.2f} s (claim row cap-ha: under {ha_promotion.FAIL_AT_S:.0f} s)")
    time.sleep(1)
    if not _traffic_flows(after_s, 90):
        problems.append("the traffic did not flow again within 90 s of the failover")
    if scenario in ("failover", "cluster-restart"):
        cft.sh("docker", "start", old)
        if (ha_promotion.replicas_attached(cft.WS4) or 0) < 2:
            problems.append(f"{old} did not come back as a replica")
        time.sleep(4)
    if scenario != "failover":
        names = everything if scenario == "stack-restart" else list(CLUSTER)
        names = sorted({*names, old})
        marks["stop"] = time.time()
        stop_all([n for n in names if n != old or scenario == "cluster-restart"])
        failed = start_all(names)
        marks["restart"] = time.time()
        if failed:
            problems.append(f"containers that did not start again: {failed}")
        time.sleep(1)
        if not _traffic_flows(after_s, 150):
            problems.append("the traffic did not flow again within 150 s of the restart")
    cft.sh("docker", "exec", PROBE, "touch", str(probe.STOP))
    if not _probe_says("LEDGER", 90):
        problems.append("the probe never finished sending")
    syslog.halt.set()
    syslog.join(timeout=5)
    drain = 420 if scenario == "stack-restart" else 200
    got = _exec_json(PROBE, "python", "/probe.py", "collect", "--tag", tag, "--slot", str(slot), "--drain-s", str(drain),
                     timeout=drain + 200)
    # An outage makes a container unhealthy after three failed checks, 20 s apart; it needs one good check to recover.
    health = _settled_health(services, 60)
    mac_prefix = probe.device_mac(slot, 0)[:11]
    run = {"scenario": scenario, "tag": tag, "slot": slot, "marks": marks, "promotion_s": promotion, **got,
           "syslog_sent": syslog.sent, "inventory": _exec_json(container("ws6-inventory"), "python", "-c",
                                                               READ_INVENTORY, mac_prefix + "%"),
           "services": health}
    changes = got["ledger"]["changes"]
    run["outages"] = {"kill": outage(changes, killed)}
    if "restart" in marks:
        # From the moment the containers run again: how long they were down before that is the operator's choice.
        run["outages"]["restart"] = outage(changes, marks["restart"])
    bad, numbers = verdict(run)
    numbers["promotion_s"] = None if promotion is None else round(promotion, 2)
    numbers["service_restarts"] = {s: d for s in services if (d := int(_inspect(container(s), "{{.RestartCount}}") or 0)
                                                              - restarts[s]) > 0}
    run["problems"], run["numbers"] = problems + bad, numbers
    cft.sh("docker", "rm", "-f", PROBE)
    return run


def spread(values: list[float]) -> str:
    return f"{min(values):.1f} / {statistics.median(values):.1f} / {max(values):.1f}" if values else "-"


def summary(scenario: str, runs: list[dict]) -> str:
    """min / median / max over the rounds, and the totals of everything lost or doubled."""
    rows = [r["numbers"] for r in runs]
    lines = [f"== {scenario}: {sum(1 for r in runs if not r['problems'])} of {len(runs)} rounds clean "
             f"(min / median / max, seconds)"]
    lines.append(f"  promotion {spread([r['promotion_s'] for r in rows if r['promotion_s']])}")
    for name in ("kill", "restart"):
        values = [r[f"outage_{name}_s"] for r in rows if f"outage_{name}_s" in r]
        if values:
            lines.append(f"  no write accepted after the {name}: {spread(values)}")
            for reason in sorted({k for r in rows for k in r[f"outage_{name}_reasons"]}):
                lines.append(f"    of which {reason}: {spread([r[f'outage_{name}_reasons'].get(reason, 0.0) for r in rows])}")
    for service in OUTPUT_OF:
        values = [r["resume_s"][service] for r in rows if service in r["resume_s"]]
        lines.append(f"  {service} first output after that: {spread(values)} ({len(values)} of {len(rows)} rounds)")
    lines.append(f"  sent: {sum(r['events'] for r in rows)} events, {sum(r['sightings'] for r in rows)} sightings of "
                 f"{sum(r['devices'] for r in rows)} devices")
    totals = {k: sum(r.get(k) or 0 for r in rows) for k in rows[0] if k.endswith(("_lost", "_doubled", "_unstored"))
              or k in ("stored_twice", "wrong_address", "bus_copies")}
    lines.append("  totals: " + ", ".join(f"{k}={v}" for k, v in totals.items()))
    lines.append(f"  syslog lines sent {sum(r['syslog_sent'] for r in rows)}, lost {sum(r['syslog_lost'] for r in rows)} "
                 "(UDP, no spool configured: reported, not judged)")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--scenario", choices=(*SCENARIOS, "all"), default="all")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--before-s", type=float, default=8.0, help="traffic before the kill")
    parser.add_argument("--after-s", type=float, default=8.0, help="traffic after writes work again")
    parser.add_argument("--out", type=Path, help="write one JSON file per round here")
    args = parser.parse_args()
    if cft.sh("docker", "version").returncode != 0:
        return cft._skip("HA recovery: docker is not reachable.")
    if cft.sh("docker", "inspect", cft.WS4, *CLUSTER).returncode != 0 or not cft.discover_master():
        return cft._skip("HA recovery: the HA profile is not running (make ha-up).")
    if _env(container("ws6-inventory")).get("INVENTORY_BASELINE_SECONDS") != "0":
        return cft._skip("HA recovery: ws6 needs INVENTORY_BASELINE_SECONDS=0 (INVENTORY_BASELINE_SECONDS=0 make ha-up).")
    rc = 0
    for scenario in SCENARIOS if args.scenario == "all" else (args.scenario,):
        runs = []
        for k in range(1, args.rounds + 1):
            if not first_node_leads():
                print(f"[FAIL] {scenario} round {k}: redis-1 could not be made master with two replicas")
                return 1
            began = time.time()
            run = round_(scenario, args.before_s, args.after_s)
            runs.append(run)
            if args.out:
                args.out.mkdir(parents=True, exist_ok=True)
                (args.out / f"{scenario}-{run['tag']}.json").write_text(json.dumps(run), encoding="utf-8")
            print(f"[{'FAIL' if run['problems'] else 'OK'}] {scenario} round {k} ({time.time() - began:.0f} s): "
                  f"{json.dumps(run['numbers'])}", flush=True)
            for problem in run["problems"]:
                print(f"    - {problem}", flush=True)
            rc |= bool(run["problems"])
        print(summary(scenario, runs), flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
