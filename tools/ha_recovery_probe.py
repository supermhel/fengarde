"""In-network half of the HA recovery test (tools/ha_recovery_live.py is the host half and holds the verdict).

Runs in its OWN container on the HA network, from the WS-4 image, because the test also restarts the application
services and a probe inside one of them would die with it. Two commands:

  load     sends numbered traffic through the real shared.bus.Bus() client, retrying each message until produce()
           returns, and samples every 100 ms whether the master Sentinel names accepts a write. Prints READY, runs
           until the file /tmp/stop exists, writes /tmp/ledger.json, then stays up so `collect` can run beside it.
  collect  waits until every consumer group has nothing undelivered and nothing pending, then counts what each
           service made of the traffic (bus topics and OpenSearch) and prints one JSON object.

Two kinds of traffic, both unique per run:

  units         two raw.events from one source IP: a cloud root login without MFA (TA0001) and a mailbox rule that
                forwards mail out (TA0009). Expected: two rule alerts with ids fixed by the ingest_id, and one ip
                incident with both as members. So lost and doubled are both visible, at every service.
  observations  two assets.updates sightings per device, `HOLD_S` apart, on two different IPs. Expected: one asset,
                two address intervals, one new-device notification on raw.events, one new-device alert.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path

for _candidate in (Path(__file__).resolve().parent.parent / "services", Path("/app")):
    if _candidate.exists():
        sys.path.insert(0, str(_candidate))

STOP = Path("/tmp/stop")
LEDGER = Path("/tmp/ledger.json")
FLOWING = Path("/tmp/flowing")   # seconds for which both senders have been acknowledged promptly
PIN_GROUP = "cg-ha-recovery"
# Every topic whose entries are counted. The run's own consumer group pins them: WS-3's reaper trims what all groups
# have read, so without the pin a slow run would count too little.
COUNTED = ("raw.events", "assets.updates", "normalized.events", "alerts", "incidents", "ai.results",
           "entity.updates", "seal.leaves", "seal.receipts")
DEADLETTERS = ("raw.events", "assets.updates", "normalized.events", "alerts", "seal.leaves")
HOLD_S = 15.0
SAMPLE_S = 0.1
SLOW_S = 1.0    # an acknowledgement that takes longer is not "prompt"
ROOT_RULE = "c3d4e5f6-7081-4920-9a3b-4c5d6e7f8093"
MAILBOX_RULE = "0ca6b652-ad3a-470b-8d31-f43f97c11799"
DEVICE_RULE = "7f8091a2-b3c4-4d53-9e6f-1a2b3c4d5e6f"


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def source_ip(slot: int, i: int) -> str:
    """Unit i's source address in 198.18.0.0/15 (benchmark range), 1500 per slot, so runs on one stack do not share."""
    n = (slot % 87) * 1500 + i % 1500
    return f"198.{18 + (n >> 16)}.{(n >> 8) & 255}.{n & 255}"


def device_mac(slot: int, i: int) -> str:
    return f"02:{(slot >> 16) & 255:02X}:{(slot >> 8) & 255:02X}:{slot & 255:02X}:{i >> 8 & 255:02X}:{i & 255:02X}"


def device_ips(i: int) -> tuple[str, str]:
    return f"10.70.{i >> 8 & 255}.{i & 255}", f"10.71.{i >> 8 & 255}.{i & 255}"


def unit_messages(tag: str, slot: int, i: int, created: float) -> list[tuple[str, str, dict]]:
    ip = source_ip(slot, i)

    def meta(k: str) -> dict:
        return {"ingest_id": f"{tag}-{i}-{k}", "trace_id": tag, "tenant_id": "default",
                "received_at": int(created * 1000), "ip": ip}

    login = {"eventTime": _iso(created), "eventSource": "signin.amazonaws.com", "eventName": "ConsoleLogin",
             "sourceIPAddress": ip, "userIdentity": {"type": "Root", "arn": "arn:aws:iam::123456789012:root"},
             "responseElements": {"ConsoleLogin": "Success"}, "additionalEventData": {"MFAUsed": "No"}}
    rule = {"Operation": "New-InboxRule", "Workload": "Exchange", "UserId": f"{tag}-{i}@corp.example",
            "ClientIP": ip, "CreationTime": _iso(created),
            "Parameters": [{"Name": "ForwardTo", "Value": "x@evil.example"}]}
    return [("raw.events", ip, {"source_type": "cloudtrail", "raw": login, "meta": meta("a")}),
            ("raw.events", ip, {"source_type": "m365_audit", "raw": rule, "meta": meta("b")})]


def sighting(slot: int, i: int, second: bool, seen_at: float) -> tuple[str, str, dict]:
    mac = device_mac(slot, i)
    return ("assets.updates", mac, {"mac": mac, "ip": device_ips(i)[1 if second else 0], "hostname": f"plc-{i}",
                                    "sector": "ot", "device_type": "plc", "seen_at": seen_at,
                                    "tenant_id": "default"})


class Sender(threading.Thread):
    """Sends a schedule of messages in order. A message is due at its creation time and is retried until produce()
    returns, like a collector with a spool; so everything in the ledger was accepted by the bus."""

    def __init__(self, name: str, schedule, stop: threading.Event):
        super().__init__(name=name, daemon=True)
        self.schedule, self.stop = schedule, stop
        self.sent: list[dict] = []
        self.errors: dict[str, int] = {}
        self.failure = ""
        self.flowing_since = time.time()    # start of the current stretch of prompt acknowledgements
        self.calling_since: float | None = None

    def flowing_for(self, now: float) -> float:
        """Seconds of prompt acknowledgements up to `now`; 0 while a call hangs, which is what a dead master looks like."""
        if self.calling_since is not None and now - self.calling_since > SLOW_S:
            return 0.0
        return now - self.flowing_since

    def run(self) -> None:
        try:
            from shared.bus import Bus
            bus = Bus()
            for item in self.schedule(self.stop):
                messages = item.pop("messages")
                item["acked_at"] = []
                for topic, key, payload in messages:
                    while True:
                        self.calling_since = began = time.time()
                        try:
                            bus.produce(topic, key, payload)
                            if time.time() - began > SLOW_S:
                                self.flowing_since = time.time()
                            break
                        except Exception as exc:  # noqa: BLE001 -- refused: counted, retried
                            name = type(exc).__name__
                            self.errors[name] = self.errors.get(name, 0) + 1
                            time.sleep(0.25)
                            self.flowing_since = time.time()
                    self.calling_since = None
                    item["acked_at"].append(round(time.time(), 3))
                self.sent.append(item)
        except Exception as exc:  # noqa: BLE001 -- reported in the ledger, which the host fails on
            self.failure = f"{type(exc).__name__}: {exc}"


def unit_schedule(tag: str, slot: int, rate: float):
    def gen(stop: threading.Event):
        t0, i = time.time(), 0
        while True:
            due = t0 + i / rate
            while time.time() < due and not stop.is_set():
                time.sleep(0.02)
            if stop.is_set() and time.time() < due:
                return
            yield {"i": i, "ip": source_ip(slot, i), "messages": unit_messages(tag, slot, i, due)}
            i += 1
    return gen


def device_schedule(slot: int, rate: float):
    """First sightings at `rate`; each device's second sighting HOLD_S later (sooner once the run is stopping)."""
    def gen(stop: threading.Event):
        t0, i, j = time.time(), 0, 0
        while True:
            now, stopping = time.time(), stop.is_set()
            if j < i and (stopping or now >= t0 + j / rate + HOLD_S):
                seen = min(now, t0 + j / rate + HOLD_S)
                yield {"i": j, "second": True, "mac": device_mac(slot, j), "messages": [sighting(slot, j, True, seen)]}
                j += 1
            elif now >= t0 + i / rate and not stopping:
                seen = t0 + i / rate
                yield {"i": i, "second": False, "mac": device_mac(slot, i),
                       "messages": [sighting(slot, i, False, seen)]}
                i += 1
            elif stopping and j >= i:
                return
            else:
                time.sleep(0.02)
    return gen


def _sentinel_hosts() -> list[tuple[str, int]]:
    """Resolved once, at the start: the name of a stopped container blocks the resolver, and with it the sampler."""
    out = []
    for part in os.environ["REDIS_SENTINEL_HOSTS"].split(","):
        host, _, port = part.strip().partition(":")
        out.append((socket.gethostbyname(host), int(port or 26379)))
    return out


def error_class(exc: BaseException) -> str:
    """The reason a write was refused, in the words the report uses."""
    text = str(exc)
    if type(exc).__name__ == "ReadOnlyError" or "READONLY" in text:
        return "readonly"
    if "NOREPLICAS" in text or "Not enough good replicas" in text:
        return "noreplicas"
    if "LOADING" in text or type(exc).__name__ == "BusyLoadingError":
        return "loading"
    return "unreachable"


class Sampler(threading.Thread):
    """Every SAMPLE_S: ask each Sentinel for the master, then write one numbered entry to it. Records every change of
    (result, master, Sentinel answers), and which numbered writes were acknowledged. It uses its own short-timeout
    clients, so a gap it reports is the cluster's, not the application client's."""

    def __init__(self, tag: str, stop: threading.Event):
        super().__init__(name="sampler", daemon=True)
        self.stop = stop
        self.stream = f"ha.recovery.{tag}"
        self.changes: list[list] = []
        self.acked: list[int] = []
        self.last_ok = 0.0

    def run(self) -> None:
        import redis
        from redis.backoff import NoBackoff
        from redis.retry import Retry
        from shared.redis_login import redis_login
        # redis.Redis() retries inside the client with back-off by default; a sample must be one attempt.
        opts = {**redis_login(), "retry": Retry(NoBackoff(), 0),
                "socket_timeout": 0.4, "socket_connect_timeout": 0.3, "decode_responses": True}
        name = os.getenv("REDIS_SENTINEL_MASTER", "mymaster")
        sentinels: dict = {}
        nodes: dict = {}
        n, last = 0, None
        hosts = _sentinel_hosts()
        while not self.stop.is_set():
            began = time.time()
            answers = []
            for host in hosts:
                try:
                    client = sentinels.setdefault(host, redis.Redis(host=host[0], port=host[1], **opts))
                    answer = client.execute_command("SENTINEL", "GET-MASTER-ADDR-BY-NAME", name)
                    answers.append(answer[0] if answer else "none")
                except Exception:  # noqa: BLE001 -- down Sentinel is a sample, not a failure
                    answers.append("down")
            named = [a for a in answers if a not in ("none", "down")]
            if named:
                try:
                    client = nodes.setdefault(named[0], redis.Redis(host=named[0], **opts))
                    client.xadd(self.stream, {"n": n})
                    self.acked.append(n)
                    self.last_ok = time.time()
                    result = "ok"
                except Exception as exc:  # noqa: BLE001 -- the refusal is the measurement
                    result = error_class(exc)
                n += 1
            else:
                result = "no-sentinel"
            state = [result, named[0] if named else "", answers]
            if state != last:
                self.changes.append([round(time.time(), 3), *state])
                last = state
            time.sleep(max(0.0, SAMPLE_S - (time.time() - began)))


def _bus():
    from shared.bus import Bus
    return Bus()


def load(args) -> int:
    stop, stop_sampler = threading.Event(), threading.Event()
    client = _bus().r
    for topic in COUNTED:
        try:
            client.xgroup_create(topic, PIN_GROUP, id="$", mkstream=True)
        except Exception as exc:  # noqa: BLE001
            if "BUSYGROUP" not in str(exc):
                raise
            client.xgroup_setid(topic, PIN_GROUP, id="$")
    started = time.time()
    sampler = Sampler(args.tag, stop_sampler)
    senders = [Sender("units", unit_schedule(args.tag, args.slot, args.units_per_s), stop),
               Sender("devices", device_schedule(args.slot, args.devices_per_s), stop)]
    for thread in (sampler, *senders):
        thread.start()
    print("READY", flush=True)
    while not STOP.exists() and all(s.is_alive() for s in senders):
        FLOWING.write_text(f"{min(s.flowing_for(time.time()) for s in senders):.1f}")
        time.sleep(0.1)
    stop.set()
    for thread in senders:
        thread.join(timeout=60)
    stop_sampler.set()      # after the senders: as long as they still wait for a write, the outage is not over
    sampler.join(timeout=10)
    ledger = {"started": started, "stopped": time.time(), "units": senders[0].sent, "sightings": senders[1].sent,
              "refused": {s.name: s.errors for s in senders},
              "sender_failures": [f"{s.name}: {s.failure or 'still sending 60 s after the stop'}" for s in senders
                                  if s.failure or s.is_alive()],
              "changes": sampler.changes, "direct_acked": sampler.acked, "direct_stream": sampler.stream}
    tmp = LEDGER.with_suffix(".tmp")
    tmp.write_text(json.dumps(ledger))
    tmp.rename(LEDGER)
    print("LEDGER", flush=True)
    while True:
        time.sleep(3600)


def _backlog(client) -> dict[str, list]:
    """{topic/group: [undelivered, pending]} for every group with work left, this test's own pins excluded."""
    import redis
    out = {}
    for topic in client.scan_iter(_type="stream"):
        try:
            groups = client.xinfo_groups(topic)
            tail = client.xinfo_stream(topic)["last-generated-id"]
        except redis.exceptions.ResponseError:
            continue
        for group in groups:
            # A topic's probe-only group (ws1's liveness self-check) always has something in flight.
            if group["name"] == PIN_GROUP or topic == "ws1.liveness":
                continue
            lag = group.get("lag")
            if lag is None:   # Redis cannot tell after some trims; equal ids still prove there is nothing left
                lag = 0 if group["last-delivered-id"] == tail else -1
            if lag or group["pending"]:
                out[f"{topic}/{group['name']}"] = [lag, group["pending"]]
    return out


def _opensearch(index: str, ids: list[str]) -> dict[str, int]:
    """{doc id: copies found} across every matching index."""
    urls = [u for u in os.getenv("OPENSEARCH_URL", "").split(",") if u]
    found: dict[str, int] = {}
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        body = json.dumps({"size": 2000, "_source": False, "query": {"ids": {"values": chunk}}}).encode()
        last: Exception | None = None
        for url in urls:
            try:
                urllib.request.urlopen(urllib.request.Request(f"{url}/{index}/_refresh", method="POST"), timeout=20)
                req = urllib.request.Request(f"{url}/{index}/_search", data=body,
                                             headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=20) as resp:
                    hits = json.loads(resp.read())["hits"]["hits"]
                break
            except Exception as exc:  # noqa: BLE001 -- next node
                last = exc
        else:
            raise RuntimeError(f"OpenSearch did not answer on {urls}: {last}")
        for hit in hits:
            found[hit["_id"]] = found.get(hit["_id"], 0) + 1
    return found


def collect(args) -> int:
    ledger = json.loads(LEDGER.read_text())
    client = _bus().r
    deadline, quiet_since = time.time() + args.drain_s, None
    began = time.time()
    while True:
        backlog = _backlog(client)
        if backlog:
            quiet_since = None
        elif quiet_since is None:
            quiet_since = time.time()
        # Quiet for longer than one hop: an empty group list between two services is not the end of the pipeline.
        if (quiet_since and time.time() - quiet_since >= 5.0) or time.time() >= deadline:
            break
        time.sleep(0.5)
    since = f"{int(ledger['started'] * 1000)}-0"
    token = re.compile(re.escape(args.tag) + r"-(\d+)-([ab])\b")
    syslog = re.compile(re.escape(args.tag) + r"-syslog-(\d+)-")
    macs = {device_mac(args.slot, i) for i in {s["i"] for s in ledger["sightings"]}}
    ips = {u["ip"] for u in ledger["units"]}
    topics: dict[str, dict[str, int]] = {t: {} for t in COUNTED}
    out: dict = {"drained": quiet_since is not None, "drain_s": round((quiet_since or time.time()) - began, 1),
                 "backlog": backlog, "topics": topics, "alerts": {}, "device_alerts": {}, "announcements": {},
                 "sightings_on_bus": {}, "incidents": {}, "entities": {}, "syslog": [], "timeline": {},
                 "deadletters": {}}

    def bump(counts: dict, key: str) -> None:
        counts[key] = counts.get(key, 0) + 1

    for topic in COUNTED:
        stamps = out["timeline"].setdefault(topic, [])
        for entry_id, fields in client.xrange(topic, min=since):
            text = fields.get("payload", "")
            stamps.append(int(entry_id.split("-")[0]))
            for key in {f"{m[0]}-{m[1]}" for m in token.findall(text)}:
                bump(topics[topic], key)
            if topic == "raw.events":
                m = syslog.search(text)
                if m:
                    out["syslog"].append(int(m.group(1)))
                    out["timeline"].setdefault("syslog", []).append(stamps[-1])
                elif '"inventory_diff"' in text and fields.get("key") in macs:
                    bump(out["announcements"], fields["key"])
                    out["timeline"].setdefault("announcements", []).append(stamps[-1])
            elif topic == "assets.updates":
                obs = json.loads(text)
                if obs.get("mac") in macs:
                    bump(out["sightings_on_bus"], f"{obs['mac']}|{obs['ip']}")
            elif topic == "alerts":
                alert = json.loads(text)
                mac = (alert.get("src_endpoint") or {}).get("mac")
                if alert.get("rule_id") == DEVICE_RULE and mac in macs:
                    ids = out["device_alerts"].setdefault(mac, [])
                    if alert["alert_id"] not in ids:
                        ids.append(alert["alert_id"])
                elif alert.get("rule_id") and token.search(alert["alert_id"]):
                    bump(out["alerts"], alert["alert_id"])
                if alert.get("rule_id"):    # WS-5 publishes to this topic too, without a rule_id
                    out["timeline"].setdefault("rule_alerts", []).append(stamps[-1])
            elif topic == "incidents":
                inc = json.loads(text)
                if inc.get("entity_value") in ips:
                    known = out["incidents"].setdefault(inc["entity_value"], {})
                    known[inc["incident_id"]] = max(known.get(inc["incident_id"], 0), inc["member_count"])
            elif topic == "entity.updates":
                value = json.loads(text).get("entity_value")
                if value in ips:
                    bump(out["entities"], value)
    for topic in DEADLETTERS:
        entries = client.xrange(f"{topic}.deadletter", min=since)
        if entries:
            out["deadletters"][topic] = len(entries)
    present = {int(f["n"]) for _, f in client.xrange(ledger["direct_stream"])}
    out["direct_lost"] = [n for n in ledger["direct_acked"] if n not in present]
    ids = [f"{args.tag}-{u['i']}-{k}" for u in ledger["units"] for k in "ab"]
    out["store"] = {
        "events": _opensearch("events-*", ids),
        "alerts": _opensearch("alerts-*", [f"{ROOT_RULE if i.endswith('a') else MAILBOX_RULE}:default:{i}"
                                           for i in ids] + [a for v in out["device_alerts"].values() for a in v]),
        "incidents": _opensearch("incidents-*", sorted(i for v in out["incidents"].values() for i in v))}
    for topic in COUNTED:
        client.xgroup_destroy(topic, PIN_GROUP)
    client.delete(ledger["direct_stream"])
    print(json.dumps({"ledger": ledger, "seen": out}))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("load", "collect"))
    parser.add_argument("--tag", required=True)
    parser.add_argument("--slot", type=int, required=True)
    parser.add_argument("--units-per-s", type=float, default=5.0)
    parser.add_argument("--devices-per-s", type=float, default=5.0)
    parser.add_argument("--drain-s", type=float, default=200.0)
    args = parser.parse_args()
    return load(args) if args.command == "load" else collect(args)


if __name__ == "__main__":
    sys.exit(main())
