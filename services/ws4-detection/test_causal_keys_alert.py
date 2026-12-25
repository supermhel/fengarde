"""ADR-012 WP 5: make_alert() carries `causal_keys` from the TRIGGER event only;
S2 (2026-12-02): `observed` only for an authenticated-channel sender (`siem.sender.auth`), never a peer ip.

Run: python services/ws4-detection/test_causal_keys_alert.py
"""
from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"
os.environ.pop("FENGARDE_WS1_DIRECT", None)

import main as ws4  # noqa: E402
from shared import causal_keys as ck  # noqa: E402

FAILS: list[str] = []
GUID_A = "11111111-2222-3333-4444-555555555555"
GUID_P = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def op(extra=None, siem_extra=None):
    ev = {
        "class_uid": 6005, "category_uid": 6, "activity_id": 5, "type_uid": 600505,
        "severity_id": 4, "time": 1750000000000, "status": "Success",
        "actor": {"user": {"name": "dba1"}},
        "dst_endpoint": {"hostname": "ora-core-01"},
        "siem": {"sector": "bank", "source_type": "oracle_db", "ingest_id": "bank-1", "tenant": "t1"},
    }
    if extra:
        ev["actor"].update(extra.get("actor", {}))
        for k, v in extra.items():
            if k != "actor":
                ev[k] = v
    if siem_extra:
        ev["siem"].update(siem_extra)
    return ev


def alert_for(ev):
    det = ws4.Detector()
    ev, matched, _ = det.process(ev)
    check(bool(matched), "bank_priv_op must match a rule")
    return ws4.make_alert(ev, matched[0], ev["siem"].get("score", 0))


def test_triage_is_always_new():
    """The event's own `triage` field, whoever put it there, never reaches the alert."""
    for theirs in ({"status": "closed", "note": "x", "updated_at": 9_999_999_999_999}, {"status": "new", "by": "x"}, "closed"):
        got = alert_for(op({"triage": theirs}))["triage"]
        check(got == {"status": "new"}, f"an event with triage {theirs!r}: the alert starts as new, got {got!r}")


def keyed():
    return op(
        {"actor": {"process": {"uid": GUID_A, "parent_process": {"uid": GUID_P}},
                   "session": {"uid": "3e7"}},
         "connection_info": {"uid": "98765"}},
        {"key_scope": {"host": "WS01", "sensor": "sensor-1"}, "sender": {"ip": "10.1.2.3"}},
    )


def run():
    # keyless: field absent
    a = alert_for(op())
    check("causal_keys" not in a, "keyless event: causal_keys must be absent")
    base_id = a["alert_id"]

    # keyed, no authenticated sender
    a = alert_for(keyed())
    ks = a.get("causal_keys") or []
    check(len(ks) == 4, f"expected 4 keys, got {ks!r}")
    check(all(set(k) == {"ns", "role", "h", "scope_trust"} for k in ks), "key shape ns/role/h/scope_trust")
    check({(k["ns"], k["role"]) for k in ks} ==
          {("proc", "self"), ("proc", "parent"), ("logon", "self"), ("flow", "self")}, "ns/role set")
    check(all(k["scope_trust"] == "asserted" for k in ks), "no auth: asserted")
    want = ck.key_hash("t1", "proc", "", "WS01", GUID_A)
    check(any(k["ns"] == "proc" and k["role"] == "self" and k["h"] == want for k in ks),
          "no auth: proc hash excludes sender, scoped to host")
    flow = [k for k in ks if k["ns"] == "flow"]
    check(bool(flow) and flow[0]["h"] == ck.key_hash("t1", "flow", "", '["sensor-1","WS01"]', "98765"),
          "flow scoped to sensor")
    off_hashes = [k["h"] for k in ks]

    # alert_id unchanged by keys; redelivery stable
    check(a["alert_id"] == base_id, "alert_id unchanged by causal keys")
    check(alert_for(keyed())["causal_keys"] == ks, "redelivery: identical causal_keys")

    # ADR-012 S2: the retired FENGARDE_WS1_DIRECT changes NOTHING (a peer ip is never an identity)
    os.environ["FENGARDE_WS1_DIRECT"] = "1"
    try:
        ks_flag = alert_for(keyed())["causal_keys"]
        check(all(k["scope_trust"] == "asserted" for k in ks_flag), "S2: WS1_DIRECT=1 + sender ip, no auth: asserted")
        check([k["h"] for k in ks_flag] == off_hashes, "S2: WS1_DIRECT=1 leaves the hashes exactly as without it")
        gw = keyed()
        gw["siem"]["sender"] = {"ip": "172.21.0.1"}   # the Docker Desktop gateway B8 measured for every sender
        check(all(k["scope_trust"] == "asserted" for k in alert_for(gw)["causal_keys"]),
              "S2: gateway-stamped sender ip with WS1_DIRECT=1: asserted")
    finally:
        os.environ.pop("FENGARDE_WS1_DIRECT", None)

    def authed(sid, method="token", ip="172.21.0.1"):
        e = keyed()
        e["siem"]["sender"] = {"ip": ip, "auth": {"method": method, "id": sid}}
        return e

    # authenticated channel marker (per-sender token) -> observed, sender identity in the hash
    a2 = alert_for(authed("host-a"))
    ks2 = a2["causal_keys"]
    check(len(ks2) == 4 and all(k["scope_trust"] == "observed" for k in ks2), f"S2: token auth: observed, got {ks2!r}")
    check(any(k["ns"] == "proc" and k["role"] == "self"
              and k["h"] == ck.key_hash("t1", "proc", '["token","host-a"]', "WS01", GUID_A) for k in ks2),
          "S2: hash matches helper with sender = canonical JSON [method, id]")
    check(set(k["h"] for k in ks2).isdisjoint(off_hashes), "S2: observed hashes differ from the asserted ones")
    check(a2["alert_id"] == base_id, "S2: alert_id unchanged by trust")
    b = alert_for(authed("host-b"))["causal_keys"]
    check(set(k["h"] for k in b).isdisjoint(k["h"] for k in ks2),
          "S2: two senders behind the SAME gateway ip with different tokens never share a key")
    check([k["h"] for k in alert_for(authed("host-a", ip="10.9.9.9"))["causal_keys"]] == [k["h"] for k in ks2],
          "S2: the same authenticated sender from another address keeps its keys (the ip is not the identity)")
    # S2-M: the two client-certificate methods ws1 verifies are accepted, each its own identity (the method is hashed)
    for method in ("mtls", "syslog_tls"):
        got = alert_for(authed("host-a", method=method))["causal_keys"]
        check(len(got) == 4 and all(k["scope_trust"] == "observed" for k in got)
              and set(k["h"] for k in got).isdisjoint(k["h"] for k in ks2)
              and any(k["ns"] == "proc" and k["role"] == "self"
                      and k["h"] == ck.key_hash("t1", "proc", json.dumps([method, "host-a"], separators=(",", ":")),
                                                "WS01", GUID_A) for k in got),
              f"S2-M: method {method}: observed, hashed with [method, id], distinct from the token identity")
    for label, ev in (("unaccepted method proxy_mtls (no ws1 listener verifies it)",
                       authed("host-a", method="proxy_mtls")),
                      ("unknown method", authed("host-a", method="shared")),
                      ("empty id", authed("  ")),
                      ("non-string id", authed(7)),
                      ("auth not a dict", (lambda e: (e["siem"]["sender"].__setitem__("auth", "token:host-a"), e)[1])(
                          keyed()))):
        got = alert_for(ev)["causal_keys"]
        check(all(k["scope_trust"] == "asserted" for k in got) and [k["h"] for k in got] == off_hashes,
              f"S2: {label}: asserted with the unbound hashes, got {got!r}")
    nos = keyed()
    del nos["siem"]["sender"]
    check(all(k["scope_trust"] == "asserted" for k in alert_for(nos)["causal_keys"]), "no sender: asserted")

    # no scope -> no key (fail closed)
    ev = keyed()
    del ev["siem"]["key_scope"]
    check("causal_keys" not in alert_for(ev), "no key_scope: no keys")

    # flow without host: scope falls back to sender ip, then source, else no key
    def flow_ev(sender):
        e = op({"connection_info": {"uid": "555"}}, {"key_scope": {"sensor": "suricata"}})
        if sender:
            e["siem"]["sender"] = sender
        return e

    def fh(e):
        return [k["h"] for k in (alert_for(e).get("causal_keys") or []) if k["ns"] == "flow"]

    h1, h2 = fh(flow_ev({"ip": "10.0.0.1"})), fh(flow_ev({"ip": "10.0.0.2"}))
    check(len(h1) == 1 and len(h2) == 1 and h1 != h2, "same flow_id, no host, different senders -> different hashes")
    sa, sb = fh(flow_ev({"source": "a"})), fh(flow_ev({"source": "b"}))
    check(len(sa) == 1 and len(sb) == 1 and sa != sb, "sender.source fallback")
    check(fh(flow_ev(None)) == [], "same flow_id, no host, no sender -> no flow key")

    # Review L3: a flow without host from an AUTHENTICATED sender is scoped by the credential, not the peer ip, so a
    # Zeek sensor whose address changes (gateway, DHCP, dual-homed) keeps its flow key. Unbound events keep the ip.
    def tok(sid, ip):
        return {"ip": ip, "auth": {"method": "token", "id": sid}}

    za, zb = fh(flow_ev(tok("zeek-1", "10.0.0.1"))), fh(flow_ev(tok("zeek-1", "172.21.0.1")))
    check(len(za) == 1 and za == zb, f"L3: same token sender from two addresses -> same flow key, got {za!r} {zb!r}")
    zc = fh(flow_ev(tok("zeek-2", "10.0.0.1")))
    check(len(zc) == 1 and zc != za, "L3: two token senders behind one address -> different flow keys")
    check(h1 != h2, "L3: unbound flow keys still differ by peer ip (fallback unchanged)")
    fk = [k for k in alert_for(flow_ev(tok("zeek-1", "10.0.0.9")))["causal_keys"] if k["ns"] == "flow"]
    check(len(fk) == 1 and fk[0]["scope_trust"] == "observed", f"L3: bound flow key is observed, got {fk!r}")
    hosted = op({"connection_info": {"uid": "555"}}, {"key_scope": {"sensor": "suricata", "host": "h1"}})
    hosted["siem"]["sender"] = tok("zeek-1", "10.0.0.1")
    zs = json.dumps(["token", "zeek-1"], separators=(",", ":"))
    check(fh(hosted) == [ck.key_hash("t1", "flow", zs, json.dumps(["suricata", "h1"], separators=(",", ":")), "555")],
          "L3: a record host still comes first when bound")
    check(za == [ck.key_hash("t1", "flow", zs, json.dumps(["suricata", zs], separators=(",", ":")), "555")],
          f"L3: bound qualifier is the canonical sender, got {za!r}")

    # agent session: declared; scope = (runtime, sender qualifier) (S12 + review SF1)
    def agent_ev(runtime="agent-rt", sender=None, sensor="mcp_agent", session="sess-1"):
        ks = {"sensor": sensor, "runtime": runtime} if runtime is not None else {"sensor": sensor}
        extra = {"key_scope": ks}
        if sender is not None:
            extra["sender"] = sender
        return op({"unmapped": {"mcp": {"session_id": session}}}, extra)

    def agent_keys(e):
        return [x for x in alert_for(e).get("causal_keys") or [] if x["ns"] == "agent"]

    k = agent_keys(agent_ev(sender={"ip": "10.9.9.1"}))
    check(len(k) == 1 and k[0]["scope_trust"] == "declared", f"agent declared: {k!r}")
    check(k and k[0]["h"] == ck.key_hash("t1", "agent", "", '["agent-rt","10.9.9.1"]', "sess-1"),
          "agent scope = canonical JSON [runtime, sender ip]")
    # the agent scope is never the host; a runtime alone (no sender) is no key (fail closed)
    host_only = op({"unmapped": {"mcp": {"session_id": "sess-1"}}},
                   {"key_scope": {"host": "agent-rt"}, "sender": {"ip": "10.9.9.1"}})
    check(not agent_keys(host_only), "agent session with a host but no runtime -> no agent key")
    check(not agent_keys(agent_ev()), "runtime but no sender ip/source -> no agent key (fail closed)")
    check(not agent_keys(agent_ev(sensor="sysmon", sender={"ip": "10.9.9.1"})),
          "a runtime stamped by another sensor than mcp_agent -> no agent key")
    ko = agent_keys(agent_ev(runtime="other-rt", sender={"ip": "10.9.9.1"}))
    check(len(ko) == 1 and len(k) == 1 and ko[0]["h"] != k[0]["h"], "same session id, different runtime -> different agent key")
    # SF1 NEGATIVE: two hosts running the same agent with the same session string never share a key
    k2 = agent_keys(agent_ev(sender={"ip": "10.9.9.2"}))
    check(len(k2) == 1 and len(k) == 1 and k2[0]["h"] != k[0]["h"],
          "same runtime + session from two sender hosts -> different agent keys (no cross-host link)")
    sa, sb = agent_keys(agent_ev(sender={"source": "gw-a"})), agent_keys(agent_ev(sender={"source": "gw-b"}))
    check(len(sa) == 1 and len(sb) == 1 and sa[0]["h"] != sb[0]["h"], "no sender ip: sender.source qualifies")
    os.environ["FENGARDE_WS1_DIRECT"] = "1"
    try:
        kd = agent_keys(agent_ev(sender={"ip": "10.9.9.1"}))
        check(len(kd) == 1 and kd[0]["scope_trust"] == "declared", f"an agent key stays declared when bound: {kd!r}")
    finally:
        os.environ.pop("FENGARDE_WS1_DIRECT", None)

    # size bound: 7 candidates -> 6
    import causal_alert
    check(causal_alert.MAX_KEYS == 6, "MAX_KEYS is 6")
    orig = causal_alert._candidates
    try:
        causal_alert._candidates = lambda ev: [("proc", "self", GUID_A[:-1] + str(i), "WS01") for i in range(7)]
        out = causal_alert.build_causal_keys(keyed())
        check(len(out) == 6, f"7 candidates must cap at 6, got {len(out)}")
    finally:
        causal_alert._candidates = orig

    # event not mutated; JSON-serialisable
    ev = keyed()
    snap = copy.deepcopy(ev)
    causal_alert.build_causal_keys(ev)
    check(ev == snap, "event not mutated")
    json.dumps(alert_for(keyed()))


test_triage_is_always_new()
run()
if FAILS:
    print("[FAIL] causal keys alert tests:")
    for f in FAILS:
        print("  -", f)
    sys.exit(1)
print("[OK] ws4 causal_keys alert tests PASS")
