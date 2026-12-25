"""ADR-012 WP 2: WS-2 copies ws1 meta.shipper_ip / meta.source onto siem.sender.

The sender is the authenticated-sender part of a causal key hash, so it must
come ONLY from ws1's meta (never from the record body), be absent when meta
lacks it, and the event must still validate against Contract A.

ADR-012 S2 integrity: ``meta.sender_auth`` is copied only with ws1's HMAC
(``meta.sender_auth_sig`` under ``FENGARDE_SENDER_AUTH_KEY``); a value written
onto the bus without it, with another key, or moved onto another record is dropped.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"
KEY = "test-sender-auth-key-0123456789-abcdef"  # >= 32 characters
os.environ["FENGARDE_SENDER_AUTH_KEY"] = KEY

import main as ws2  # noqa: E402
from shared import sender_auth  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


LINE = ("Jun 10 13:55:36 db01 sshd[2154]: Failed password for invalid user "
        "admin from 203.0.113.5 port 51000 ssh2")


def signed(meta, key=KEY, source_type="linux_ssh", raw=LINE):
    """meta with ws1's signature over its sender_auth (what the ws1 HTTP listener writes)."""
    auth = meta["sender_auth"]
    sig = sender_auth.sign(key.encode(), auth["method"], auth["id"], meta, source_type, raw)
    return {**meta, "sender_auth_sig": sig}


def run(meta):
    raw = {"source_type": "linux_ssh", "raw": LINE, "meta": meta}
    event, errors = ws2.normalize_one(raw)
    check(event is not None, f"event produced for meta={meta}")
    check(not errors, f"event validates for meta={meta}: {errors}")
    return event or {}


def main():
    ev = run({"received_at": 1700000000, "ingest_id": "s1", "shipper_ip": "10.1.2.3", "source": "plc-line-3"})
    check(ev.get("siem", {}).get("sender") == {"ip": "10.1.2.3", "source": "plc-line-3"},
          f"sender copied from meta, got {ev.get('siem', {}).get('sender')}")

    ev = run({"received_at": 1700000000, "ingest_id": "s2", "shipper_ip": "10.1.2.3"})
    check(ev["siem"].get("sender") == {"ip": "10.1.2.3"}, "ip only: no invented source key")

    ev = run({"received_at": 1700000000, "ingest_id": "s3", "source": "label-only"})
    check(ev["siem"].get("sender") == {"source": "label-only"}, "source only: no invented ip key")

    ev = run({"received_at": 1700000000, "ingest_id": "s4"})
    check("sender" not in ev["siem"], "meta without shipper_ip/source: siem.sender absent")

    # a line with a full date of its own: without one, a record without meta has no time and gives no event
    raw = {"source_type": "generic_syslog", "raw": "<86>1 2023-11-14T22:13:20Z web01 sudo 812 - - alice : USER=root"}
    ev, errors = ws2.normalize_one(raw)
    check(ev is not None and "sender" not in ev["siem"], "no meta at all: siem.sender absent")

    for bad in (None, "", 42, ["10.0.0.1"], {"x": 1}):
        ev = run({"received_at": 1700000000, "ingest_id": "s5", "shipper_ip": bad, "source": bad})
        check("sender" not in ev["siem"], f"unusable meta values {bad!r} give no sender")

    ev = run({"received_at": 1700000000, "ingest_id": "s6", "shipper_ip": "10.0.0.9", "source": "ev\x1b[31mil\x07"})
    src = ev["siem"].get("sender", {}).get("source", "")
    check("\x1b" not in src and "\x07" not in src, f"sender.source sanitized, got {src!r}")

    # the record body can never choose the sender
    raw = {"source_type": "linux_ssh", "raw": LINE, "siem": {"sender": {"ip": "6.6.6.6"}},
           "shipper_ip": "6.6.6.6", "meta": {"received_at": 1700000000, "ingest_id": "s7"}}
    ev, _ = ws2.normalize_one(raw)
    check(ev is not None and "sender" not in ev["siem"], "body-supplied sender fields are ignored")

    # ADR-012 S2: meta.sender_auth (ws1's authenticated-channel marker) -> siem.sender.auth, from meta ONLY
    ev = run(signed({"received_at": 1700000000, "ingest_id": "a1", "shipper_ip": "172.21.0.1",
                     "sender_auth": {"method": "token", "id": "host-a"}}))
    check(ev["siem"].get("sender") == {"ip": "172.21.0.1", "auth": {"method": "token", "id": "host-a"}},
          f"S2: sender_auth copied from meta, got {ev['siem'].get('sender')}")
    check(not ws2.validate(ev), f"S2: event with siem.sender.auth validates: {ws2.validate(ev)}")
    ev = run(signed({"received_at": 1700000000, "ingest_id": "a2", "sender_auth": {"method": "token", "id": "host-a"}}))
    check(ev["siem"].get("sender") == {"auth": {"method": "token", "id": "host-a"}}, "S2: auth without an ip")
    for bad in (None, "token:host-a", {"method": "token"}, {"id": "host-a"}, {"method": "token", "id": ""},
                {"method": 1, "id": "host-a"}, {"method": "token", "id": "x" * 129}):
        meta = {"received_at": 1700000000, "ingest_id": "a3", "shipper_ip": "10.0.0.1", "sender_auth": bad}
        if isinstance(bad, dict) and isinstance(bad.get("method"), str) and isinstance(bad.get("id"), str):
            meta = signed(meta)  # signed but unusable: still not copied
        ev = run(meta)
        check(ev["siem"].get("sender") == {"ip": "10.0.0.1"}, f"S2: unusable sender_auth {bad!r} is not copied")
    raw = {"source_type": "linux_ssh", "raw": LINE, "sender_auth": {"method": "token", "id": "forged"},
           "siem": {"sender": {"auth": {"method": "token", "id": "forged"}}},
           "meta": {"received_at": 1700000000, "ingest_id": "a4", "shipper_ip": "10.0.0.1"}}
    ev, _ = ws2.normalize_one(raw)
    check(ev is not None and "auth" not in ev["siem"].get("sender", {}),
          "S2: a body-supplied sender_auth / siem.sender.auth is ignored")

    # S2 integrity: only a value ws1 signed for THIS record under THIS key is copied
    good = {"received_at": 1700000000, "ingest_id": "i1", "tenant_id": "t1", "shipper_ip": "10.0.0.1",
            "sender_auth": {"method": "token", "id": "host-a"}}
    ok = signed(good)
    ev = run(ok)
    check(ev["siem"].get("sender", {}).get("auth") == {"method": "token", "id": "host-a"},
          f"integrity: a genuine signed sender_auth is copied, got {ev['siem'].get('sender')}")
    before = ws2.SENDER_AUTH_STATS["sender_auth_rejected"]
    before_unkeyed = ws2.SENDER_AUTH_STATS["sender_auth_unkeyed"]
    forged = {
        "no signature (written onto the bus directly)": dict(good),
        "signed with another key": signed(good, key="another-key-that-is-long-enough-0123456"),
        "signature of host-a, id changed to host-b": {**ok, "sender_auth": {"method": "token", "id": "host-b"}},
        "method changed": {**ok, "sender_auth": {"method": "cert", "id": "host-a"}},
        "ingest_id changed": {**ok, "ingest_id": "i2"},
        "tenant_id changed": {**ok, "tenant_id": "t2"},
        "received_at changed": {**ok, "received_at": 1700000001},
        "signature for another record": signed(good, raw=LINE.replace("admin", "root")),
        "signature for another source_type": signed(good, source_type="generic_syslog"),
        "signature truncated": {**ok, "sender_auth_sig": ok["sender_auth_sig"][:32]},
        "signature not a string": {**ok, "sender_auth_sig": 7},
        "signature upper-cased": {**ok, "sender_auth_sig": ok["sender_auth_sig"].upper()},
        "signature of 64 non-ASCII characters": {**ok, "sender_auth_sig": "\u00e9" * 64},
        "signature of 64 non-hex characters": {**ok, "sender_auth_sig": "z" * 64},
    }
    for label, meta in forged.items():
        ev = run(meta)
        check(ev["siem"].get("sender") == {"ip": "10.0.0.1"}, f"integrity: {label}: not copied, got {ev['siem'].get('sender')}")
    check(ws2.SENDER_AUTH_STATS["sender_auth_rejected"] - before == len(forged),
          "integrity: every dropped sender_auth is counted (sender_auth_rejected)")
    check(ws2.SENDER_AUTH_STATS["sender_auth_unkeyed"] == before_unkeyed,
          "counter split: with a usable key, a bad signature never counts as sender_auth_unkeyed")
    ev, _ = ws2.normalize_one({"source_type": "linux_ssh", "raw": LINE.replace("admin", "root"), "meta": ok})
    check(ev is not None and "auth" not in ev["siem"].get("sender", {}),
          "integrity: a genuine meta replayed onto another record is not copied")
    for label, value in (("unset", None), ("shorter than 32 characters", "k" * 31),
                         ("fewer than 8 distinct characters", "abcdefg" * 6)):
        if value is None:
            os.environ.pop("FENGARDE_SENDER_AUTH_KEY", None)
        else:
            os.environ["FENGARDE_SENDER_AUTH_KEY"] = value
        try:
            rejected0 = ws2.SENDER_AUTH_STATS["sender_auth_rejected"]
            unkeyed0 = ws2.SENDER_AUTH_STATS["sender_auth_unkeyed"]
            ev = run(signed(good, key=value or KEY) if value else ok)
            check(ev["siem"].get("sender") == {"ip": "10.0.0.1"},
                  f"integrity: ws2 key {label}: nothing is copied (fail closed), got {ev['siem'].get('sender')}")
            check(ws2.SENDER_AUTH_STATS["sender_auth_unkeyed"] - unkeyed0 == 1
                  and ws2.SENDER_AUTH_STATS["sender_auth_rejected"] == rejected0,
                  f"counter split: ws2 key {label}: counted as sender_auth_unkeyed, not as sender_auth_rejected")
            ev, _ = ws2.normalize_one({"source_type": "linux_ssh", "raw": LINE,
                                       "meta": {"received_at": 1700000000, "ingest_id": "u0"}})
            check(ws2.SENDER_AUTH_STATS["sender_auth_unkeyed"] - unkeyed0 == 1,
                  f"counter split: ws2 key {label}: an event without sender_auth counts nothing")
        finally:
            os.environ["FENGARDE_SENDER_AUTH_KEY"] = KEY

    # review #283 finding 1: ws1 signs the record as received; an adapter (Docker json-file, Fluent Bit journald /
    # winevtlog, Winlogbeat) rewrites source_type and raw before parsing, and the sender id must survive that
    from adapters import adapt_record, docker_json, fluentbit_journald, fluentbit_winevtlog, winlogbeat  # noqa: PLC0415
    shapes = (("docker_json", "generic_syslog", docker_json.FIXTURE),
              ("fluentbit_journald", "generic_syslog", fluentbit_journald.FIXTURE),
              ("fluentbit_winevtlog", "windows_eventlog", fluentbit_winevtlog.FIXTURE),
              ("winlogbeat", "windows_eventlog", winlogbeat.FIXTURE))
    for i, (name, st, rec) in enumerate(shapes):
        meta = {"received_at": 1673963483, "ingest_id": f"ad{i}", "tenant_id": "default", "shipper_ip": "10.0.0.1",
                "sender_auth": {"method": "token", "id": "host-a"}}
        payload = {"source_type": st, "raw": dict(rec), "meta": signed(meta, source_type=st, raw=rec)}
        adapted = adapt_record(payload)
        check(adapted is not payload and (adapted["source_type"], adapted["raw"]) != (st, rec),
              f"adapter shape {name}: the adapter rewrites the record (else this case proves nothing)")
        before = ws2.SENDER_AUTH_STATS["sender_auth_rejected"]
        ev, errors = ws2.normalize_one(payload)
        check(ev is not None and not errors, f"adapter shape {name}: event produced and valid: {errors[:1]}")
        check((ev or {}).get("siem", {}).get("sender", {}).get("auth") == {"method": "token", "id": "host-a"},
              f"adapter shape {name}: a genuine signed record keeps its sender id, got {(ev or {}).get('siem')}")
        check(ws2.SENDER_AUTH_STATS["sender_auth_rejected"] == before,
              f"adapter shape {name}: a genuine record is not counted as rejected")
        other = shapes[(i + 1) % len(shapes)]
        moved = {"source_type": st, "raw": dict(rec), "meta": signed(meta, source_type=other[1], raw=other[2])}
        ev, _ = ws2.normalize_one(moved)
        check(ev is not None and "auth" not in ev["siem"].get("sender", {}),
              f"adapter shape {name}: a signature for another record is still dropped")

    # review L1 (PR #245): a sender block a PARSER put on the event never survives; meta is the only source
    planted = {"ip": "6.6.6.6", "auth": {"method": "token", "id": "planted-by-parser"}}
    # end to end: a parser that plants siem.sender (with an auth marker) on plain syslog input, run by normalize_one
    import parsers  # noqa: PLC0415
    p = parsers._REGISTRY["linux_ssh"]
    real = p.parse

    def planting(*a, **kw):
        ev = real(*a, **kw)
        if isinstance(ev, dict):
            ev.setdefault("siem", {})["sender"] = {"ip": "6.6.6.6", "auth": {"method": "token", "id": "planted"}}
        return ev

    p.parse = planting
    try:
        ev, _ = ws2.normalize_one({"source_type": "linux_ssh", "raw": LINE,
                                  "meta": {"received_at": 1700000000, "ingest_id": "l0"}})
    finally:
        p.parse = real
    check(ev is not None and "sender" not in ev["siem"],
          f"L1: a parser-planted siem.sender(.auth) does not survive normalize_one, got {(ev or {}).get('siem')}")
    ev_in = {"siem": {"sender": dict(planted)}, "time": 1}
    ws2._stamp_sender(ev_in, {"source_type": "generic_syslog", "raw": "x",
                              "meta": {"received_at": 1700000000, "ingest_id": "l1"}})
    check("sender" not in ev_in["siem"], f"L1: a parser-made siem.sender is dropped when meta has none, got {ev_in}")
    ev_in = {"siem": {"sender": dict(planted)}, "time": 1}
    ws2._stamp_sender(ev_in, {"source_type": "generic_syslog", "raw": "x"})
    check("sender" not in ev_in["siem"], "L1: ... and when there is no meta at all")
    ev_in = {"siem": {"sender": dict(planted)}, "time": 1}
    ws2._stamp_sender(ev_in, {"meta": {"shipper_ip": "10.0.0.1"}})
    check(ev_in["siem"].get("sender") == {"ip": "10.0.0.1"}, f"L1: ... and meta fully replaces it, got {ev_in}")

    # Contract A: the ADR-012 additive optional fields validate; wrong types do not;
    # an event without them (every old fixture) still validates.
    base, _ = ws2.normalize_one({"source_type": "linux_ssh", "raw": LINE,
                                 "meta": {"received_at": 1700000000, "ingest_id": "s8"}})
    check(base is not None and not ws2.validate(base), "event without ADR-012 fields validates")
    rich = {**base, "actor": {**base.get("actor", {}),
                              "process": {"name": "cmd.exe", "pid": 4, "uid": "3b1f2c4d-5e6a-7b8c-9d0e-1f2a3b4c5d6e",
                                          "parent_process": {"uid": "x", "pid": 1, "name": "p"}},
                              "session": {"uid": "3e7"}},
            "connection_info": {"uid": "1234"},
            "siem": {**base["siem"], "key_scope": {"host": "h", "sensor": "s"}, "sender": {"ip": "1.2.3.4", "source": "x"}}}
    check(not ws2.validate(rich), f"ADR-012 fields validate: {ws2.validate(rich)}")
    bad = {**rich, "connection_info": {"uid": 1234}}
    check(bool(ws2.validate(bad)), "connection_info.uid must be a string")
    bad = {**rich, "siem": {**rich["siem"], "sender": {"ip": 5}}}
    check(bool(ws2.validate(bad)), "siem.sender.ip must be a string")

    if FAILS:
        print(f"\n[FAIL] ws2 sender stamp: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] ws2 siem.sender stamp tests PASS")


if __name__ == "__main__":
    main()
