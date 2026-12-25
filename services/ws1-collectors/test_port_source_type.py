"""Per-port declared source_type + HTTP text-line ingest -- zero infrastructure.

Pins the two ingest features of ``wp/ws1-port-source-type``:

1. ``SYSLOG_EXTRA_LISTENERS`` (``collectors/extra_listeners.py``):
   * the env grammar, every bad spec refused with the entry named;
   * only text-line types are declarable, and ws1's frozen list equals ws2's
     ``parsers.TEXT_LINE_SOURCE_TYPES`` (drift fails here);
   * every line on an extra UDP/TCP port carries the declared type, the main
     ports keep ``generic_syslog``;
   * extra listeners share the main dispatcher (token buckets, counters, spool:
     only the owner drains it), counted per declared type on /metrics;
   * a refused spec or a failed bind is a 503 on /health, never silent.
2. WS-2: a line its DECLARED text parser declines is handled as an
   unidentified syslog line (sniff, then generic_syslog), counted, instead of
   dead-lettering; nothing else changes (generic_syslog, JSON-shaped raw,
   structured types, raising parsers). Negative control: without the fallback
   the same line dead-letters.
3. HTTP ``/v1/ingest`` with a text-line type: ``message``/``raw``/``line`` or a
   bare string become ``raw`` (was: the object, so every record dead-lettered
   after a 202); a record with no line makes the request a 422 with nothing
   produced; only records WS-2's adapters WILL rewrite pass through as objects
   (``adapter_mirror`` is drift-checked against ``adapt_record`` itself), every
   other journald/Docker-keyed object is unwrapped, so no 200 is followed by a
   dead-letter; one line of at most 64 KiB per record; the 422 error list is
   built for 20 records at most; a per-sender signature covers the unwrapped
   line.
4. End to end: a line on an extra port goes ws1 -> raw.events -> WS-2 -> the
   declared parser on one memory bus.
"""
from __future__ import annotations

import http.client
import importlib.util
import json
import os
import socket
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
WS2 = SERVICES / "ws2-normalization"
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"

import main as ws1  # noqa: E402
from shared.bus import Bus  # noqa: E402
from shared import sender_auth  # noqa: E402
from collectors.extra_listeners import (  # noqa: E402
    ENV_VAR, MAX_EXTRA_LISTENERS, ListenerSpec, build_listener, parse_extra_listeners)
from collectors.adapter_mirror import ADAPTER_SOURCE_TYPES, ws2_adapts  # noqa: E402
from collectors.http_json_collector import (  # noqa: E402
    MAX_REPORTED_ERRORS, MAX_TEXT_LINE_BYTES, HttpJsonCollector, REGISTERED_SOURCE_TYPES,
    text_line_errors, text_line_raw)
from collectors.syslog_dispatch import SyslogDispatcher  # noqa: E402
from collectors.syslog_tcp_server import SyslogTCPServer  # noqa: E402
from collectors.syslog_udp_server import SyslogUDPServer  # noqa: E402
from collectors.spool import BoundedSpool  # noqa: E402
from collectors.text_line_types import TEXT_LINE_SOURCE_TYPES  # noqa: E402

sys.path.insert(0, str(WS2))
_spec = importlib.util.spec_from_file_location("ws2_main_port_source_type", WS2 / "main.py")
assert _spec is not None and _spec.loader is not None
ws2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ws2)
import parsers as ws2_parsers  # noqa: E402
from adapters import ADAPTERS, adapt_record, docker_json, fluentbit_journald  # noqa: E402

FAILS: list[str] = []
TOKEN = "test-ingest-token-port-source-type"
SSH_FAIL = "<38>Dec  9 10:00:00 bastion01 sshd[4242]: Failed password for invalid user admin from 198.51.100.7 port 51000 ssh2"
SSH_CLOSED = "<38>Dec  9 10:00:01 bastion01 sshd[4242]: Connection closed by 198.51.100.7 port 51000 [preauth]"
APP_LINE = "<14>Dec  9 10:00:02 bastion01 cron[77]: (root) CMD (run-parts /etc/cron.hourly)"
META = {"received_at": 1765274400, "ingest_id": "11111111-2222-3333-4444-555555555555"}


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class _Log:
    def __init__(self):
        self.lines = []

    def _rec(self, level, msg, **kw):
        self.lines.append((level, msg, kw))

    def info(self, msg, **kw):
        self._rec("info", msg, **kw)

    def warn(self, msg, **kw):
        self._rec("warn", msg, **kw)

    def error(self, msg, **kw):
        self._rec("error", msg, **kw)


def _free_port(kind) -> int:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait(pred, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


def _udp_send(port, line):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(line.encode(), ("127.0.0.1", port))
    finally:
        s.close()


def _tcp_send(port, line):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(line.encode() + b"\n")


def _post(hostport, path, body: bytes, token: str = TOKEN):
    conn = http.client.HTTPConnection(hostport, timeout=10)
    try:
        conn.request("POST", path, body=body, headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, (json.loads(data) if data else {})
    finally:
        conn.close()


def _expect_refused(spec, needle, **kw):
    try:
        parse_extra_listeners(spec, **kw)
    except ValueError as exc:
        check(needle in str(exc), f"spec {spec!r}: error {str(exc)!r} lacks {needle!r}")
        return
    check(False, f"spec {spec!r} must be refused")


def test_env_parsing():
    check(parse_extra_listeners(None) == (), "unset env must mean no extra listeners")
    check(parse_extra_listeners("   ") == (), "blank env must mean no extra listeners")
    got = parse_extra_listeners(" 5516/udp=linux_ssh , 5517/TCP=cisco_asa,5516/tcp=generic_syslog ")
    check(got == (ListenerSpec(5516, "udp", "linux_ssh"), ListenerSpec(5517, "tcp", "cisco_asa"),
                  ListenerSpec(5516, "tcp", "generic_syslog")), f"good spec parsed wrong: {got}")
    check(got[0].label == "5516/udp", f"label wrong: {got[0].label}")
    _expect_refused("5516/udp=linux_ssh,", "entry 2 is empty")
    _expect_refused(",5516/udp=linux_ssh", "entry 1 is empty")
    _expect_refused("5516/udp", "not PORT/PROTO=SOURCE_TYPE")
    _expect_refused("5516=linux_ssh", "not PORT/PROTO=SOURCE_TYPE")
    _expect_refused("udp/5516=linux_ssh", "not PORT/PROTO=SOURCE_TYPE")
    _expect_refused("5516/udp=linux\n_ssh", "not PORT/PROTO=SOURCE_TYPE")
    _expect_refused("5516/udp=linux ssh", "not PORT/PROTO=SOURCE_TYPE")
    _expect_refused("0/udp=linux_ssh", "port must be 1-65535")
    _expect_refused("65536/udp=linux_ssh", "port must be 1-65535")
    _expect_refused("5516/sctp=linux_ssh", "protocol must be one of")
    _expect_refused("5516/udp=windows_eventlog", "not a text-line source type")
    _expect_refused("5516/udp=no_such_parser", "not a text-line source type")
    _expect_refused("5516/udp=linux_ssh,5516/udp=cef", "declared twice")
    _expect_refused("5514/udp=linux_ssh", "already used by a main ws1 listener", reserved=[(5514, "udp")])
    many = ",".join(f"{6000 + i}/udp=linux_ssh" for i in range(MAX_EXTRA_LISTENERS + 1))
    _expect_refused(many, "the limit is")
    check(len(parse_extra_listeners(",".join(f"{6000 + i}/udp=linux_ssh" for i in range(MAX_EXTRA_LISTENERS))))
          == MAX_EXTRA_LISTENERS, "exactly MAX_EXTRA_LISTENERS must be accepted")
    # the same port on the other protocol is a different socket: allowed even when the main one is reserved
    check(parse_extra_listeners("5514/tcp=linux_ssh", reserved=[(5514, "udp")])[0].proto == "tcp",
          "5514/tcp must be allowed when only 5514/udp is reserved")


def test_allowlist_matches_ws2():
    ws2_text = set(ws2_parsers.TEXT_LINE_SOURCE_TYPES)
    check(set(TEXT_LINE_SOURCE_TYPES) == ws2_text,
          f"ws1 TEXT_LINE_SOURCE_TYPES drifted from ws2: only-ws1={sorted(set(TEXT_LINE_SOURCE_TYPES) - ws2_text)} "
          f"only-ws2={sorted(ws2_text - set(TEXT_LINE_SOURCE_TYPES))}")
    # What a syslog port can be declared as, HTTP ingest accepts too.
    check(set(TEXT_LINE_SOURCE_TYPES) <= set(REGISTERED_SOURCE_TYPES),
          f"text-line types refused over HTTP: {sorted(set(TEXT_LINE_SOURCE_TYPES) - set(REGISTERED_SOURCE_TYPES))}")
    for st in sorted(ws2_text):
        p = ws2_parsers.get_parser(st)
        # TEXT_LINE is honest: a JSON object in raw is not this parser's input
        check(p.parse({"source_type": st, "raw": {"message": SSH_FAIL}, "meta": dict(META)}) is None,
              f"{st} claims TEXT_LINE but parses a dict raw")
    for st, p in ws2_parsers._REGISTRY.items():
        if st not in ws2_text:
            check(not getattr(p, "TEXT_LINE", False), f"{st}: TEXT_LINE set but missing from the set")


def test_stamping_and_shared_dispatch():
    bus = Bus()
    spool_dir = Path(os.environ.get("TMPDIR", os.environ.get("TEMP", "."))) / f"pst-spool-{os.getpid()}"
    spool_dir.mkdir(parents=True, exist_ok=True)
    spool = BoundedSpool(str(spool_dir / "s.jsonl"), max_bytes=1 << 20)
    main_udp = SyslogUDPServer(bus, host="127.0.0.1", port=0, spool=spool)
    extra_udp = SyslogUDPServer(bus, host="127.0.0.1", port=0, dispatcher=main_udp.dispatcher,
                                source_type="linux_ssh")
    extra_tcp = SyslogTCPServer(bus, host="127.0.0.1", port=0, dispatcher=main_udp.dispatcher,
                                source_type="cisco_asa")
    for s in (main_udp, extra_udp, extra_tcp):
        s.start()
    try:
        check(main_udp._spool_thread is not None, "the dispatcher owner must drain its spool")
        check(extra_udp._spool_thread is None, "an extra UDP listener must not start a second spool drain")
        check(extra_tcp._spool_thread is None, "an extra TCP listener must not start a second spool drain")
        check(extra_udp.dispatcher is main_udp.dispatcher and extra_tcp.dispatcher is main_udp.dispatcher,
              "extra listeners must share the main dispatcher")
        _udp_send(main_udp.port, APP_LINE)
        _udp_send(extra_udp.port, SSH_FAIL)
        _tcp_send(extra_tcp.port,
                  "<166>%ASA-6-605005: Login permitted from 198.51.100.9/51000 to inside:10.0.0.1/ssh for user \"admin\"")
        _wait(lambda: main_udp.events_produced >= 3)
        msgs = bus.drain("raw.events")
        by_type = {m.payload["source_type"]: m for m in msgs}
        check(set(by_type) == {"generic_syslog", "linux_ssh", "cisco_asa"},
              f"stamped types wrong: {sorted(by_type)}")
        if "linux_ssh" in by_type:
            m = by_type["linux_ssh"]
            check(m.payload["raw"] == SSH_FAIL, "declared event must carry the line unchanged")
            check(m.key == "127.0.0.1", f"partition key must stay the peer IP, got {m.key!r}")
            check(isinstance(m.payload["meta"].get("ingest_id"), str), "meta.ingest_id missing")
        check(main_udp.events_produced == 3, f"shared counter must count all 3, got {main_udp.events_produced}")
        check(main_udp.dispatcher.declared_metrics() == {"linux_ssh": 1, "cisco_asa": 1},
              f"declared counts wrong: {main_udp.dispatcher.declared_metrics()}")
        peers = main_udp.per_source_metrics()
        check(peers.get("127.0.0.1", {}).get("produced") == 3, f"per-source metrics must be shared: {peers}")
    finally:
        for s in (extra_tcp, extra_udp, main_udp):
            s.stop()

    # one token bucket set: a peer's lines on the main port and on an extra port draw from the same budget
    d = SyslogDispatcher(Bus(), max_events_per_sec=2)
    d.handle_line(APP_LINE, "198.51.100.20")
    d.handle_line(SSH_FAIL, "198.51.100.20", "linux_ssh")
    d.handle_line(SSH_FAIL, "198.51.100.20", "linux_ssh")
    d.handle_line(APP_LINE, "198.51.100.20")
    check(d.events_produced == 2 and d.events_shed == 2,
          f"shared bucket: produced={d.events_produced} shed={d.events_shed}, want 2/2")
    # a declared event that is rate-limited into the spool keeps its declared type for the replay
    spool2 = BoundedSpool(str(spool_dir / "s2.jsonl"), max_bytes=1 << 20)
    d2 = SyslogDispatcher(Bus(), max_events_per_sec=1, spool=spool2)
    d2.handle_line(APP_LINE, "198.51.100.21")
    d2.handle_line(SSH_FAIL, "198.51.100.21", "linux_ssh")
    replayed = []
    spool2.drain_into(lambda item: replayed.append(item["event"]))
    check([e["source_type"] for e in replayed] == ["linux_ssh"], f"spooled declared event lost its type: {replayed}")
    # deterministic ids: generic digest unchanged, declared type part of the digest
    from collectors.syslog_dispatch import _deterministic_ingest_id, build_raw_event
    check(build_raw_event(SSH_FAIL, deterministic_id=True)["meta"]["ingest_id"] == _deterministic_ingest_id(SSH_FAIL),
          "generic_syslog deterministic id must be unchanged")
    check(build_raw_event(SSH_FAIL, deterministic_id=True, source_type="linux_ssh")["meta"]["ingest_id"]
          != _deterministic_ingest_id(SSH_FAIL), "declared type must be part of the deterministic id")


def test_main_wiring():
    log = _Log()
    bus = Bus()
    main_udp = SyslogUDPServer(bus, host="127.0.0.1", port=0)
    main_udp.start()
    extras = []
    try:
        uport, tport = _free_port(socket.SOCK_DGRAM), _free_port(socket.SOCK_STREAM)
        extras = ws1.start_extra_listeners(
            bus, log, udp=main_udp, spec=f"{uport}/udp=linux_ssh,{tport}/tcp=dns_query",
            reserved=[(main_udp.port, "udp")], udp_kwargs={"host": "127.0.0.1"}, tcp_kwargs={"host": "127.0.0.1"})
        check(len(extras) == 2 and all(e.is_running() for e in extras), f"extras not running: {extras}")
        check(all(e.dispatcher is main_udp.dispatcher for e in extras if hasattr(e, "dispatcher")),
              "main wiring must share the UDP dispatcher")
        check(ws1.listener_health_check(main_udp, extras=extras)() is None, "healthy extras must pass /health")
        _udp_send(uport, SSH_FAIL)
        _wait(lambda: main_udp.events_produced >= 1)
        m = ws1._syslog_metrics(main_udp, extras=extras)
        check(m.get("syslog_extra_listeners") == 2 and m.get("syslog_extra_listeners_running") == 2,
              f"extra listener gauges wrong: {m}")
        check(m.get("syslog_declared_events_produced_linux_ssh") == 1, f"declared gauge missing: {m}")
        check(all(isinstance(v, (int, float)) for k, v in m.items() if k.startswith("syslog_")),
              "extra-listener metrics must be flat numeric leaves")
        # a stopped extra listener fails /health with its own label
        extras[0].stop()
        reason = ws1.listener_health_check(main_udp, extras=extras)()
        check(reason == f"extra syslog listener {uport}/udp is not running", f"health reason wrong: {reason!r}")
        handlers = ws1.build_health_handlers(main_udp, extras=extras)
        try:
            handlers[ws1._HEALTH_TOPIC][1]({"probe": 1})
            check(False, "liveness handler must raise while an extra listener is down")
        except RuntimeError:
            pass
    finally:
        for e in extras:
            e.stop()

    # refused spec -> ONE FailedListener named after the env var, /health 503, error logged
    log = _Log()
    bad = ws1.start_extra_listeners(Bus(), log, udp=main_udp, spec="5516/udp=windows_eventlog")
    check(len(bad) == 1 and isinstance(bad[0], ws1.FailedListener), f"bad spec must yield a FailedListener: {bad}")
    check(ws1.listener_health_check(main_udp, extras=bad)() == f"extra syslog listener {ENV_VAR} is not running",
          "a refused spec must fail /health")
    check(any(level == "error" for level, _, _ in log.lines), "a refused spec must be logged as an error")
    # bind failure on one port -> that port is a FailedListener, the others still start
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy = blocker.getsockname()[1]
    ok_port = _free_port(socket.SOCK_DGRAM)
    try:
        mixed = ws1.start_extra_listeners(Bus(), _Log(), udp=main_udp, spec=f"{busy}/tcp=linux_ssh,{ok_port}/udp=cef",
                                          udp_kwargs={"host": "127.0.0.1"}, tcp_kwargs={"host": "127.0.0.1"})
        check(isinstance(mixed[0], ws1.FailedListener) and mixed[0].label == f"{busy}/tcp",
              f"bind failure must give a labelled FailedListener: {mixed}")
        check(mixed[1].is_running(), "a bind failure must not stop the other extra listeners")
        check(ws1.listener_health_check(main_udp, extras=mixed)() == f"extra syslog listener {busy}/tcp is not running",
              "a failed bind must fail /health")
        for e in mixed:
            e.stop()
    finally:
        blocker.close()
        main_udp.stop()
    check(ws1.start_extra_listeners(Bus(), _Log(), udp=None, spec="") == [], "empty spec must start nothing")
    # no main UDP and no TCP: the extras still share ONE dispatcher of their own
    p1, p2 = _free_port(socket.SOCK_DGRAM), _free_port(socket.SOCK_DGRAM)
    alone = ws1.start_extra_listeners(Bus(), _Log(), udp=None, tcp=None, spec=f"{p1}/udp=linux_ssh,{p2}/udp=cef",
                                      udp_kwargs={"host": "127.0.0.1"})
    try:
        check(len(alone) == 2 and alone[0].dispatcher is alone[1].dispatcher,
              "extras without a main listener must share one dispatcher")
    finally:
        for e in alone:
            e.stop()


def _norm(source_type, raw):
    return ws2.normalize_one({"source_type": source_type, "raw": raw, "meta": dict(META)})


def test_ws2_fallback():
    before = ws2.DECLARED_TEXT_STATS["declared_text_fallback"]
    ev, err = _norm("linux_ssh", SSH_CLOSED)
    check(ev is not None and not err, f"declined linux_ssh line must fall back, got {err}")
    if ev:
        check(ev["class_uid"] == 1002, f"fallback must be generic_syslog (1002), got {ev['class_uid']}")
        check(ev.get("unmapped", {}).get("declared_source_type") == "linux_ssh",
              "fallback must keep the declared type in unmapped.declared_source_type")
    check(ws2.DECLARED_TEXT_STATS["declared_text_fallback"] == before + 1, "fallback must be counted")
    # a relay mixes an sshd line into a port declared cisco_asa: the sniff hands it to linux_ssh
    ev, err = _norm("cisco_asa", SSH_FAIL)
    check(ev is not None and ev.get("class_uid") == 3002,
          f"mixed-in sshd line must reach linux_ssh: {err} {ev and ev.get('class_uid')}")
    check(ws2.DECLARED_TEXT_STATS["declared_text_fallback"] == before + 2, "sniffed fallback must be counted")
    # unchanged paths
    ev, err = _norm("linux_ssh", SSH_FAIL)
    check(ev is not None and ev["class_uid"] == 3002 and "declared_source_type" not in ev.get("unmapped", {}),
          "a line the declared parser claims must not be marked as fallback")
    ev, err = _norm("generic_syslog", "   ")
    check(ev is None and err == ["parser returned None"], f"generic_syslog has no fallback: {err}")
    ev, err = _norm("linux_ssh", '{"message": "sshd[1]: hello"}')
    check(ev is None and err == ["parser returned None"], f"JSON-shaped raw must not fall back: {err}")
    ev, err = _norm("active_directory", {"EventID": 4624})
    check(ev is None and err == ["parser returned None"], f"structured types must not fall back: {err}")
    check(ws2.DECLARED_TEXT_STATS["declared_text_fallback"] == before + 2, "no-fallback paths must not count")

    # a raising declared parser still dead-letters with its own error (no fallback)
    p = ws2_parsers.get_parser("cef")
    orig = p.parse
    p.parse = lambda raw: (_ for _ in ()).throw(ValueError("boom"))
    try:
        ev, err = _norm("cef", "CEF:0|x")
        check(ev is None and err and "raised" in err[0], f"raising parser must dead-letter: {err}")
    finally:
        p.parse = orig

    # negative control: with the fallback disabled the same line dead-letters (the test has teeth)
    real = ws2.resolve_declined
    ws2.resolve_declined = lambda raw_payload, declined: None
    try:
        ev, err = _norm("linux_ssh", SSH_CLOSED)
        check(ev is None and err == ["parser returned None"], "negative control: without the fallback it must DLQ")
    finally:
        ws2.resolve_declined = real
    check("declared_text_fallback" in ws2.DECLARED_TEXT_STATS, "fallback counter must exist for /metrics")

    # #309 review N4: the sniffed fallback parser runs once per line, not twice
    ssh = ws2_parsers.get_parser("linux_ssh")
    calls = [0]
    orig_ssh = ssh.parse

    def counting(raw):
        calls[0] += 1
        return orig_ssh(raw)
    ssh.parse = counting
    try:
        ev, err = _norm("cisco_asa", SSH_FAIL)
        check(ev is not None and ev["class_uid"] == 3002 and calls[0] == 1,
              f"sniffed fallback must parse once: {calls[0]} call(s), {err}")
    finally:
        ssh.parse = orig_ssh


def _adapter_corpus():
    """Fixtures of WS-2's two text adapters plus mutations around every decline condition."""
    J, D = fluentbit_journald, docker_json
    bases = [J.FIXTURE, J.NON_SSH_FIXTURE, D.FIXTURE, D.SSH_FIXTURE, D.NO_CONTAINER_FIXTURE]
    out = []
    for b in bases:
        out.append(dict(b))
        out.extend({k: v for k, v in b.items() if k != drop} for drop in b)
    j, d = dict(J.FIXTURE), dict(D.FIXTURE)
    no_ident = {k: v for k, v in j.items() if k != "SYSLOG_IDENTIFIER"}
    out += [
        {**j, "_HOSTNAME": "-"}, {**j, "_HOSTNAME": "bad host"}, {**j, "_HOSTNAME": 5}, {**j, "_HOSTNAME": "h" * 256},
        {**j, "SYSLOG_IDENTIFIER": "sshd[9]: Accepted"}, {**j, "SYSLOG_IDENTIFIER": "-"}, {**j, "SYSLOG_IDENTIFIER": ""},
        {**j, "SYSLOG_IDENTIFIER": 5}, {**no_ident, "_COMM": "bad comm!"}, {**no_ident, "_COMM": "cron"},
        {**j, "MESSAGE": 7}, {"MESSAGE": SSH_FAIL}, {"MESSAGE": SSH_FAIL, "_HOSTNAME": "h1"},
        {"MESSAGE": SSH_FAIL, "_TRANSPORT": "syslog"}, {**j, "_SOURCE_REALTIME_TIMESTAMP": "junk"},
        {**j, "_PID": True}, {"log": SSH_FAIL}, {"log": SSH_FAIL, "stream": "stdout", "time": "2026-12-09T10:00:00Z"},
        {**d, "time": "not a time"}, {**d, "time": 5}, {**d, "time": "2026-12-09T10:00:00"},
        {**d, "time": "2026-12-09T10:00:00+02:00"}, {**d, "docker_id": "xyz"}, {**d, "docker_name": "-bad"},
        {**d, "docker_id": "xyz", "docker_name": "web"}, {**d, "MESSAGE": "m"}, {**d, "winlog": {}}, {**d, "log": 3},
        {**d, **j}, {"message": SSH_FAIL, "log": "x"}, {}, {"EventID": 4624},
    ]
    out += _line_break_mutations()
    return out


#: Line endings a whole-value check must refuse after an otherwise valid identifier.
LINE_ENDS = ("\n", "\r\n", "\r")


def _line_break_mutations():
    """Each identifier field the adapters check, with a line ending appended (the other identifier removed where one
    valid identifier would be enough on its own)."""
    J, D = fluentbit_journald, docker_json
    j, d = dict(J.FIXTURE), dict(D.FIXTURE)
    no_ident = {k: v for k, v in j.items() if k != "SYSLOG_IDENTIFIER"}
    out = []
    for end in LINE_ENDS:
        out += [
            {**j, "_HOSTNAME": j["_HOSTNAME"] + end}, {**j, "SYSLOG_IDENTIFIER": j["SYSLOG_IDENTIFIER"] + end},
            {**no_ident, "_COMM": no_ident["_COMM"] + end}, {**j, "_PID": j["_PID"] + end},
            {**{k: v for k, v in d.items() if k != "docker_name"}, "docker_id": d["docker_id"] + end},
            {**{k: v for k, v in d.items() if k != "docker_id"}, "docker_name": d["docker_name"] + end},
        ]
    return out


def test_adapter_mirror_drift():
    """ws1's adapter_mirror says 'WS-2 will adapt this' exactly when WS-2's adapt_record does (both directions)."""
    shippers = (None, "bogus", *sorted(ADAPTERS))
    corpus = _adapter_corpus()
    adapted = 0
    for st in sorted(TEXT_LINE_SOURCE_TYPES):
        for shipper in shippers:
            for rec in corpus:
                payload = {"source_type": st, "raw": rec, "meta": {"shipper": shipper} if shipper else {}}
                out = adapt_record(payload)
                ws2_did = out is not payload and isinstance(out.get("raw"), str)
                field = ws2_adapts(rec, st, shipper)
                if (field is not None) != ws2_did:
                    check(False, f"adapter_mirror drift: {st} shipper={shipper} ws1={field} ws2={ws2_did} {rec!r}")
                    continue
                if ws2_did:
                    adapted += 1
                    check(out["raw"].endswith(rec[field]), f"adapter_mirror picked {field}, WS-2 used another: {rec!r}")
    check(adapted > 20, f"the drift corpus must exercise the adapting branch (got {adapted})")
    check(ADAPTER_SOURCE_TYPES == fluentbit_journald.SOURCE_TYPES == docker_json.SOURCE_TYPES,
          "adapter_mirror.ADAPTER_SOURCE_TYPES must equal the WS-2 adapters' SOURCE_TYPES")
    # Whole-value match: an identifier with a line ending is not a plain identifier, so neither side adapts the
    # record (the _PID mutation is the exception: a bad pid is dropped, not declined, on both sides).
    J, D = fluentbit_journald, docker_json
    check(ws2_adapts(dict(J.FIXTURE), "generic_syslog", None) == "MESSAGE"
          and ws2_adapts(dict(D.FIXTURE), "generic_syslog", None) == "log",
          "adapter_mirror: the plain journald and Docker fixtures must still adapt")
    for rec in _line_break_mutations():
        if "_PID" in rec and rec["_PID"] != J.FIXTURE["_PID"]:
            continue
        check(ws2_adapts(rec, "generic_syslog", None) is None,
              f"adapter_mirror must not adapt a record whose identifier ends in a line break: {rec!r}")


def test_http_text_lines():
    check(text_line_raw(SSH_FAIL + "\r\n") == SSH_FAIL, "bare string record: trailing CR/LF stripped")
    check(text_line_raw({"message": SSH_FAIL, "raw": "x"}) == SSH_FAIL, "message wins over raw")
    check(text_line_raw({"raw": SSH_FAIL}) == SSH_FAIL and text_line_raw({"line": SSH_FAIL}) == SSH_FAIL,
          "raw and line must unwrap")
    for bad in ({"msg": SSH_FAIL}, {"message": ""}, {"message": "  \n"}, {"message": 5}, "", 7, None, [SSH_FAIL]):
        check(text_line_raw(bad) is None, f"{bad!r} has no line")
    check(text_line_raw(fluentbit_journald.FIXTURE) is fluentbit_journald.FIXTURE, "journald shape passes through")
    check(text_line_raw(docker_json.FIXTURE) is docker_json.FIXTURE, "docker shape passes through")
    # #309 review S1: an object WS-2 will NOT adapt is never passed through to dead-letter. Its MESSAGE/log text has
    # no syslog header (no parser could read it), so it is refused; message/raw/line still win.
    check(text_line_raw({"MESSAGE": SSH_FAIL}) is None, "bare MESSAGE (no adapter will rewrite it) is refused")
    check(text_line_raw({"log": SSH_FAIL + "\n"}) is None, "bare log (no adapter will rewrite it) is refused")
    check(text_line_raw({"message": SSH_FAIL, "log": "x"}) == SSH_FAIL, "message wins over a non-adaptable log")
    check(text_line_raw(fluentbit_journald.FIXTURE, "cisco_asa") is None,
          "a journald shape outside the adapter family is refused")
    check(text_line_raw(fluentbit_journald.FIXTURE, "linux_ssh", "docker-json") is fluentbit_journald.FIXTURE,
          "a wrong shipper label falls back to shape detection, as in WS-2")
    # N1 / N3: one line, at most 64 KiB of UTF-8
    check(text_line_raw("a" * MAX_TEXT_LINE_BYTES) is not None, "a line of exactly the cap is accepted")
    check(text_line_raw("a" * (MAX_TEXT_LINE_BYTES + 1)) is None, "a line over the cap is refused")
    check(text_line_raw("\u00e9" * (MAX_TEXT_LINE_BYTES // 2 + 1)) is None, "the cap counts UTF-8 bytes")
    check(text_line_raw({"message": SSH_FAIL + "\n" + SSH_CLOSED}) is None, "an embedded line feed is refused")
    check(text_line_raw(SSH_FAIL + "\r") == SSH_FAIL and text_line_raw("a\rb") == "a\rb", "CR alone is not a break")
    big = dict(fluentbit_journald.FIXTURE, MESSAGE="m" * (MAX_TEXT_LINE_BYTES + 1))
    check(text_line_raw(big) is None, "an adaptable record with an oversized MESSAGE is refused")
    # N2: the 422 list is built for MAX_REPORTED_ERRORS records, the rest only counted
    errs, bad = text_line_errors([{"msg": 1}] * 500 + [SSH_FAIL])
    check(bad == 500 and len(errs) == MAX_REPORTED_ERRORS and errs[0].startswith("record 0 "),
          f"error list capped: {bad} {len(errs)}")

    bus = Bus()
    seen = [0]

    def fresh():
        """raw.events produced since the last call (the memory bus's drain() does not consume)."""
        msgs = bus.drain("raw.events")
        out, seen[0] = msgs[seen[0]:], len(msgs)
        return out

    c = HttpJsonCollector(bus, ingest_token=TOKEN, host="127.0.0.1", port=0)
    c.start()
    hp = f"127.0.0.1:{c.port}"
    try:
        body = "\n".join(json.dumps(r) for r in (
            {"message": SSH_FAIL}, {"raw": SSH_FAIL + "\n"}, {"line": SSH_CLOSED}, SSH_FAIL)).encode()
        status, resp = _post(hp, "/v1/ingest?source_type=linux_ssh", body)
        check(status == 200 and resp.get("accepted") == 4, f"text-line batch must be accepted: {status} {resp}")
        msgs = fresh()
        raws = [m.payload["raw"] for m in msgs]
        check(raws == [SSH_FAIL, SSH_FAIL, SSH_CLOSED, SSH_FAIL], f"raw must be the unwrapped line: {raws}")
        results = [ws2.normalize_one(m.payload) for m in msgs]
        check([ev and ev["class_uid"] for ev, _ in results] == [3002, 3002, 1002, 3002],
              f"HTTP text lines must normalize (sshd 3002, declined line 1002 fallback): {results}")
        # json-array format too
        status, resp = _post(hp, "/v1/ingest?source_type=generic_syslog&format=json-array",
                             json.dumps([{"message": APP_LINE}]).encode())
        m = fresh()
        check(status == 200 and len(m) == 1 and m[0].payload["raw"] == APP_LINE, "json-array unwrap")
        # one line-less record refuses the WHOLE request: 422, nothing produced
        body = "\n".join(json.dumps(r) for r in ({"message": SSH_FAIL}, {"msg": SSH_FAIL})).encode()
        status, resp = _post(hp, "/v1/ingest?source_type=linux_ssh", body)
        check(status == 422, f"line-less record must 422, got {status}")
        check(resp.get("errors") == ["record 1 has no text line (a JSON string, or an object with a string "
                                     "message/raw/line)"], f"422 must name the record: {resp}")
        check(fresh() == [], "a 422 request must produce nothing")
        check(c.metrics()["http_text_line_rejected"] == 1, f"rejected counter: {c.metrics()}")
        # adapter shapes still reach WS-2's adapters (journald -> linux_ssh), unchanged at the edge
        status, resp = _post(hp, "/v1/ingest?source_type=generic_syslog", json.dumps(fluentbit_journald.FIXTURE).encode())
        m = fresh()
        check(status == 200 and len(m) == 1 and m[-1].payload["raw"] == fluentbit_journald.FIXTURE,
              "journald passthrough")
        if m:
            ev, err = ws2.normalize_one(m[-1].payload)
            check(ev is not None and ev["class_uid"] == 3002, f"journald via adapter must stay linux_ssh: {err}")
        # #309 review Q7: a shape either normalizes in WS-2 or is a 422 at the edge, never a 200 and then a dead-letter
        j_bare = {k: v for k, v in fluentbit_journald.FIXTURE.items()
                  if not k.startswith("_") and k != "SYSLOG_IDENTIFIER"}
        d_bare = {k: v for k, v in docker_json.FIXTURE.items() if k not in ("stream", "time")}
        rejected = c.metrics()["http_text_line_rejected"]
        q7 = (("linux_ssh", fluentbit_journald.FIXTURE, 200), ("linux_ssh", docker_json.FIXTURE, 200),
              ("generic_syslog", {"message": SSH_FAIL, "log": "x"}, 200),
              ("linux_ssh", j_bare, 422), ("linux_ssh", {"MESSAGE": SSH_FAIL}, 422), ("linux_ssh", d_bare, 422),
              ("linux_ssh", {"log": SSH_FAIL}, 422), ("cisco_asa", fluentbit_journald.FIXTURE, 422),
              ("linux_ssh", docker_json.NO_CONTAINER_FIXTURE, 422))
        for st, rec, want in q7:
            status, resp = _post(hp, f"/v1/ingest?source_type={st}", json.dumps(rec).encode())
            m = fresh()
            check(status == want, f"Q7 {st} {rec!r}: want {want}, got {status} {resp}")
            if want == 422:
                check(m == [] and "adapters cannot rewrite" in resp.get("errors", [""])[0],
                      f"Q7 {st}: the 422 must say why and produce nothing: {resp}")
            elif len(m) != 1:
                check(False, f"Q7 {st} {rec!r}: one event expected, got {len(m)}")
            else:
                ev, err = ws2.normalize_one(m[0].payload)
                check(ev is not None, f"Q7 {st} {rec!r}: a 200 record must not dead-letter in WS-2: {err}")
        check(c.metrics()["http_text_line_rejected"] == rejected + 6, f"Q7 rejections counted: {c.metrics()}")
        # #309 re-review N7: an adaptable journald record with no entry timestamp and no _PID normalizes (receipt time);
        # N8: a multi-line journald MESSAGE is accepted and stays ONE event (the LF rule covers message/raw/line only)
        no_time = {k: v for k, v in fluentbit_journald.FIXTURE.items()
                   if k not in ("_SOURCE_REALTIME_TIMESTAMP", "__REALTIME_TIMESTAMP", "_PID")}
        multi = dict(fluentbit_journald.FIXTURE, MESSAGE='Traceback (most recent call last):\n  File "x", line 1')
        for st, rec, label in (("generic_syslog", no_time, "N7"), ("linux_ssh", no_time, "N7"),
                               ("generic_syslog", multi, "N8")):
            status, resp = _post(hp, f"/v1/ingest?source_type={st}", json.dumps(rec).encode())
            m = fresh()
            check(status == 200 and len(m) == 1, f"{label} {st}: {status} {resp}")
            if m:
                ev, err = ws2.normalize_one(m[0].payload)
                check(ev is not None, f"{label} {st}: a 200 journald record must normalize in WS-2: {err}")
        # N1 / N3 / N2 over the wire: 422, nothing produced, the error list capped
        rejected = c.metrics()["http_text_line_rejected"]
        status, resp = _post(hp, "/v1/ingest?source_type=linux_ssh", json.dumps("a" * (MAX_TEXT_LINE_BYTES + 1)).encode())
        check(status == 422 and "longer than" in resp.get("errors", [""])[0], f"oversized line must 422: {status}")
        status, resp = _post(hp, "/v1/ingest?source_type=linux_ssh",
                             json.dumps({"message": SSH_FAIL + "\n" + SSH_CLOSED}).encode())
        check(status == 422 and "embedded line feed" in resp.get("errors", [""])[0], f"embedded LF must 422: {resp}")
        status, resp = _post(hp, "/v1/ingest?source_type=linux_ssh", b"\n".join([b'{"msg": 1}'] * 300))
        check(status == 422 and len(resp.get("errors", [])) == MAX_REPORTED_ERRORS and "300 record(s)" in resp["error"],
              f"422 error list must be capped and the total named: {status} {resp.get('error')}")
        check(c.metrics()["http_text_line_rejected"] == rejected + 302, f"rejected counter counts records: {c.metrics()}")
        check(fresh() == [], "422 requests must produce nothing")
        # structured types are untouched: raw stays the object
        rec = {"EventID": 4625, "TimeCreated": "2026-12-09T10:00:00.000Z"}
        status, _ = _post(hp, "/v1/ingest?source_type=windows_eventlog", json.dumps(rec).encode())
        m = fresh()
        check(status == 200 and len(m) == 1 and m[0].payload["raw"] == rec, "structured raw must stay a dict")
    finally:
        c.stop()

    # the old shape (object as raw) is what dead-lettered: proves the unwrap is load-bearing
    ev, err = _norm("linux_ssh", {"message": SSH_FAIL})
    check(ev is None and err == ["parser returned None"], "control: an object raw dead-letters in WS-2")

    # a per-sender signature covers the unwrapped line, so WS-2 verifies it
    key = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF"
    tok = "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp-sender-token"
    c = HttpJsonCollector(Bus(), ingest_token=None, sender_tokens={"relay01": (tok,)}, sender_auth_key=key,
                          host="127.0.0.1", port=0)
    counts = c.handle_batch("linux_ssh", "ndjson", [{"message": SSH_FAIL}], [], idempotency_key=None,
                            peer_ip="127.0.0.1", sender_id="relay01")
    check(counts["accepted"] == 1, f"signed text batch: {counts}")
    produced = c.bus.drain("raw.events")
    if produced:
        payload = produced[-1].payload
        check(payload["raw"] == SSH_FAIL, "signed event raw must be the line")
        check(sender_auth.verified_sender_auth(key.encode(), payload) == ("token", "relay01"),
              "WS-2 must verify a signature made over the unwrapped line")
    # a direct handle_batch caller gets a line-less text record skipped and counted
    counts = c.handle_batch("linux_ssh", "ndjson", [{"msg": "x"}], [], idempotency_key=None, peer_ip="127.0.0.1",
                            sender_id="relay01")
    check(counts["accepted"] == 0 and counts["skipped"] == 1, f"direct caller skip: {counts}")


def test_end_to_end():
    """A line on an extra port reaches the declared parser through WS-2 (one memory bus)."""
    bus = Bus()
    main_udp = SyslogUDPServer(bus, host="127.0.0.1", port=0)
    extra = build_listener(bus, ListenerSpec(0, "udp", "linux_ssh"),
                           dispatcher=main_udp.dispatcher, udp_kwargs={"host": "127.0.0.1"})
    main_udp.start()
    extra.start()
    try:
        _udp_send(extra.port, SSH_FAIL)      # claimed by the declared parser
        _udp_send(extra.port, SSH_CLOSED)    # declined by it -> generic_syslog fallback, not a dead-letter
        _udp_send(main_udp.port, APP_LINE)   # main port: unchanged generic_syslog path
        _wait(lambda: main_udp.events_produced >= 3)
    finally:
        extra.stop()
        main_udp.stop()
    stats = ws2.run(bus)
    check(stats == {"normalized": 3, "dropped": 0}, f"e2e WS-2 stats: {stats}")
    events = [m.payload for m in bus.drain("normalized.events")]
    ssh = [e for e in events if e.get("class_uid") == 3002]
    check(len(ssh) == 1 and ssh[0].get("metadata", {}).get("product", {}).get("name")
          == ws2_parsers.get_parser("linux_ssh").PRODUCT.get("name"), f"declared line must hit linux_ssh: {events}")
    fallback = [e for e in events if e.get("unmapped", {}).get("declared_source_type") == "linux_ssh"]
    check(len(fallback) == 1 and fallback[0]["class_uid"] == 1002, f"declined line must fall back: {events}")
    check(bus.drain("raw.events.deadletter") == [], "nothing may dead-letter end to end")


def test_siemens_declared_port():
    """PR #304 + #309: a SCALANCE sentence on facility local3 is not claimed by the content sniff (it needs local0), but
    on a port declared siemens_netsyslog it reaches the Siemens parser."""
    line = "<155>Dec  8 10:00:09 sw-cell3 WBM: User guess1 failed to log in from 203.0.113.66."  # local3.err
    check("siemens_netsyslog" in TEXT_LINE_SOURCE_TYPES, "siemens_netsyslog must be declarable on a port")
    bus = Bus()
    main_udp = SyslogUDPServer(bus, host="127.0.0.1", port=0)
    extra = build_listener(bus, ListenerSpec(0, "udp", "siemens_netsyslog"),
                           dispatcher=main_udp.dispatcher, udp_kwargs={"host": "127.0.0.1"})
    main_udp.start()
    extra.start()
    try:
        _udp_send(extra.port, line)
        _udp_send(main_udp.port, line)  # control: the same line on the main port stays generic
        _wait(lambda: main_udp.events_produced >= 2)
    finally:
        extra.stop()
        main_udp.stop()
    raws = {m.payload["source_type"]: m.payload for m in bus.drain("raw.events")}
    check(set(raws) == {"siemens_netsyslog", "generic_syslog"}, f"declared and main port types: {sorted(raws)}")
    siemens_name = ws2_parsers.get_parser("siemens_netsyslog").PRODUCT.get("name")
    if "siemens_netsyslog" in raws:
        ev, err = ws2.normalize_one(raws["siemens_netsyslog"])
        check(ev is not None and ev.get("metadata", {}).get("product", {}).get("name") == siemens_name,
              f"declared port must reach the Siemens parser: {err} {ev and ev.get('metadata')}")
    if "generic_syslog" in raws:
        ev, err = ws2.normalize_one(raws["generic_syslog"])
        check(ev is not None and ev.get("metadata", {}).get("product", {}).get("name") != siemens_name,
              f"control: a local3 SCALANCE line on the main port must not be claimed by the sniff: {ev and ev.get('metadata')}")


# Synthetic lines from the Siemens templates (parsers/siemens_netsyslog.py, parsers/ruggedcom_ros.py); no capture.
SCALANCE_FAIL = "<131>Dec  8 10:00:09 sw-cell3 WBM: User guess1 failed to log in from 203.0.113.66."
ROS_FAIL = ("<188>Dec 15 10:00:00 rsg-cell2 2026-12-15 10:00:00 WARN 37C Failed SSH user 'mallory' login attempt "
            "203.0.113.66")
SIEMENS_HTTP = (("siemens_netsyslog", SCALANCE_FAIL, "sw-cell3"), ("ruggedcom_ros", ROS_FAIL, "rsg-cell2"))


def test_http_siemens_types():
    """Roadmap E13: HTTP ingest accepts the two Siemens types. Same tenant and sender stamping as any other type
    (linux_ssh is the yardstick), a near-miss type name or a record without a line is still refused, and the line,
    body and rate caps apply to them unchanged."""
    key = "ws1-test-sender-auth-key-0123456789-abcdef"
    sender_token = "per-sender-token-host-a-0001-abcdef0123456789"
    old_tenant = os.environ.get("TENANT_ID")
    os.environ["TENANT_ID"] = "plant-7"
    bus = Bus()
    c = HttpJsonCollector(bus, ingest_token=TOKEN, sender_tokens={"plant-a": sender_token}, sender_auth_key=key,
                          host="127.0.0.1", port=0)
    c.start()
    hp = f"127.0.0.1:{c.port}"
    try:
        for st, line, _ in (*SIEMENS_HTTP, ("linux_ssh", SSH_FAIL, "bastion01")):
            # a bare string and the object a shipper sends; the object's other fields decide nothing
            body = "\n".join((json.dumps(line), json.dumps({"message": line + "\n", "tenant_id": "other-tenant"})))
            status, out = _post(hp, f"/v1/ingest?source_type={st}&source=relay-1", body.encode(), token=sender_token)
            check(status == 200 and out.get("accepted") == 2, f"{st} must be accepted over HTTP: {status} {out}")
        got = [m.payload for m in bus.drain("raw.events")]
        yardstick = {frozenset(e["meta"]) for e in got if e["source_type"] == "linux_ssh"}
        for st, line, device in SIEMENS_HTTP:
            mine = [e for e in got if e["source_type"] == st]
            check([e["raw"] for e in mine] == [line, line], f"{st}: raw must be the line: {[e['raw'] for e in mine]}")
            check({frozenset(e["meta"]) for e in mine} == yardstick, f"{st}: meta differs from linux_ssh's")
            for e in mine:
                check(e["meta"]["tenant_id"] == "plant-7", f"{st}: tenant from the deployment only: {e['meta']}")
                check(sender_auth.verified_sender_auth(key.encode(), e) == ("token", "plant-a"),
                      f"{st}: the per-sender identity must be signed: {e['meta'].get('sender_auth')}")
                ev, err = ws2.normalize_one(e)
                check(ev is not None and not err and ev["metadata"]["product"]["vendor_name"] == "Siemens"
                      and ev["class_uid"] == 3002 and ev["activity_id"] == 4 and ev["siem"]["tenant"] == "plant-7"
                      and ev["unmapped"]["siemens"]["device"] == device,
                      f"{st}: HTTP line must reach its Siemens parser: {err} {ev}")
        # wrong type: a near-miss name is refused, nothing reaches the bus (drain keeps what nothing consumed)
        published = len(bus.drain("raw.events"))
        for bad in ("siemens", "scalance", "ruggedcom", "SIEMENS_NETSYSLOG", "siemens_netsyslog_x"):
            status, out = _post(hp, f"/v1/ingest?source_type={bad}", json.dumps(SCALANCE_FAIL).encode())
            check(status == 400 and "registered" in json.dumps(out), f"{bad!r} must 400, got {status}")
        # wrong record for the type: no text line (a Windows event, a journald object nothing will rewrite)
        for st, line, _ in SIEMENS_HTTP:
            for record in ({"EventID": 4625}, {"MESSAGE": line, "_HOSTNAME": "relay01"}):
                status, out = _post(hp, f"/v1/ingest?source_type={st}", json.dumps(record).encode())
                check(status == 422, f"{st}: {sorted(record)} must 422, got {status} {out}")
            status, out = _post(hp, f"/v1/ingest?source_type={st}",
                                json.dumps("x" * (MAX_TEXT_LINE_BYTES + 1)).encode())
            check(status == 422, f"{st}: an over-long line must 422, got {status}")
        check(len(bus.drain("raw.events")) == published, "a refused request must publish nothing")
    finally:
        c.stop()
        if old_tenant is None:
            os.environ.pop("TENANT_ID", None)
        else:
            os.environ["TENANT_ID"] = old_tenant
    for st, line, _ in SIEMENS_HTTP:
        for kwargs, records, want in (({"max_body_bytes": 256}, [line + "x" * 512], 413),
                                      ({"max_events_per_sec": 1}, [line] * 3, 429)):
            capped = HttpJsonCollector(Bus(), ingest_token=TOKEN, host="127.0.0.1", port=0, **kwargs)
            capped.start()
            try:
                status, out = _post(f"127.0.0.1:{capped.port}", f"/v1/ingest?source_type={st}",
                                    "\n".join(json.dumps(r) for r in records).encode())
                check(status == want, f"{st}: {kwargs} must answer {want}, got {status} {out}")
            finally:
                capped.stop()


def main():
    t0 = time.time()
    for fn in (test_env_parsing, test_allowlist_matches_ws2, test_stamping_and_shared_dispatch, test_main_wiring,
               test_ws2_fallback, test_adapter_mirror_drift, test_http_text_lines, test_end_to_end,
               test_siemens_declared_port, test_http_siemens_types):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            FAILS.append(f"{fn.__name__} raised {type(exc).__name__}: {exc}")
    gate = (SERVICES.parent / "run_all_tests.sh").read_text(encoding="utf-8")
    check("test_port_source_type.py" in gate, "test_port_source_type.py is not wired into run_all_tests.sh")
    print(f"ran in {time.time() - t0:.1f}s")
    if FAILS:
        print("[FAIL] ws1 per-port source_type + HTTP text-line ingest")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] ws1 per-port source_type + HTTP text-line ingest")


if __name__ == "__main__":
    main()
