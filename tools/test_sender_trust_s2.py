"""ADR-012 amendment S2: scope trust ``observed`` only for a sender identified by an AUTHENTICATED CHANNEL.

Zero-infra (memory bus, ephemeral loopback port). Standalone, ``[OK]`` / ``[FAIL]`` lines, exit 0 only when every
check passes. Run:

    python tools/test_sender_trust_s2.py

Every input goes through the REAL code: the ws1 HTTP listener (a real socket on 127.0.0.1) and the ws1 syslog
dispatcher stamp ``raw.events``; the real WS-2 ``normalize_one`` turns them into OCSF events; the real WS-4
``causal_alert.build_causal_keys`` builds the keys. ``FENGARDE_WS1_DIRECT=1`` is SET for the whole run, so a pass
cannot come from the retired flag being off.

  (a) SPOOFED UDP     a syslog datagram whose source address is forged (B8 measured 10.66.6.6 accepted as the peer
                      inside the Docker network) never yields an observed key: not on the real generic_syslog path,
                      and not even when that datagram's ws1 meta is attached to a key-carrying Sysmon record whose
                      body claims ``sender_auth`` / ``siem.sender.auth``.
  (b) GATEWAY HTTP    two hosts posting through one gateway (ws1 stamps ``shipper_ip = 172.21.0.1``, the Docker
                      Desktop gateway B8 measured, via the real trusted-proxy path) with the SHARED ingest token get
                      ``asserted`` keys, and the second host's forged Computer collides with the first host's keys
                      (that is exactly why it must not be called observed).
  (c) AUTHENTICATED   the same two hosts through the same gateway, each with its OWN per-sender token: ``observed``
                      keys, and the forger (host-b's token, host-a's Computer and GUIDs) shares no key with host-a.
  (e) AGENT SESSION   (S12 review SF4) MCP records of ONE agent runtime and ONE session through the same gateway:
                      the victim's per-sender token reproduces its agent key, a forger with the shared token (no
                      sender identity) or with its OWN token gets a different agent key, so no agent_session link
                      can form; every agent key stays ``declared``, token or not.
  (d) MUTATION        each claim above is re-run against ws4 mutants: the pre-S2 rule (WS1_DIRECT + peer ip), a rule
                      that accepts any ``siem.sender`` as an identity, a rule that accepts any auth method, and a rule
                      that labels authenticated keys observed but hashes without the sender. Every mutant must make
                      at least one claim fail, so this test cannot pass with the rule removed.
  (g) CLIENT CERT     (S2-M) the same two hosts through the same gateway, each with its OWN TLS client certificate
                      on ws1's mTLS listener (certificates from a test CA generated at run time): ``observed``
                      keys, two identities; the forger (beta's certificate, alpha's Computer and GUIDs) shares no
                      key with alpha; a certificate from another CA with CN alpha produces nothing at all; a syslog
                      line over TLS (RFC 5425) carries ``syslog_tls`` and ws4 binds it. A ws4 mutant that drops the
                      certificate methods turns (g) red.
  (f) BUS FORGERY     a producer that writes ``raw.events`` itself (Redis access, no ws1): a ``sender_auth`` naming
                      host-a without ws1's signature, and host-a's genuine signed meta copied onto the forger's own
                      record, both give ``asserted`` keys; WS-2 without ``FENGARDE_SENDER_AUTH_KEY`` keeps even
                      host-a's genuine record asserted (fail closed). A WS-2 mutant that copies ``sender_auth``
                      without checking the signature turns (f) red.
"""
from __future__ import annotations

import http.client
import importlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"
os.environ["FENGARDE_WS1_DIRECT"] = "1"   # the retired flag is ON for every claim (it must change nothing)
SIGN_KEY = "s2-test-sender-auth-key-0123456789-abcdef"  # ws1 signs, WS-2 verifies (shared/sender_auth.py)
os.environ["FENGARDE_SENDER_AUTH_KEY"] = SIGN_KEY

from shared.bus import Bus  # noqa: E402


def _import(ws_dir: str, mod: str):
    p = str(SERVICES / ws_dir)
    if p in sys.path:
        sys.path.remove(p)
    sys.path.insert(0, p)
    for m in ("main", "parsers", "collectors"):
        sys.modules.pop(m, None)
    return importlib.import_module(mod)


http_mod = _import("ws1-collectors", "collectors.http_json_collector")
dispatch_mod = _import("ws1-collectors", "collectors.syslog_dispatch")
tls_mod = importlib.import_module("collectors.tls_identity")
tcp_mod = importlib.import_module("collectors.syslog_tcp_server")
tls_testcerts = importlib.import_module("tls_testcerts")  # test PKI, generated at run time (services/ws1-collectors)
ws2 = _import("ws2-normalization", "main")
ca = _import("ws4-detection", "causal_alert")

FAILS: list = []
SHARED = "shared-ingest-token-000"
TOKENS = {"host-a": "per-sender-token-host-a-0001-abcdef0123456789",
          "host-b": "per-sender-token-host-b-0002-abcdef0123456789"}
GATEWAY = "172.21.0.1"
FORGED_UDP_SRC = "10.66.6.6"
GUID_SELF = "11111111-2222-3333-4444-555555555555"
GUID_PARENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _check(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'OK' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        FAILS.append(name)


def sysmon(computer: str, **extra) -> dict:
    rec = {"EventID": 1, "TimeCreated": 1750000000000, "Computer": computer,
           "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami", "ProcessId": "1234",
           "ProcessGuid": "{" + GUID_SELF + "}", "ParentProcessGuid": "{" + GUID_PARENT + "}",
           "ParentImage": "C:\\Windows\\explorer.exe", "ParentProcessId": "800", "User": "CORP\\jdoe"}
    rec.update(extra)
    return rec


def mcp_call() -> dict:
    """One MCP tool call of the runtime ``claude-code`` in session ``sess-1`` (both chosen by whoever sends it)."""
    return {"ts": 1750000000000, "session_id": "sess-1", "agent": "claude-code", "server": "ot-bridge",
            "tool": "read_file", "arguments": {"path": "/opt/ot/keys/id_rsa"}, "outcome": "success",
            "client_ip": "10.0.0.5"}


def post_cert(port: int, ctx, record: dict) -> int | None:
    """(g) POST one Sysmon record over TLS with a client certificate, through the same gateway as post()."""
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    try:
        conn.request("POST", "/v1/ingest?source_type=sysmon", body=json.dumps(record).encode(),
                     headers={"X-Forwarded-For": GATEWAY})
        r = conn.getresponse()
        r.read()
        return r.status
    except OSError:
        return None
    finally:
        conn.close()


def cert_inputs(out: dict) -> None:
    """(g) the real ws1 client-certificate listeners (HTTP mTLS and syslog over TLS) with a run-time test PKI."""
    import socket  # noqa: PLC0415
    import tempfile  # noqa: PLC0415
    import time  # noqa: PLC0415
    with tempfile.TemporaryDirectory() as tmp:
        pki = tls_testcerts.TestPKI(tmp)
        alpha, beta, rogue = pki.client("alpha"), pki.client("beta"), pki.client("alpha", ca=pki.ca_b)
        ctx = tls_mod.build_server_context(pki.server.pem, pki.server.key_pem, pki.ca_a.pem)
        bus = Bus()
        c = http_mod.HttpJsonCollector(bus, ingest_token=None, tls_context=ctx, host="127.0.0.1", port=0,
                                       trusted_proxies="127.0.0.1/32")
        c.start()
        try:
            sends = [("cert_a", alpha, sysmon("wks-a")), ("cert_a_again", alpha, sysmon("wks-a")),
                     ("cert_forger", beta, sysmon("wks-a")),  # beta's own certificate, claims alpha's host
                     # CN host-a: the SAME id as token sender host-a, same record (review of #322: compare equal ids)
                     ("cert_host_a", pki.client("host-a"), sysmon("wks-a"))]
            for name, issued, rec in sends:
                st = post_cert(c.port, pki.client_context(issued), rec)
                assert st == 200, f"{name}: the mTLS listener must accept, got {st}"
            out["cert_rogue_status"] = post_cert(c.port, pki.client_context(rogue), sysmon("wks-a"))
            msgs = bus.drain("raw.events")
        finally:
            c.stop()
        assert len(msgs) == len(sends), "the rogue-CA certificate must produce nothing"
        for (name, _, _), m in zip(sends, msgs):
            out[name + "_meta"] = m.payload["meta"]
            out[name] = normalized(m.payload)
        # syslog over TLS: one octet-counted line from alpha
        bus = Bus()
        s = tcp_mod.SyslogTCPServer(bus, host="127.0.0.1", port=0, framing="octet-counting", tls_context=ctx)
        s.start()
        try:
            line = b"<134>Jun 10 13:55:36 wks-a sshd[42]: Accepted publickey for jdoe from 10.0.0.5 port 22 ssh2"
            raw = socket.create_connection(("127.0.0.1", s.port), timeout=10)
            tls = pki.client_context(alpha).wrap_socket(raw, server_hostname="127.0.0.1")
            tls.sendall(str(len(line)).encode() + b" " + line)
            deadline = time.monotonic() + 5
            while not bus.drain("raw.events") and time.monotonic() < deadline:
                time.sleep(0.02)
            tls.close()
            msgs = bus.drain("raw.events")
        finally:
            s.stop()
        assert len(msgs) == 1, "the syslog-over-TLS line must be produced once"
        out["syslog_tls_meta"] = msgs[0].payload["meta"]
        ev, _ = ws2.normalize_one(msgs[0].payload)
        out["syslog_tls"] = ev


def post(port: int, token: str, record: dict, source_type: str = "sysmon") -> int:
    """POST one Sysmon record through the gateway: the listener trusts 127.0.0.1 as a proxy, so the client
    address ws1 stamps into meta.shipper_ip is the X-Forwarded-For hop, the Docker Desktop gateway."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("POST", f"/v1/ingest?source_type={source_type}", body=json.dumps(record).encode(),
                     headers={"Authorization": f"Bearer {token}", "X-Forwarded-For": GATEWAY})
        r = conn.getresponse()
        r.read()
        return r.status
    finally:
        conn.close()


def normalized(raw_payload: dict) -> dict:
    ev, errors = ws2.normalize_one(raw_payload)
    if ev is None or errors:
        raise AssertionError(f"ws2 did not normalize {raw_payload.get('source_type')}: {errors}")
    return ev


def bus_forgeries(genuine: dict) -> dict:
    """(f) payloads a producer with bus access (no ws1) could write, normalized by the real WS-2."""
    import copy  # noqa: PLC0415
    out: dict = {}
    unsigned = copy.deepcopy(genuine)
    unsigned["meta"].pop("sender_auth_sig", None)
    unsigned["meta"]["ingest_id"] = "forged-0001"
    out["forged_unsigned"] = normalized(unsigned)
    moved = copy.deepcopy(genuine)
    moved["raw"] = sysmon("wks-a", ProcessGuid="{" + GUID_PARENT + "}", ParentProcessGuid="{" + GUID_SELF + "}")
    out["forged_moved"] = normalized(moved)
    os.environ.pop("FENGARDE_SENDER_AUTH_KEY")
    try:
        out["genuine_without_ws2_key"] = normalized(copy.deepcopy(genuine))
    finally:
        os.environ["FENGARDE_SENDER_AUTH_KEY"] = SIGN_KEY
    return out


def collect_inputs() -> dict:
    """Run the real ws1 edges once; returns the normalized events every claim is graded on."""
    out: dict = {}
    # (a) spoofed UDP: the syslog dispatcher both listeners share, with the forged source as the peer
    bus = Bus()
    d = dispatch_mod.SyslogDispatcher(bus)
    line = ('<134>Jun 10 13:55:36 wks-jdoe sysmon[1]: ProcessGuid={' + GUID_SELF + '} '
            'sender_auth={"method":"token","id":"host-a"}')
    d.handle_line(line, FORGED_UDP_SRC)
    msgs = bus.drain("raw.events")
    assert len(msgs) == 1 and msgs[0].key == FORGED_UDP_SRC, "the forged source must be the peer (as B8 measured)"
    udp_raw = msgs[0].payload
    out["udp_meta"] = udp_raw["meta"]
    ev, _ = ws2.normalize_one(udp_raw)
    out["udp_syslog"] = ev  # generic_syslog: may be None if the catch-all rejects it; graded either way
    # the same datagram's meta on a KEY-CARRYING record whose body claims an authenticated sender
    body = sysmon("wks-jdoe", sender_auth={"method": "token", "id": "host-a"},
                  siem={"sender": {"ip": "10.0.0.5", "auth": {"method": "token", "id": "host-a"}}})
    out["udp_keyed"] = normalized({"source_type": "sysmon", "raw": body, "meta": udp_raw["meta"]})

    # (b)/(c) HTTP through the gateway: shared token and per-sender tokens on ONE real listener
    bus = Bus()
    c = http_mod.HttpJsonCollector(bus, ingest_token=SHARED, sender_tokens=TOKENS, host="127.0.0.1", port=0,
                                   trusted_proxies="127.0.0.1/32")
    c.start()
    try:
        sends = [("shared_a", SHARED, sysmon("wks-a")),
                 ("shared_forger", SHARED, sysmon("wks-a")),          # host-b, shared token, claims host-a
                 ("auth_a", TOKENS["host-a"], sysmon("wks-a")),
                 ("auth_a_again", TOKENS["host-a"], sysmon("wks-a")),
                 ("auth_forger", TOKENS["host-b"], sysmon("wks-a")),  # host-b's own token, claims host-a
                 # (e) agent_session: one runtime + one session, three ws1 credentials
                 ("agent_a", TOKENS["host-a"], mcp_call()),
                 ("agent_a_again", TOKENS["host-a"], mcp_call()),
                 ("agent_shared_forger", SHARED, mcp_call()),
                 ("agent_auth_forger", TOKENS["host-b"], mcp_call())]
        for name, tok, rec in sends:
            st = post(c.port, tok, rec, "mcp_agent" if name.startswith("agent_") else "sysmon")
            assert st == 200, f"{name}: ingest must accept, got {st}"
        st = post(c.port, TOKENS["host-a"][:-1] + "X", sysmon("wks-a"))
        assert st == 401, f"a near-miss per-sender token must be refused, got {st}"
        msgs = bus.drain("raw.events")
    finally:
        c.stop()
    assert len(msgs) == len(sends)
    for (name, _, _), m in zip(sends, msgs):
        out[name + "_meta"] = m.payload["meta"]
        out[name] = normalized(m.payload)
    out["auth_a_payload"] = msgs[2].payload
    out.update(bus_forgeries(out["auth_a_payload"]))
    cert_inputs(out)
    return out


def claims(inp: dict) -> dict:
    """Every S2 claim on the CURRENT ``ca.build_causal_keys``: ``{claim: holds}``."""
    results: dict = {}

    def need(name: str, ok: bool) -> None:
        results[name] = bool(ok)

    def keys(ev):
        return ca.build_causal_keys(ev) if ev else []

    def trusts(ev):
        return {k["scope_trust"] for k in keys(ev)}

    def hashes(ev):
        return {(k["ns"], k["role"], k["h"]) for k in keys(ev)}

    need("(a) the spoofed UDP datagram's generic_syslog event carries no observed key",
         "observed" not in trusts(inp["udp_syslog"]))
    need("(a) the spoofed UDP meta on a key-carrying record yields keys, all asserted (body-claimed auth ignored)",
         bool(keys(inp["udp_keyed"])) and trusts(inp["udp_keyed"]) == {"asserted"})
    need("(b) gateway-stamped HTTP with the shared token: keys exist and are all asserted",
         bool(keys(inp["shared_a"])) and trusts(inp["shared_a"]) == {"asserted"}
         and trusts(inp["shared_forger"]) == {"asserted"})
    need("(c) per-sender token through the same gateway: every key observed",
         bool(keys(inp["auth_a"])) and trusts(inp["auth_a"]) == {"observed"})
    need("(c) the same authenticated sender reproduces its keys exactly (positive control)",
         hashes(inp["auth_a"]) == hashes(inp["auth_a_again"]) and bool(hashes(inp["auth_a"])))
    need("(c) a forger with its OWN token and host-a's Computer/GUIDs shares NO key with host-a",
         bool(hashes(inp["auth_forger"])) and hashes(inp["auth_forger"]).isdisjoint(hashes(inp["auth_a"])))
    def agent_h(ev):
        return {k["h"] for k in keys(ev) if k["ns"] == "agent"}

    need("(e) agent_session: the token-bound agent key exists and is declared, never observed",
         bool(agent_h(inp["agent_a"])) and {k["scope_trust"] for k in keys(inp["agent_a"]) if k["ns"] == "agent"}
         == {"declared"})
    need("(e) agent_session: the same per-sender token reproduces the agent key (positive control)",
         agent_h(inp["agent_a"]) == agent_h(inp["agent_a_again"]) and bool(agent_h(inp["agent_a"])))
    need("(e) agent_session: a shared-token forger with the same runtime + session gets a DIFFERENT agent key",
         bool(agent_h(inp["agent_shared_forger"])) and agent_h(inp["agent_shared_forger"]).isdisjoint(agent_h(inp["agent_a"])))
    need("(e) agent_session: a forger with its OWN token and the same runtime + session gets a DIFFERENT agent key",
         bool(agent_h(inp["agent_auth_forger"])) and agent_h(inp["agent_auth_forger"]).isdisjoint(agent_h(inp["agent_a"])))
    proxy = json.loads(json.dumps(inp["auth_a"]))
    proxy["siem"]["sender"]["auth"]["method"] = "proxy_mtls"
    need("(c) a method no ws1 listener verifies yet (proxy_mtls) is not accepted: asserted",
         trusts(proxy) == {"asserted"})
    need("(g) client certificate through the same gateway: every key observed",
         bool(keys(inp["cert_a"])) and trusts(inp["cert_a"]) == {"observed"})
    need("(g) the same certificate sender reproduces its keys exactly (positive control)",
         hashes(inp["cert_a"]) == hashes(inp["cert_a_again"]) and bool(hashes(inp["cert_a"])))
    need("(g) two certificates behind one gateway are two identities: the forger's own certificate shares NO key",
         bool(hashes(inp["cert_forger"])) and trusts(inp["cert_forger"]) == {"observed"}
         and hashes(inp["cert_forger"]).isdisjoint(hashes(inp["cert_a"])))
    need("(g) a certificate identity never equals a token identity with the same id (method is in the hash)",
         inp["cert_host_a_meta"].get("sender_auth") == {"method": "mtls", "id": "host-a"}
         and bool(hashes(inp["cert_host_a"])) and hashes(inp["cert_host_a"]).isdisjoint(hashes(inp["auth_a"])))
    need("(g) a syslog line over TLS is bound to its certificate's sender by ws4",
         inp["syslog_tls"] is not None and ca.sender_binding(inp["syslog_tls"])
         == (json.dumps(["syslog_tls", "alpha"], separators=(",", ":")), True))
    need("(f) a sender_auth written onto the bus without ws1's signature: keys exist and are all asserted",
         bool(keys(inp["forged_unsigned"])) and trusts(inp["forged_unsigned"]) == {"asserted"})
    need("(f) host-a's genuine signed meta copied onto the forger's record: keys exist and are all asserted",
         bool(keys(inp["forged_moved"])) and trusts(inp["forged_moved"]) == {"asserted"})
    need("(f) WS-2 without FENGARDE_SENDER_AUTH_KEY keeps even a genuine record asserted (fail closed)",
         bool(keys(inp["genuine_without_ws2_key"])) and trusts(inp["genuine_without_ws2_key"]) == {"asserted"})
    return results


def main() -> int:
    inp = collect_inputs()
    m = inp
    _check("setup: ws1 stamped the gateway as shipper_ip on every HTTP batch (real trusted-proxy path)",
           all(m[n + "_meta"].get("shipper_ip") == GATEWAY for n in
               ("shared_a", "shared_forger", "auth_a", "auth_a_again", "auth_forger")))
    _check("setup: ws1 signed every sender_auth it wrote (meta.sender_auth_sig), and only those",
           all("sender_auth_sig" in m[n + "_meta"] for n in ("auth_a", "auth_a_again", "auth_forger"))
           and all("sender_auth_sig" not in m[n + "_meta"] for n in ("shared_a", "shared_forger")))
    _check("setup: ws1 wrote sender_auth ONLY for per-sender tokens, naming the token's sender",
           "sender_auth" not in m["shared_a_meta"] and "sender_auth" not in m["shared_forger_meta"]
           and m["auth_a_meta"].get("sender_auth") == {"method": "token", "id": "host-a"}
           and m["auth_forger_meta"].get("sender_auth") == {"method": "token", "id": "host-b"})
    _check("setup (g): ws1 wrote sender_auth from the client certificate's CN, signed, behind the gateway address",
           m["cert_a_meta"].get("sender_auth") == {"method": "mtls", "id": "alpha"}
           and m["cert_forger_meta"].get("sender_auth") == {"method": "mtls", "id": "beta"}
           and all("sender_auth_sig" in m[n + "_meta"] and m[n + "_meta"].get("shipper_ip") == GATEWAY
                   for n in ("cert_a", "cert_a_again", "cert_forger"))
           and m["syslog_tls_meta"].get("sender_auth") == {"method": "syslog_tls", "id": "alpha"})
    _check("setup (g): a certificate from another CA with CN alpha is refused at the handshake (no response)",
           m["cert_rogue_status"] is None)
    _check("setup: the syslog path writes no shipper_ip and no sender_auth (B8: syslog never reaches siem.sender)",
           "shipper_ip" not in m["udp_meta"] and "sender_auth" not in m["udp_meta"])
    _check("setup: WS-2 carried siem.sender.auth from meta, and none for the UDP/body-claimed record",
           m["auth_a"]["siem"]["sender"].get("auth") == {"method": "token", "id": "host-a"}
           and "auth" not in (m["udp_keyed"]["siem"].get("sender") or {})
           and "auth" not in m["shared_a"]["siem"]["sender"])
    _check("setup: the shared-token forger's asserted keys COLLIDE with host-a's (why a shared address is no identity)",
           {(k["ns"], k["h"]) for k in ca.build_causal_keys(m["shared_forger"])}
           == {(k["ns"], k["h"]) for k in ca.build_causal_keys(m["shared_a"])})

    results = claims(inp)
    for name, ok in results.items():
        _check(name, ok)

    # (d) MUTATION: each mutant replaces ws4's sender_binding (build_causal_keys looks it up at call time)
    orig = ca.sender_binding

    def pre_s2(ev):
        """The rule S2 replaces: WS1_DIRECT + any peer ip binds, and the ip is the hashed sender."""
        ip = ((ev.get("siem") or {}).get("sender") or {}).get("ip")
        bound = ca.ws1_direct_is_set() and isinstance(ip, str) and bool(ip.strip())
        return (ip.strip() if bound else ""), bound

    def any_sender(ev):
        """Any siem.sender (ip, source or auth) counts as an identity."""
        s = (ev.get("siem") or {}).get("sender") or {}
        return (json.dumps(s, sort_keys=True), True) if s else ("", False)

    def any_method(ev):
        """The method allowlist removed: any auth marker with an id binds."""
        a = (((ev.get("siem") or {}).get("sender") or {}).get("auth") or {})
        sid = a.get("id")
        return (json.dumps([a.get("method"), sid]), True) if isinstance(sid, str) and sid.strip() else ("", False)

    def unhashed(ev):
        """Authenticated keys labelled observed, but the sender left out of the hash."""
        _, bound = orig(ev)
        return "", bound

    for label, mutant, must_fail in (
            ("pre-S2 rule (WS1_DIRECT + peer ip)", pre_s2,
             "(b) gateway-stamped HTTP with the shared token: keys exist and are all asserted"),
            ("any siem.sender is an identity", any_sender,
             "(b) gateway-stamped HTTP with the shared token: keys exist and are all asserted"),
            ("any auth method accepted", any_method,
             "(c) a method no ws1 listener verifies yet (proxy_mtls) is not accepted: asserted"),
            ("observed label without the sender in the hash", unhashed,
             "(c) a forger with its OWN token and host-a's Computer/GUIDs shares NO key with host-a")):
        ca.sender_binding = mutant
        try:
            got = [n for n, ok in claims(inp).items() if not ok]
        finally:
            ca.sender_binding = orig
        _check(f"(d) MUTATION {label}: the claim set goes red, incl. '{must_fail[:60]}...'",
               must_fail in got, str(got))
    _check("(d) the real ws4 sender_binding is restored", ca.sender_binding is orig)

    # (g) MUTATION (review of #322): ws4 hashes the sender id without its method
    orig = ca.sender_binding

    def id_only(event):
        sender, bound = orig(event)
        return (json.dumps(json.loads(sender)[1]) if bound else sender), bound
    ca.sender_binding = id_only
    try:
        got = [n for n, ok in claims(inp).items() if not ok]
    finally:
        ca.sender_binding = orig
    _check("(g) MUTATION ws4 drops the method from the sender hash: the token/certificate separation claim goes red",
           "(g) a certificate identity never equals a token identity with the same id (method is in the hash)" in got,
           str(got))

    # (g) MUTATION: ws4 back to tokens only (the pre-S2-M allowlist)
    orig_methods = ca.AUTHENTICATED_METHODS
    ca.AUTHENTICATED_METHODS = frozenset({"token"})
    try:
        got = [n for n, ok in claims(inp).items() if not ok]
    finally:
        ca.AUTHENTICATED_METHODS = orig_methods
    _check("(g) MUTATION ws4 accepts tokens only: the certificate claims go red",
           "(g) client certificate through the same gateway: every key observed" in got
           and "(g) a syslog line over TLS is bound to its certificate's sender by ws4" in got, str(got))

    # (d) MUTATION S1 (review of #266): the agent key hashed without S2's sender binding
    orig_kh = ca.key_hash

    def agent_unbound(tenant, ns, sender, scope, value):
        return orig_kh(tenant, ns, "" if ns == "agent" else sender, scope, value)

    ca.key_hash = agent_unbound
    try:
        got = [n for n, ok in claims(inp).items() if not ok]
    finally:
        ca.key_hash = orig_kh
    must = "(e) agent_session: a forger with its OWN token and the same runtime + session gets a DIFFERENT agent key"
    _check("(d) MUTATION agent key ignores the sender binding: the claim set goes red, incl. the agent forger claim",
           must in got, str(got))
    _check("(d) the real ws4 key_hash is restored", ca.key_hash is orig_kh)

    # (f) MUTATION: WS-2 copies meta.sender_auth without checking ws1's signature, with or without a key (the
    # pre-integrity behaviour). The whole check is replaced: the no-key guard sits in front of the signature check.
    orig_check = ws2._check_sender_auth

    def unverified(payload):
        a = ((payload or {}).get("meta") or {}).get("sender_auth")
        return (a.get("method"), a.get("id")) if isinstance(a, dict) else None

    ws2._check_sender_auth = unverified
    try:
        mutated = {**inp, **bus_forgeries(inp["auth_a_payload"])}
        got = [n for n, ok in claims(mutated).items() if not ok]
    finally:
        ws2._check_sender_auth = orig_check
    _check("(f) MUTATION WS-2 copies sender_auth unverified: every (f) claim goes red",
           sum(n.startswith("(f)") for n in got) == 3, str(got))
    _check("(f) the real WS-2 check is restored", ws2._check_sender_auth is orig_check)

    print()
    if FAILS:
        print(f"FAILED: {len(FAILS)} check(s)")
        return 1
    print("[OK] ADR-012 S2 sender trust: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
