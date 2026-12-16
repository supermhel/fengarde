"""ADR-012 WP 5: build the alert's ``causal_keys`` from the TRIGGER event only.

Pure and stateless. Hashing is done by ``shared.causal_keys.key_hash`` (the one
shared implementation); this module only picks the raw values and their scope
and decides the trust level.

Trust (ADR-012 "Scope trust", as amended by S2 on 2026-12-02):

* ``scope_trust`` is ``observed`` ONLY when the trigger event carries
  ``siem.sender.auth = {method, id}`` with ``method`` in
  ``AUTHENTICATED_METHODS`` and a non-empty ``id``: ws1 writes that marker only
  when the channel itself verified a credential naming ONE sender (today: a
  per-sender HTTP ingest token). The sender part of the hash is then the
  canonical JSON ``[method, id]``. Otherwise the sender is the empty string and
  the trust is ``asserted``.
* A peer address (``siem.sender.ip``) is NEVER an identity: on Docker Desktop
  every outside sender reaches ws1 as the gateway address (B8,
  docs/reports/live-verification-2026-12-02.md section 5), and a UDP source can be
  forged. It is neither hashed as the sender nor a reason for ``observed``.
* ``FENGARDE_WS1_DIRECT`` is retired: it no longer upgrades trust and no longer
  puts anything into the hash (``ws1_direct_is_set`` exists only so ws4 can warn
  an operator who still sets it).
* ``agent`` keys are self-declared by the monitored software: always
  ``declared``.

Fail closed: a key with no scope (no ``siem.key_scope`` value for it) is not
emitted, because an unscoped value could join events across hosts.
"""
from __future__ import annotations

import json
import os
from typing import Any, Optional

from shared.causal_keys import key_hash

MAX_KEYS = 6
_TRUE = ("1", "true", "yes", "on")

#: ADR-012 S2: channel-authentication methods whose ``siem.sender.auth`` marker makes a key ``observed``. Only
#: methods some ws1 listener really verifies belong here: ``token`` (per-sender HTTP ingest token), ``mtls`` (the
#: ws1 client-certificate HTTP listener verified the certificate against the operator's client CA) and
#: ``syslog_tls`` (RFC 5425 syslog over TLS, same verification); S2-M, tests in
#: ``ws1-collectors/test_client_cert_identity.py``. ``proxy_mtls`` (a certificate verified by a reverse proxy and
#: forwarded in a header) is named in the amendment but not built, so it is NOT accepted (fail closed).
AUTHENTICATED_METHODS = frozenset({"token", "mtls", "syslog_tls"})


def ws1_direct_is_set() -> bool:
    """True when the retired ``FENGARDE_WS1_DIRECT`` is still set (ws4 logs a warning; it changes no key)."""
    return os.environ.get("FENGARDE_WS1_DIRECT", "").strip().lower() in _TRUE


def sender_binding(event: dict) -> tuple[str, bool]:
    """``(sender, bound)`` for the key hash: ``bound`` only for an authenticated-channel identity (see module doc).

    The sender string is canonical JSON ``[method, id]`` so ``("a", "b:c")`` and ``("a:b", "c")`` cannot collide.
    A peer ip, a self-label, the shared token or any flag never binds."""
    auth = _d(_d(_d(event.get("siem")).get("sender")).get("auth"))
    method, sid = auth.get("method"), auth.get("id")
    if (isinstance(method, str) and method in AUTHENTICATED_METHODS
            and isinstance(sid, str) and sid.strip()):
        return json.dumps([method, sid.strip()], separators=(",", ":")), True
    return "", False


def _d(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def _flow_scope(siem: dict, sensor: Any, host: Any, bound_sender: str = "") -> Optional[str]:
    """Sensor ids like "suricata"/"zeek" are not unique per deployment, so a flow
    scope is (sensor, qualifier) with qualifier = host, else the authenticated
    sender (``bound_sender``, ADR-012 S2), else siem.sender.ip, else
    siem.sender.source. No qualifier: no flow key (fail closed). Encoded as
    canonical JSON so the pair cannot be forged by a delimiter in either part.

    A bound sender comes before the peer ip (review L3): the credential already names the sensor, so an authenticated
    Zeek sensor whose address changes (gateway, DHCP, dual-homed) keeps its flow links. Unbound events keep the ip."""
    if not isinstance(sensor, str) or not sensor.strip():
        return None
    sender = _d(siem.get("sender"))
    for q in (host, bound_sender, sender.get("ip"), sender.get("source")):
        if isinstance(q, str) and q.strip():
            return json.dumps([sensor.strip(), q.strip()], separators=(",", ":"))
    return None


def _agent_scope(siem: dict, sensor: Any, runtime: Any) -> Optional[str]:
    """ADR-012 agent_session scope (S12): (runtime, qualifier). ``runtime`` is the agent id the mcp_agent
    parser stamps; it is the agent's SELF-REPORTED name (a product name like "claude-code"), not an
    instance, so two machines running the same agent would share it. The qualifier is siem.sender.ip, else
    siem.sender.source, exactly as for a flow: it keeps two senders' sessions apart (uniqueness, not trust;
    the key stays ``declared``). No qualifier: no agent key (fail closed). Only the mcp_agent parser's
    scope counts (``sensor == "mcp_agent"``)."""
    if sensor != "mcp_agent" or not isinstance(runtime, str) or not runtime.strip():
        return None
    sender = _d(siem.get("sender"))
    for q in (sender.get("ip"), sender.get("source")):
        if isinstance(q, str) and q.strip():
            return json.dumps([runtime.strip(), q.strip()], separators=(",", ":"))
    return None


def _candidates(event: dict) -> list[tuple[str, str, Any, Any]]:
    """(ns, role, raw_value, scope) in a fixed order, so output is deterministic."""
    siem = _d(event.get("siem"))
    sender, bound = sender_binding(event)
    scope = _d(siem.get("key_scope"))
    host, sensor = scope.get("host"), scope.get("sensor")
    actor = _d(event.get("actor"))
    proc = _d(actor.get("process"))
    out: list[tuple[str, str, Any, Any]] = [
        ("proc", "self", proc.get("uid"), host),
        ("proc", "parent", _d(proc.get("parent_process")).get("uid"), host),
        ("logon", "self", _d(actor.get("session")).get("uid"), host),
        ("flow", "self", _d(event.get("connection_info")).get("uid"), _flow_scope(siem, sensor, host, sender if bound else "")),
        # ADR-012 agent_session: scope = (agent runtime WS-2's mcp_agent parser stamps, sender), never a host.
        ("agent", "self", _d(_d(event.get("unmapped")).get("mcp")).get("session_id"),
         _agent_scope(siem, sensor, scope.get("runtime"))),
    ]
    return out


def build_causal_keys(event: dict) -> list[dict]:
    siem = _d(event.get("siem"))
    tenant = siem.get("tenant") or "default"
    sender, bound = sender_binding(event)
    keys: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for ns, role, raw, scope in _candidates(event):
        if not isinstance(scope, str) or not scope.strip():
            continue
        h: Optional[str] = key_hash(tenant, ns, sender, scope.strip(), raw)
        if h is None or (ns, role, h) in seen:
            continue
        seen.add((ns, role, h))
        trust = "declared" if ns == "agent" else ("observed" if bound else "asserted")
        keys.append({"ns": ns, "role": role, "h": h, "scope_trust": trust})
        if len(keys) >= MAX_KEYS:
            break
    return keys
