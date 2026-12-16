"""rule_probes -- a canonical reference burst for the stateful rules NO storyline exercises.

WHY THIS EXISTS (2026-10-02)
    The evasion searches measure how far an attacker must bend a burst before a
    stateful rule stops firing. That needs a burst that fires the rule to begin
    with. Ten of the 18 shipped stateful rules are exercised by a storyline
    (``it_intrusion`` / ``infra_takeover``); EIGHT are not, so nothing measured
    how evadable they are:

        agent_tool_call_burst        bank_mass_card_read
        common_beaconing             common_bruteforce_sourceless
        common_impossible_travel     common_password_spray
        common_rapid_account_lifecycle   ot_new_engineering_connection

    Each template here is a RAW source record in the format its REAL parser
    documents (WS-2 derives ``type_uid``; nothing is hand-set), sized at the
    rule's own threshold, with a setter per key kind so the searches can rotate
    the grouping key. Every template is self-verified by ``selfcheck()``: the
    burst fires its rule, the one-event-short burst does not, and a rotated key
    moves the grouping field the rule reads. A template that does not satisfy
    all three would silently report "evaded"/"never evaded" about a burst that
    never tested the rule.

REACHABILITY HONESTY
    ``common_impossible_travel`` only fires on the SAMPLE documentation prefixes
    in ``contracts/enrichment/geoip.yml`` (RFC 5737); its own description says it
    WILL NOT FIRE on production traffic until a real GeoIP is substituted. Its
    row is therefore ``production_reachable: false`` -- it measures a sample map.

SAFETY: simulation only. RFC 5737 addresses, ``.invalid`` names, no network.
STDLIB ONLY. Deterministic: no wall clock, no randomness.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Callable

BASE_MS = 1751500000000      # same fixed epoch as scenario.py / scenarios_extra.py


class ProbeSpec:
    """Duck-types ``scenario.ChainStepSpec`` -- the searches only read ``.label``."""

    def __init__(self, label: str) -> None:
        self.label = label

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"ProbeSpec({self.label!r})"


def _meta(tag: str, idx: int, ts: int, ip: str | None = None) -> dict:
    meta = {"received_at": ts, "ingest_id": f"ing-probe-{tag}-{idx:03d}",
            "trace_id": f"trace-probe-{tag}", "tenant_id": "acme"}
    if ip is not None:
        meta["ip"] = ip
    return meta


@dataclass
class Probe:
    key: str                              # rule-set key == the primary rule's file stem
    step: str                             # step label every event carries
    source_type: str
    n_events: int                         # reference burst size
    spacing_ms: int
    build: Callable[[int, int], tuple]    # (i, t_ms) -> (source_type, raw)
    setters: dict = field(default_factory=dict)     # kind -> fn(payload, j) -> bool
    production_reachable: bool = True
    reachability_basis: str = "parser emits the field the rule reads on real traffic"

    def payloads(self) -> list:
        spec = ProbeSpec(self.step)
        out = []
        for i in range(self.n_events):
            t = BASE_MS + i * self.spacing_ms
            st, raw = self.build(i, t)
            ip = raw.get("IpAddress") if isinstance(raw, dict) else None
            out.append((spec, {"source_type": st, "raw": raw, "meta": _meta(self.key, i, t, ip)}))
        return out


# --- per-kind setters: rewrite the field the rule's group_by reads ------------
def _dict_setter(field_name: str, fmt: str) -> Callable:
    def set_(p: dict, j: int) -> bool:
        p["raw"][field_name] = fmt.format(j=j)
        return True
    return set_


def _ssh_account(p: dict, j: int) -> bool:
    p["raw"] = re.sub(r"(for (?:invalid user )?)(\S+)( from )",
                      lambda m: f"{m.group(1)}user{j}{m.group(3)}", p["raw"], count=1)
    return True


# --- the eight templates --------------------------------------------------------
def _agent_tool_call_burst() -> Probe:
    def build(i, t):
        return "mcp_agent", {"ts": t, "session_id": "sess-probe-0", "agent": "probe-agent",
                             "server": "filesystem", "tool": "read_file",
                             "arguments": {"path": f"/data/report-{i:03d}.txt"}, "outcome": "success"}
    return Probe("agent_tool_call_burst", "agent_runaway", "mcp_agent", 100, 500, build,
                 {"session": _dict_setter("session_id", "sess-probe-{j}")})


def _bank_mass_card_read() -> Probe:
    def build(i, t):
        return "db_audit", {"operation": "SELECT", "object": "cards", "user": "report_svc",
                            "host": "db-prod-01", "ipAddress": "10.4.4.9", "timestamp": t}
    return Probe("bank_mass_card_read", "card_table_dump", "db_audit", 40, 2_000, build,
                 {"db_object": _dict_setter("object", "cards_{j}")})


def _common_beaconing() -> Probe:
    def build(i, t):
        return "cisco_asa", (f"%ASA-6-302013: Built outbound TCP connection {i} for "
                             f"outside:203.0.113.5/{40000 + i} (203.0.113.5/{40000 + i}) to "
                             f"inside:10.0.0.10/443 (10.0.0.10/443)")
    # 24 callbacks exactly 150 s apart (3450 s span): CV == 0, threshold 20 in 3600 s (Q15).
    def set_ip(p, j):
        p["raw"] = re.sub(r"(for \w+:)(\d{1,3}(?:\.\d{1,3}){3})(/\d+ \()(\d{1,3}(?:\.\d{1,3}){3})",
                          lambda m: f"{m.group(1)}198.18.77.{j + 10}{m.group(3)}198.18.77.{j + 10}",
                          p["raw"], count=1)
        return True
    return Probe("common_beaconing", "c2_beacon", "cisco_asa", 24, 150_000, build, {"ip": set_ip})


def _common_bruteforce_sourceless() -> Probe:
    def build(i, t):
        return "active_directory", {"EventID": 4625, "TimeCreated": t, "TargetUserName": f"guess{i:02d}",
                                    "Computer": "dc-probe-0", "IpAddress": "-"}
    return Probe("common_bruteforce_sourceless", "sourceless_guessing", "active_directory", 10, 2_000, build,
                 {"host": _dict_setter("Computer", "dc-probe-{j}")})


def _common_impossible_travel() -> Probe:
    countries = ("203.0.113.9", "198.51.100.9", "192.0.2.9")      # RU, CN, US (SAMPLE prefixes)

    def build(i, t):
        ip = countries[i % 2]
        return "linux_ssh", (f"Jun 10 13:55:{i:02d} db01 sshd[{3000 + i}]: Accepted password for "
                             f"victim from {ip} port {52000 + i} ssh2")
    return Probe("common_impossible_travel", "session_replay", "linux_ssh", 4, 600_000, build,
                 {"account": _ssh_account}, production_reachable=False,
                 reachability_basis=("contracts/enrichment/geoip.yml maps only RFC 5737 SAMPLE prefixes; the rule "
                                     "description states it WILL NOT FIRE on production traffic until a real GeoIP "
                                     "is substituted"))


def _common_password_spray() -> Probe:
    def build(i, t):
        return "active_directory", {"EventID": 4625, "TimeCreated": t, "TargetUserName": "victim",
                                    "Computer": "dc-probe-0", "WorkstationName": f"wks-{i}",
                                    "IpAddress": f"198.18.5.{i + 10}"}
    # 24 addresses (Q16, 2026-10-14): the set now includes the 24 h tier (threshold 20), and a
    # burst must exceed every threshold in the set to be split around a pause
    return Probe("common_password_spray", "credential_stuffing", "active_directory", 24, 5_000, build,
                 {"account": _dict_setter("TargetUserName", "victim{j}")})


def _common_password_spray_by_source() -> Probe:
    # 2026-10-20 (owner-approved rule): ONE source cycling 8 distinct accounts in 40 s (threshold 8 / 300 s).
    def build(i, t):
        return "active_directory", {"EventID": 4625, "TimeCreated": t, "TargetUserName": f"acct{i:02d}",
                                    "Computer": "dc-probe-0", "WorkstationName": "wks-spray",
                                    "IpAddress": "198.18.6.10"}

    def set_ip(p, j):
        p["raw"]["IpAddress"] = f"198.18.6.{j + 10}"
        return True
    return Probe("common_password_spray_by_source", "password_spray", "active_directory", 8, 5_000, build,
                 {"ip": set_ip})


def _common_port_sweep() -> Probe:
    # 2026-10-20 (owner-approved rule): ONE source denied on 445 across 15 distinct hosts in 30 s (threshold 15 / 60 s).
    def build(i, t):
        return "cisco_asa", (f"%ASA-4-106023: Deny tcp src outside:203.0.113.77/5000 "
                             f"dst inside:10.0.8.{i + 1}/445 by access-group acl_out")

    def set_ip(p, j):
        p["raw"] = p["raw"].replace("203.0.113.77", f"203.0.113.{j + 100}", 1)
        return True
    return Probe("common_port_sweep", "horizontal_sweep", "cisco_asa", 15, 2_000, build, {"ip": set_ip})


def _common_rapid_account_lifecycle() -> Probe:
    def build(i, t):
        return "windows_eventlog", {"EventID": 4720 if i % 2 == 0 else 4726, "TimeCreated": t,
                                    "SubjectUserName": "admin01", "TargetUserName": "tmp-backdoor",
                                    "Computer": "dc01"}
    return Probe("common_rapid_account_lifecycle", "create_then_delete", "windows_eventlog", 4, 60_000, build,
                 {"target_account": _dict_setter("TargetUserName", "tmp-backdoor{j}")})


def _ot_new_engineering_connection() -> Probe:
    def build(i, t):
        return "opcua_audit", {"eventType": "AuditCreateSessionEventType", "sourceName": "CreateSession",
                               "clientUserId": f"engineer{i:02d}", "clientAddress": f"10.20.0.{20 + i}",
                               "serverId": "plc-line3", "status": True, "time": t}
    return Probe("ot_new_engineering_connection", "ot_multi_source", "opcua_audit", 4, 10_000, build,
                 {"ot_server": _dict_setter("serverId", "plc-line{j}")})


def _common_ids_high_severity_alert() -> Probe:
    # 2026-11-20 (branch wp/flow-record-rules): a threshold-1 passthrough, so the reference burst is ONE Suricata alert
    # record of severity 1, in the shape of the real alert record (parsers/test_fixtures/suricata_eve_real.json) with
    # alert.severity set to 1 (derived: the capture holds severity 3 only). The key kind is the per-flow id.
    def build(i, t):
        return "suricata_eve", {"timestamp": "2026-07-02T21:06:40.000000+0000", "flow_id": 2055533764596995 + i,
                                "pcap_cnt": 4, "event_type": "alert", "src_ip": "198.18.9.10", "src_port": 33458,
                                "dest_ip": "10.16.1.1", "dest_port": 53, "proto": "UDP",
                                "alert": {"action": "allowed", "gid": 1, "signature_id": 9900001, "rev": 1,
                                          "signature": "FENGARDE-FIXTURE local rule: DNS query seen",
                                          "category": "", "severity": 1}, "app_proto": "dns"}

    def set_flow(p, j):
        p["raw"]["flow_id"] = 3_000_000_000_000_000 + j
        return True
    return Probe("common_ids_high_severity_alert", "ids_alert", "suricata_eve", 3, 1_000, build, {"ids_flow": set_flow})


def _common_refused_connection_scan() -> Probe:
    # 2026-11-19 (integration of WP-1.5 / PR #152): ONE source with Zeek conn_state S0/REJ toward 15 distinct
    # ports in 30 s (threshold 15 / 60 s, distinct dst_endpoint.port). Raw row = the shape of a real Zeek
    # conn.log TCP record (parsers/test_fixtures/zeek_json_real.json) with scan-shaped state/packets.
    def build(i, t):
        state = "S0" if i % 2 == 0 else "REJ"
        return "zeek_json", {"ts": t / 1000.0, "uid": f"Cprobe{i:03d}", "id.orig_h": "198.18.9.10",
                             "id.orig_p": 40000 + i, "id.resp_h": "10.0.0.8", "id.resp_p": 1000 + i,
                             "proto": "tcp", "duration": 0.0, "conn_state": state,
                             "history": "S" if state == "S0" else "Sr",
                             "orig_pkts": 1, "resp_pkts": 0 if state == "S0" else 1}

    def set_ip(p, j):
        p["raw"]["id.orig_h"] = f"198.18.9.{j + 20}"
        return True
    return Probe("common_refused_connection_scan", "refused_scan", "zeek_json", 15, 2_000, build, {"ip": set_ip})


def _ot_netdevice_failed_logon_burst() -> Probe:
    # 2026-12-08 (branch wp/siemens-netsyslog): five failed web logons on ONE Siemens SCALANCE device in 20 s
    # (threshold 5 / 300 s, group_by unmapped.siemens.device = the syslog HOSTNAME). Synthetic line written from
    # the message template in Siemens doc 109805218 V1.0 with documentation addresses / made-up values; the key kind
    # is the device. Labelled generic_syslog, as the ws1 syslog listener stamps every line, so the burst goes through
    # WS-2's claim-checked SCALANCE routing (local0, documented interface word) exactly as live traffic does.
    def build(i, t):
        return "generic_syslog", (f"<131>Dec  8 10:00:{i:02d} sw-probe-0 WBM: User guess{i:02d} "
                                  f"failed to log in from 203.0.113.66.")

    def set_device(p, j):
        p["raw"] = p["raw"].replace(" sw-probe-0 ", f" sw-probe-{j + 1} ", 1)
        return True
    return Probe("ot_netdevice_failed_logon_burst", "netdevice_guessing", "generic_syslog", 5, 4_000, build,
                 {"net_device": set_device},
                 reachability_basis="ws1 syslog-listener label; WS-2 routes the line to siemens_netsyslog by its "
                                    "claim-checked sniff")


_FACTORIES = (_agent_tool_call_burst, _bank_mass_card_read, _common_beaconing, _common_ids_high_severity_alert,
              _common_bruteforce_sourceless, _common_impossible_travel, _common_refused_connection_scan, _common_password_spray,
              _common_password_spray_by_source, _common_port_sweep, _common_rapid_account_lifecycle, _ot_new_engineering_connection,
              _ot_netdevice_failed_logon_burst)


def all_probes() -> dict:
    """rule-set key -> Probe, in a fixed (alphabetical) order."""
    probes = [f() for f in _FACTORIES]
    return {p.key: p for p in sorted(probes, key=lambda x: x.key)}


def get(key: str) -> Probe:
    return all_probes()[key]


def clone_payloads(payloads: list) -> list:
    return copy.deepcopy(payloads)
