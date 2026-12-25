"""RUGGEDCOM ROS lines through the REAL syslog ingest path: ws1 -> WS-2 -> WS-4.

PR #326 review, nit 8: the docs say ROS lines are reached through the ws1 syslog listener and that ROS failed logons
carrying a source address are counted by common_bruteforce; this test pins both. WS-1's SyslogDispatcher (the code
behind the UDP 5514 / TCP 5515 listeners) stamps every line ``generic_syslog``; WS-2's claim-checked content routing
hands a line to ruggedcom_ros only when that parser fully parses it; WS-4 runs the real rule set. It also pins review
finding 2 end to end: account names carrying another product's sniff marker ("sshd[", "%ASA-") stay ROS failures.

The lines are SYNTHETIC (written from the templates in the RUGGEDCOM ROS v5.5 Configuration Manual,
C79000-G8976-1472-01, section 1.3; documentation addresses, made-up users and hostnames). This proves the software
path, not behaviour on a device capture. Zero infra (memory bus).

Run: python services/ws2-normalization/test_ruggedcom_ros_e2e.py
"""
from __future__ import annotations

import importlib
import os
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
os.environ["BUS_BACKEND"] = "memory"
sys.path.insert(0, str(SERVICES / "ws1-collectors"))  # for `collectors`
sys.path.insert(0, str(SERVICES))                     # for `shared`
sys.path.insert(0, str(HERE))                         # ws2 `main` / `parsers` win

from shared.bus import Bus  # noqa: E402
from collectors.syslog_dispatch import SyslogDispatcher  # noqa: E402
import main as ws2  # noqa: E402

BRUTEFORCE_ID = "6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01"   # common_bruteforce: 10 failures / 60 s per source IP
SWITCH_PEER = "192.0.2.31"
APP_PEER = "192.0.2.33"
PFX = "2026-12-15 10:00:00 INFO 37C "

# 12 failed SSH logons on switch rsg-cell2 from ONE source, local7 (<190> = local7.info, the ROS default facility)
PLAIN_FAILS = [f"<190>Dec 15 10:00:{s:02d} rsg-cell2 {PFX}Failed SSH user 'guess{s}' login attempt 203.0.113.66"
               for s in range(12)]
# the same from another source, with account names that carry other products' sniff markers
HOSTILE_FAILS = [f"<190>Dec 15 10:01:{s:02d} rsg-cell2 {PFX}Failed SSH user '{name}' login attempt 203.0.113.77"
                 for s, name in enumerate([f"sshd[{i}" for i in range(6)] + [f"x%ASA-4-{i}:y" for i in range(6)])]
# and from a third, the same failures as a relay would re-frame them with an RFC 5424 header
RELAYED_FAILS = [f"<190>1 2026-12-15T10:01:{s:02d}Z rsg-cell2 - - - - Failed SSH user 'guess{s}' login attempt "
                 "203.0.113.88" for s in range(12)]
OTHERS = [f"<190>Dec 15 10:02:00 rsg-cell2 {PFX}Console user 'tech1' logged in with admin level",
          f"<190>Dec 15 10:02:05 rsg-cell2 {PFX}HTTPS user 'tech1' (198.51.100.7) Passwords Guest Password - MODIFIED."]
# look-alikes that must stay generic: ROS wording in an application message that is not one anchored template
LOOKALIKES = [f"<14>Dec 15 10:03:{s:02d} app01 app[7]: Failed SSH user 'guess{s}' login attempt from 203.0.113.99 "
              "via the jump host" for s in range(12)]


# 12 refused devices on the ports of one switch (802.1X); more than any threshold in the rule set for a device
PORT_FAILS = [f"<188>Dec 15 10:04:{s:02d} rsg-cell9 2026-12-15 10:04:{s:02d} WARN 43C 802.1X port {s % 4 + 1} auth "
              f"failed, addr 00-0A-DC-12-30-{s:02X}, 1" for s in range(12)]


def _import_service(ws_dir: str, mod: str = "main"):
    """Import a service module with its own dir first (several share `main`); mirrors tools/demo_e2e.py."""
    p = str(SERVICES / ws_dir)
    while p in sys.path:
        sys.path.remove(p)
    sys.path.insert(0, p)
    return importlib.import_module(mod)


def _pipeline(lines_by_peer):
    """Feed lines through ws1's dispatcher, then WS-2 and WS-4 on one memory bus. Returns (normalized, alerts)."""
    bus = Bus()
    dispatcher = SyslogDispatcher(bus)
    for peer, line in lines_by_peer:
        dispatcher.handle_line(line, peer)
    raw = [m.payload for m in bus.consume("raw.events", group="cg-test-raw")]
    assert raw and all(p["source_type"] == "generic_syslog" for p in raw), "ws1 must stamp generic_syslog"

    c2 = ws2.run(bus)
    assert c2["normalized"] == len(lines_by_peer), c2
    normalized = [m.payload for m in bus.consume("normalized.events", group="cg-test-norm")]

    for m in ("main", "engine", "scoring"):
        sys.modules.pop(m, None)
    ws4 = _import_service("ws4-detection")
    ws4.run(bus, ws4.Detector())
    alerts = [m.payload for m in bus.consume("alerts", group="cg-test-alerts")]
    return normalized, alerts


class TestRuggedcomRosSyslogEndToEnd(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        lines = ([(SWITCH_PEER, line) for line in PLAIN_FAILS + HOSTILE_FAILS + RELAYED_FAILS + OTHERS]
                 + [(APP_PEER, line) for line in LOOKALIKES])
        cls.normalized, cls.alerts = _pipeline(lines)

    def test_ros_lines_are_normalized_by_the_ros_parser(self):
        ros = [e for e in self.normalized if e["siem"]["source_type"] == "ruggedcom_ros"]
        sent = PLAIN_FAILS + HOSTILE_FAILS + RELAYED_FAILS + OTHERS
        self.assertEqual(len(ros), len(sent), [e["message"] for e in ros])
        for e in ros:
            self.assertEqual(e["type_uid"], e["class_uid"] * 100 + e["activity_id"])
            self.assertEqual(e["unmapped"]["siemens"]["device"], "rsg-cell2")
        hostile = sorted(e["actor"]["user"]["name"] for e in ros if e.get("src_endpoint", {}).get("ip") == "203.0.113.77")
        self.assertEqual(len(hostile), len(HOSTILE_FAILS), hostile)
        self.assertEqual({(e["class_uid"], e["activity_id"]) for e in ros}, {(3002, 4), (3002, 1), (3003, 3)})

    def test_lookalikes_stay_generic(self):
        generic = [e for e in self.normalized if e["siem"]["source_type"] == "generic_syslog"]
        self.assertEqual(len(generic), len(LOOKALIKES), [e.get("message") for e in generic])

    def test_common_bruteforce_fires_per_source_including_hostile_names(self):
        hit = [a for a in self.alerts if a.get("rule_id") == BRUTEFORCE_ID]
        sources = sorted({(a.get("src_endpoint") or {}).get("ip") for a in hit})
        self.assertEqual(sources, ["203.0.113.66", "203.0.113.77", "203.0.113.88"], [a.get("rule_title") for a in self.alerts])

    def test_no_network_accept_forged_from_an_account_name(self):
        self.assertFalse([e for e in self.normalized if e["siem"]["source_type"] == "cisco_asa"])


class TestRuggedcomPortSecurityEndToEnd(unittest.TestCase):

    def test_port_failures_are_normalized_and_raise_no_alert(self):
        normalized, alerts = _pipeline([(SWITCH_PEER, line) for line in PORT_FAILS])
        self.assertEqual(len(normalized), len(PORT_FAILS))
        self.assertEqual({(e["siem"]["source_type"], e["unmapped"]["siemens"]["event"]) for e in normalized},
                         {("ruggedcom_ros", "port_auth_failed")})
        self.assertEqual([a.get("rule_id") for a in alerts], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
