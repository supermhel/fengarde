"""Siemens SCALANCE / RUGGEDCOM lines through the REAL syslog ingest path: ws1 -> WS-2 -> WS-4.

PR #304 review, finding 1: no shipped ingest path delivered the plain SCALANCE sentences to siemens_netsyslog,
so ot_netdevice_default_credential_logon could never fire on production input. This test pins the path that
now works: WS-1's SyslogDispatcher (the code behind the UDP 5514 / TCP 5515 listeners) stamps every line
``generic_syslog``; WS-2's claim-checked content routing hands a SCALANCE sentence to siemens_netsyslog only
when the parser fully parses it, the PRI facility is local0 and the interface word is a documented one; WS-4
runs the real rule set. Lines that fail those checks stay generic events and fire neither rule.

The lines are SYNTHETIC (written from the templates in Siemens doc 109805218 V1.0; documentation addresses,
made-up users and hostnames). This proves the software path, not behaviour on a device capture.
Zero infra (memory bus).

Run: python services/ws2-normalization/test_siemens_syslog_e2e.py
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

BURST_ID = "a569d240-70e1-492e-9020-e5dd518d7ed7"     # ot_netdevice_failed_logon_burst
DEFAULT_ID = "54ebdd14-7cec-40f3-8853-16134505c46a"   # ot_netdevice_default_credential_logon
SWITCH_PEER = "192.0.2.21"
ROUTER_PEER = "192.0.2.22"
APP_PEER = "192.0.2.23"

# SCALANCE, facility local0 (<131> = local0.err, <134> = local0.info), documented interface words
SCALANCE_FAILS = [f"<131>Dec  8 10:00:{s:02d} sw-cell3 WBM: User guess{s} failed to log in from 203.0.113.66."
                  for s in range(5)]
SCALANCE_DEFAULT = "<134>Dec  8 10:00:09 sw-cell3 SSH: Default user admin logged in from 198.51.100.7."
# RUGGEDCOM RX1400, facility authpriv (<83> = authpriv.err): routed by its own distinct shape
RUGGEDCOM_FAILS = [f"<83>Dec  8 10:01:{s:02d} rx1400-a confd[812]: login failed, reason='Bad password', "
                   f"user='tech{s}', context='cli', proto='ssh', user ipaddr='203.0.113.{70 + s}'" for s in range(5)]
# Look-alikes that must stay generic: an application on facility user, an unknown interface word on local0,
# and a documented word on a non-local0 facility.
LOOKALIKES = (["<14>Dec  8 10:02:00 app01 Console: User bob logged in."]
              + [f"<134>Dec  8 10:02:{s:02d} app01 Worker: Default user admin logged in." for s in range(1, 3)]
              + [f"<38>Dec  8 10:02:{s:02d} app01 WBM: User guess{s} failed to log in from 203.0.113.99."
                 for s in range(3, 9)])


def _import_service(ws_dir: str, mod: str = "main"):
    """Import a service module with its own dir first (several share `main`); mirrors tools/demo_e2e.py."""
    p = str(SERVICES / ws_dir)
    while p in sys.path:
        sys.path.remove(p)
    sys.path.insert(0, p)
    return importlib.import_module(mod)


def _pipeline(lines_by_peer):
    """Feed lines through ws1's dispatcher, then WS-2 and WS-4 on one memory bus. Returns
    (normalized events, alerts)."""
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


class TestSiemensSyslogEndToEnd(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        lines = ([(SWITCH_PEER, line) for line in SCALANCE_FAILS] + [(SWITCH_PEER, SCALANCE_DEFAULT)]
                 + [(ROUTER_PEER, line) for line in RUGGEDCOM_FAILS] + [(APP_PEER, line) for line in LOOKALIKES])
        cls.normalized, cls.alerts = _pipeline(lines)

    def _alerts(self, rule_id):
        return [a for a in self.alerts if a.get("rule_id") == rule_id]

    def test_siemens_lines_are_normalized_by_the_siemens_parser(self):
        siemens = [e for e in self.normalized if e["siem"]["source_type"] == "siemens_netsyslog"]
        self.assertEqual(len(siemens), len(SCALANCE_FAILS) + 1 + len(RUGGEDCOM_FAILS),
                         [e["message"] for e in siemens])
        families = sorted({e["unmapped"]["siemens"]["family"] for e in siemens})
        self.assertEqual(families, ["ruggedcom", "scalance"])
        for e in siemens:
            self.assertEqual(e["type_uid"], e["class_uid"] * 100 + e["activity_id"])
        default = [e for e in siemens if e["unmapped"]["siemens"].get("default_account")]
        self.assertEqual(len(default), 1)
        self.assertEqual(default[0]["unmapped"]["siemens"]["device"], "sw-cell3")

    def test_lookalikes_stay_generic(self):
        generic = [e for e in self.normalized if e["siem"]["source_type"] == "generic_syslog"]
        self.assertEqual(len(generic), len(LOOKALIKES), [e.get("message") for e in generic])
        for e in generic:
            self.assertNotIn("siemens", e.get("unmapped") or {})

    def test_failed_logon_burst_fires_for_scalance_and_ruggedcom(self):
        hit = self._alerts(BURST_ID)
        self.assertEqual(len(hit), 2, [a.get("rule_title") for a in self.alerts])
        # the device is the logon target: dst_endpoint.hostname on the alert
        devices = sorted(a["dst_endpoint"].get("hostname") for a in hit)
        self.assertEqual(devices, ["rx1400-a", "sw-cell3"])

    def test_default_account_rule_fires_once_on_the_scalance_line(self):
        hit = self._alerts(DEFAULT_ID)
        self.assertEqual(len(hit), 1, [a.get("rule_title") for a in self.alerts])

    def test_lookalikes_fire_neither_rule(self):
        # 6 WBM failures on authpriv from app01 would cross the burst threshold if they were claimed
        for a in self._alerts(BURST_ID) + self._alerts(DEFAULT_ID):
            self.assertNotIn("app01", str(a))


# RUGGEDCOM ROS, facility local7 (<190> = local7.info, the ROS default), with ROS's own date/time/level/temperature
# prefix. Synthetic lines in the shapes of parsers/test_ruggedcom_ros.py.
ROS_PEER = "192.0.2.24"
ROS_FAILS = [f"<190>Dec 16 10:03:{s:02d} rsg-cell2 2026-12-16 10:03:{s:02d} INFO 37C "
             f"Failed SSH user 'guess{s}' login attempt 203.0.113.{80 + s}" for s in range(5)]
ROS_ONE_FAIL = "<190>Dec 16 10:03:31 rsg-cell9 2026-12-16 10:03:31 INFO 37C Failed Console user 'tech1' login attempt"


class TestRuggedcomRosBurstEndToEnd(unittest.TestCase):
    """2026-12-16: ot_netdevice_failed_logon_burst counts ruggedcom_ros failed logons, through the same ws1 path."""

    @classmethod
    def setUpClass(cls):
        lines = [(ROS_PEER, line) for line in ROS_FAILS + [ROS_ONE_FAIL]]
        cls.normalized, cls.alerts = _pipeline(lines)

    def test_ros_lines_are_normalized_by_the_ros_parser(self):
        ros = [e for e in self.normalized if e["siem"]["source_type"] == "ruggedcom_ros"]
        self.assertEqual(len(ros), len(ROS_FAILS) + 1, [e.get("message") for e in self.normalized])
        self.assertEqual({e["unmapped"]["siemens"]["device"] for e in ros}, {"rsg-cell2", "rsg-cell9"})

    def test_burst_fires_on_the_ros_switch_only(self):
        hit = [a for a in self.alerts if a.get("rule_id") == BURST_ID]
        self.assertEqual(len(hit), 1, [a.get("rule_title") for a in self.alerts])
        self.assertEqual(hit[0]["dst_endpoint"].get("hostname"), "rsg-cell2")


if __name__ == "__main__":
    unittest.main(verbosity=2)
