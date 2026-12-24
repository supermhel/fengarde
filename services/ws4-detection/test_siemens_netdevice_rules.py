"""ot_netdevice_failed_logon_burst + ot_netdevice_default_credential_logon fire on siemens_netsyslog output;
the burst rule also counts ruggedcom_ros failed logons (2026-12-16) and leaves 802.1X port failures out.

Loads the REAL rule YAML and feeds it events produced by the REAL siemens_netsyslog and ruggedcom_ros parsers. The
syslog lines are SYNTHETIC (documentation addresses, made-up users and hostnames, in the shapes the two parsers'
own tests use), so this proves rule-versus-parser agreement on those shapes, not behaviour on a capture.
Zero infra (in-process window).

Run: python services/ws4-detection/test_siemens_netdevice_rules.py
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "services"))
sys.path.insert(0, str(ROOT / "services" / "ws2-normalization"))

from engine import Rule, load_rules  # noqa: E402
from parsers.ruggedcom_ros import RuggedcomRosParser  # noqa: E402
from parsers.siemens_netsyslog import SiemensNetSyslogParser  # noqa: E402

RULES_DIR = ROOT / "contracts" / "rules"
BURST_ID = "a569d240-70e1-492e-9020-e5dd518d7ed7"
DEFAULT_ID = "54ebdd14-7cec-40f3-8853-16134505c46a"
PARSER = SiemensNetSyslogParser()
T0 = 1_750_000_000_000
FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def rule(rid):
    for r in load_rules(RULES_DIR):
        if r.id == rid:
            return r
    raise AssertionError(f"rule {rid} not loaded")


def ev(line, n=0, step_s=10):
    e = PARSER.parse({"source_type": "siemens_netsyslog", "raw": line,
                      "meta": {"received_at": T0 + n * step_s * 1000, "ingest_id": f"sn-{n}-{hash(line)}"}})
    assert e is not None, f"parser dropped: {line}"
    return e


def scalance_fail(host, user, n, src=None):
    tail = f" from {src}." if src else "."
    proto = "WBM" if src else "Console"
    return ev(f"<131>Dec  8 10:00:00 {host} {proto}: User {user} failed to log in{tail}", n)


def ruggedcom_fail(host, user, src, n):
    return ev(f"<83>Dec  8 10:00:00 {host} confd[812]: login failed, reason='Bad password', user='{user}', "
              f"context='cli', proto='ssh', user ipaddr='{src}'", n)


ROS = RuggedcomRosParser()


def ros_ev(line, n, t0=T0, step_ms=10_000):
    e = ROS.parse({"source_type": "ruggedcom_ros", "raw": line,
                   "meta": {"received_at": t0 + n * step_ms, "ingest_id": f"ros-{n}-{hash(line)}"}})
    assert e is not None, f"ROS parser dropped: {line}"
    return e


def ros_fail(host, user, n, src=None):
    # local7 header + ROS's own date/time/level/temperature prefix; Console attempts carry no address
    proto, tail = ("SSH", f" {src}") if src else ("Console", "")
    return ros_ev(f"<190>Dec 16 10:00:00 {host} 2026-12-16 10:00:00 INFO 37C "
                  f"Failed {proto} user '{user}' login attempt{tail}", n)


def run_ros():
    """2026-12-16: the burst rule counts ruggedcom_ros failed logons on the same device key."""
    e = ros_fail("rsg-cell2", "mallory", 0, "203.0.113.66")
    check(e["siem"]["source_type"] == "ruggedcom_ros" and e["unmapped"]["siemens"]["device"] == "rsg-cell2",
          f"sanity: the ROS parser sets source_type and the device key: {e.get('siem')}, {e.get('unmapped')}")

    # FIRES: 5 failed logons on one ROS switch over SSH from 5 addresses -> the 5th fires.
    r = rule(BURST_ID)
    got = [r.evaluate(ros_fail("rsg-cell2", f"u{i}", i, f"203.0.113.{20 + i}")) for i in range(5)]
    check(got == [False] * 4 + [True], f"ROS burst (5 failures, 5 sources, one device): 5th MUST fire, got {got}")
    # FIRES: console failures carry no source address and still count.
    r = rule(BURST_ID)
    got = [r.evaluate(ros_fail("rsg-cell2", "admin", i)) for i in range(5)]
    check(got == [False] * 4 + [True], f"ROS console burst: 5th MUST fire, got {got}")

    # A SINGLE failure does not fire, nor do 4.
    check(rule(BURST_ID).evaluate(ros_fail("rsg-cell2", "mallory", 0, "203.0.113.66")) is False,
          "a single ROS failed logon must NOT fire")
    r = rule(BURST_ID)
    check(not any(r.evaluate(ros_fail("rsg-cell2", "admin", i)) for i in range(4)),
          "4 ROS failures (below threshold) must NOT fire")
    # Per device: 8 failures over 8 ROS switches stay silent.
    r = rule(BURST_ID)
    check(not any(r.evaluate(ros_fail(f"rsg-{i}", "admin", i, "203.0.113.5")) for i in range(8)),
          "8 ROS failures spread over 8 devices must NOT fire")
    # Successful ROS logons are not failures.
    r = rule(BURST_ID)
    ok = [ros_ev("<190>Dec 16 10:00:00 rsg-cell2 2026-12-16 10:00:00 INFO 37C "
                 "SSH user 'opsadmin' logged in with admin level 198.51.100.7", i) for i in range(10)]
    check(all(e["activity_id"] == 1 for e in ok), "sanity: the success lines parse as logons")
    check(not any(r.evaluate(e) for e in ok), "10 successful ROS logons must NOT fire")


def ros_port(host, failed, n, t0=T0, step_ms=10_000):
    what = "auth failed," if failed else "authorized"
    return ros_ev(f"<188>Dec 16 10:00:00 {host} 2026-12-16 10:00:00 WARN 43C 802.1X port {n % 4 + 1} {what} "
                  f"addr 00-0A-DC-12-30-{n % 3:02X}, 1", n, t0, step_ms)


def run_ros_ports():
    """802.1X port security is not a login to the device: the burst rule leaves the failures out, and no other rule
    in contracts/rules fires on either event."""
    failures = [ros_port("rsg-cell2", True, i) for i in range(20)]
    check(all(e["activity_id"] == 4 and e["unmapped"]["siemens"]["event"] == "port_auth_failed" for e in failures),
          "sanity: the port lines parse as failures")
    r = rule(BURST_ID)
    check(not any(r.evaluate(e) for e in failures), "20 port failures on one switch must NOT fire the burst rule")

    # Negative control: without the exclusion the same events fire on the 5th, so the exclusion is what keeps it quiet.
    raw = copy.deepcopy(rule(BURST_ID).raw)
    check(raw["detection"]["condition"] == "(failed_device_logon or failed_device_logon_status) and not port_access_failed",
          f"burst condition changed: {raw['detection']['condition']!r}")
    raw["detection"]["condition"] = "failed_device_logon or failed_device_logon_status"
    open_rule = Rule(raw)
    got = [open_rule.evaluate(e) for e in failures[:5]]
    check(got == [False] * 4 + [True], f"control: without the exclusion the 5th port failure fires, got {got}")

    # Port failures do not count towards the threshold either: the 5th LOGON failure fires, not earlier.
    r = rule(BURST_ID)
    got = [r.evaluate(ros_fail("rsg-cell2", "admin", i)) for i in range(4)]
    got += [r.evaluate(ros_port("rsg-cell2", True, i)) for i in range(4, 14)]
    check(not any(got), f"4 logon failures plus 10 port failures must NOT fire, got {got}")
    check(r.evaluate(ros_fail("rsg-cell2", "admin", 14)) is True, "the 5th logon failure must still fire")

    # Every rule, day and night, 1 s apart: nothing fires on port events. The control proves the sweep can fire.
    for t0 in (T0, T0 + 12 * 3_600_000):
        rules = load_rules(RULES_DIR)
        events = [ros_port("rsg-cell2", i % 2 == 0, i, t0, 1_000) for i in range(60)]
        fired = sorted({x.id for e in events for x in rules if x.evaluate(e)})
        check(len(rules) >= 60 and not fired, f"no rule may fire on 802.1X events ({len(rules)} rules): {fired}")
    rules = load_rules(RULES_DIR)
    logons = [ros_fail("rsg-cell2", "admin", i) for i in range(5)]
    fired = {x.id for e in logons for x in rules if x.evaluate(e)}
    check(BURST_ID in fired, f"control: the same sweep over logon failures fires the burst rule, got {sorted(fired)}")


def run_device_state():
    """Lockout (3002/99) and configuration change (5019) events: no rule fires on them."""
    for t0 in (T0, T0 + 12 * 3_600_000):
        events = []
        for i in range(30):
            events.append(ros_ev("<188>Dec 16 10:00:00 rsg-cell2 2026-12-16 10:00:00 WARN 43C Excessive failed SSH "
                                 "access/login attempts, service locked.", i, t0, 1_000))
            events.append(ros_ev("<190>Dec 16 10:00:00 rsg-cell2 2026-12-16 10:00:00 INFO 37C Configuration changed",
                                 i, t0, 1_000))
            for line in ("WBM: User admin account is locked for 30 minutes after 5 unsuccessful login attempts.",
                         "Console: Device configuration changed."):
                events.append(ev("<134>Dec  8 10:00:00 sw-cell3 " + line, i, 1))
        check(all(e["activity_id"] in (99, 1) and e["class_uid"] in (3002, 5019) for e in events),
              "sanity: the state lines parse")
        rules = load_rules(RULES_DIR)
        fired = sorted({x.id for e in events for x in rules if x.evaluate(e)})
        check(not fired, f"no rule may fire on lockout or configuration events: {fired}")


def run():
    burst = rule(BURST_ID)
    check(burst.stateful and burst.group_by == "unmapped.siemens.device" and burst.threshold == 5,
          "burst rule should be stateful, threshold 5, grouped by unmapped.siemens.device")

    # FIRES: 5 console failures (no source IP at all) on one SCALANCE switch -> the 5th fires.
    r = rule(BURST_ID)
    got = [r.evaluate(scalance_fail("sw-cell3", "admin", i)) for i in range(5)]
    check(got == [False] * 4 + [True], f"5 console failures on one device: 5th MUST fire, got {got}")

    # FIRES: a guesser spread over 5 source addresses and 5 accounts still lands on one RUGGEDCOM device.
    r = rule(BURST_ID)
    got = [r.evaluate(ruggedcom_fail("rx1400-a", f"u{i}", f"203.0.113.{10 + i}", i)) for i in range(5)]
    check(got[-1] is True and not any(got[:4]), f"5 sources x 5 accounts on one device MUST fire on the 5th: {got}")

    # NEAR-MISSES stay silent.
    r = rule(BURST_ID)
    check(not any(r.evaluate(scalance_fail("sw-cell3", "admin", i)) for i in range(4)),
          "4 failures (below threshold) must NOT fire")
    r = rule(BURST_ID)
    check(not any(r.evaluate(scalance_fail(f"sw-{i}", "admin", i, "203.0.113.5")) for i in range(8)),
          "8 failures spread over 8 devices must NOT fire (per-device rule)")
    r = rule(BURST_ID)
    check(not any(r.evaluate(scalance_fail("sw-cell3", "admin", i * 100)) for i in range(5)),
          "5 failures 1000 s apart (outside the 300 s window) must NOT fire")
    r = rule(BURST_ID)
    check(not any(r.evaluate(ev("<134>Dec  8 10:00:00 sw-cell3 WBM: User opsadmin has logged in from "
                                "198.51.100.7.", i)) for i in range(10)),
          "10 successful logons must NOT fire")
    # A line with no hostname cannot be attributed to a device and is not counted.
    r = rule(BURST_ID)
    check(not any(r.evaluate(ev("WBM: User admin failed to log in from 203.0.113.5.", i)) for i in range(10)),
          "header-less failures (no device) must NOT be counted")
    # The rule is scoped to this source: a Linux SSH failure burst is common_bruteforce's, not this rule's.
    from parsers.linux_ssh import LinuxSshParser
    ssh = LinuxSshParser()
    r = rule(BURST_ID)
    ssh_hits = []
    for i in range(10):
        e = ssh.parse({"source_type": "linux_ssh", "meta": {"received_at": T0 + i * 1000},
                       "raw": f"Jun 10 13:55:{i:02d} sw-cell3 sshd[2154]: Failed password for admin from "
                              f"203.0.113.5 port {51000 + i} ssh2"})
        e.setdefault("unmapped", {})["siemens"] = {"device": "sw-cell3"}  # even with the device field forged
        ssh_hits.append(r.evaluate(e))
    check(not any(ssh_hits), "another source's failures must NOT fire the Siemens rule")

    # DEFAULT CREDENTIAL: fires on both default-user sentences, single-shot.
    for line in ("<134>Dec  8 10:00:00 sw-cell3 Console: Default user admin logged in.",
                 "<134>Dec  8 10:00:00 sw-cell3 WBM: Default user admin logged in from 198.51.100.7."):
        check(rule(DEFAULT_ID).evaluate(ev(line)) is True, f"default-user logon MUST fire: {line}")
    for line in ("<134>Dec  8 10:00:00 sw-cell3 Console: User admin logged in.",
                 "<134>Dec  8 10:00:00 sw-cell3 WBM: User admin has logged in from 198.51.100.7.",
                 "<131>Dec  8 10:00:00 sw-cell3 Console: User admin failed to log in."):
        check(rule(DEFAULT_ID).evaluate(ev(line)) is False, f"ordinary logon / failure must NOT fire: {line}")


def main():
    run()
    run_ros()
    run_ros_ports()
    run_device_state()
    if FAILS:
        print(f"[FAIL] siemens netdevice rules: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] ot_netdevice_failed_logon_burst / ot_netdevice_default_credential_logon fire on siemens_netsyslog "
          "output, the burst rule also on ruggedcom_ros output, and both stay silent on near-misses")


if __name__ == "__main__":
    main()
