"""ot_netdevice_failed_logon_burst + ot_netdevice_default_credential_logon fire on siemens_netsyslog output.

Loads the REAL rule YAML and feeds it events produced by the REAL siemens_netsyslog parser. The syslog lines
are SYNTHETIC (written from the templates in Siemens doc 109805218 V1.0; documentation addresses, made-up users and
hostnames), so this proves rule-versus-parser agreement on the documented shapes, not behaviour on a capture.
Zero infra (in-process window).

Run: python services/ws4-detection/test_siemens_netdevice_rules.py
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "services"))
sys.path.insert(0, str(ROOT / "services" / "ws2-normalization"))

from engine import load_rules  # noqa: E402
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
    if FAILS:
        print(f"[FAIL] siemens netdevice rules: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print("[OK] ot_netdevice_failed_logon_burst / ot_netdevice_default_credential_logon fire on siemens_netsyslog "
          "output and stay silent on near-misses")


if __name__ == "__main__":
    main()
