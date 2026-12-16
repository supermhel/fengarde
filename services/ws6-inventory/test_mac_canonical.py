"""WS-6 keys one device on one canonical MAC.

Regression (review of #329, 2026-12-16): the store kept a MAC exactly as it arrived, so ``aa:bb:..``,
``AA:BB:..`` and ``AA-BB-..`` were three asset rows for one device on the bus path from ws2. The ws3
admin path already canonicalized; both now use ``shared.ip_utils.canonical_mac``.

Covers: the shared helper; three spellings -> one key on upsert, get and list; invalid input still
rejected; the on-open migration of keys stored before the fix (rename, and merge of duplicates).

Run: python services/ws6-inventory/test_mac_canonical.py
"""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "ws3-indexer"))

from shared.ip_utils import canonical_mac  # noqa: E402
from store import InvalidObservation, InventoryStore  # noqa: E402

FAILS: list[str] = []
CANON = "AA:BB:CC:00:77:0A"
SPELLINGS = ("aa:bb:cc:00:77:0a", "AA:BB:CC:00:77:0A", "AA-BB-CC-00-77-0A")


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def test_helper():
    for s in SPELLINGS + ("aa-BB:cc-00:77-0a", "aabbcc00770a"):
        check(canonical_mac(s) == CANON, f"canonical_mac({s!r}) must be {CANON}, got {canonical_mac(s)!r}")
    for bad in (CANON + "\n", "\n" + CANON, " " + CANON, CANON + " ", CANON + "\x00", "AA:BB:CC:00:77",
                "AA:BB:CC:00:77:0A:01", "AA:BB:CC:00:77:0G", "AA.BB.CC.00.77.0A", "ＡA:BB:CC:00:77:0A",
                "", None, 12, ["AA:BB:CC:00:77:0A"]):
        check(canonical_mac(bad) is None, f"canonical_mac({bad!r}) must be None")


def test_three_spellings_one_key():
    s = InventoryStore(":memory:")
    for i, spelling in enumerate(SPELLINGS):
        asset = s.upsert({"mac": spelling, "ip": f"10.0.0.{10 + i}", "hostname": "sw-1",
                          "seen_at": f"2026-12-16T10:0{i}:00+00:00"})
        check(asset is not None and asset["mac"] == CANON,
              f"upsert of {spelling!r} must return the canonical key, got {asset and asset['mac']!r}")
    rows = s.db.execute("SELECT mac FROM assets").fetchall()
    check([r["mac"] for r in rows] == [CANON], f"three spellings must be one asset row, got {[r['mac'] for r in rows]}")
    for spelling in SPELLINGS:
        got = s.get(spelling)
        check(got is not None and got["mac"] == CANON, f"get({spelling!r}) must find the device")
        listed = s.list(mac=spelling)
        check(len(listed) == 1 and listed[0]["mac"] == CANON, f"list(mac={spelling!r}) must find the device")
    got = s.get(CANON)
    check(got is not None and got["ip_current"] == "10.0.0.12", f"later spellings must update the same row: {got}")
    check(len(got["ip_history"]) == 3 if got else False, "one ip_history per IP change on the one key")
    _, is_new = s.upsert_with_diff({"mac": "aa-bb-cc-00-77-0a", "ip": "10.0.0.12"})
    check(not is_new, "another spelling of a known device is not a new device")


def test_invalid_still_rejected():
    s = InventoryStore(":memory:")
    for bad in (CANON + "\n", CANON + "\r\n", "aabbcc00770a", "not-a-mac", "A" * 100, 42):
        try:
            s.upsert({"mac": bad, "ip": "10.0.0.1"})
            check(False, f"mac {bad!r} must be rejected")
        except InvalidObservation:
            pass
    check(s.db.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0, "nothing stored for rejected input")
    check(s.get(CANON + "\n") is None, "a non-MAC lookup finds nothing")


def _legacy_db(path):
    """A store file as it looked before canonicalization: three spellings of one device, plus one more device."""
    InventoryStore(path).db.close()  # current schema
    db = sqlite3.connect(path)
    db.executescript(
        """
        INSERT INTO assets(tenant_id,mac,vendor,hostname,ip_current,sector,type,last_seen,status) VALUES
          ('default','aa:bb:cc:00:77:0a',NULL,'old-name','10.0.0.1','bank',NULL,'2026-12-01T10:00:00+00:00','active'),
          ('default','AA:BB:CC:00:77:0A',NULL,NULL,'10.0.0.2',NULL,'switch','2026-12-02T10:00:00+00:00','active'),
          ('default','AA-BB-CC-00-77-0A','acme',NULL,'10.0.0.3',NULL,NULL,'2026-12-03T10:00:00+00:00','active'),
          ('default','de:ad:be:ef:00:01',NULL,'plc-9','10.0.0.9',NULL,NULL,'2026-12-01T10:00:00+00:00','active'),
          ('acme','aa:bb:cc:00:77:0a',NULL,'other-tenant','10.9.0.1',NULL,NULL,'2026-12-01T10:00:00+00:00','active'),
          ('default','not-a-mac',NULL,NULL,NULL,NULL,NULL,'2026-12-01T10:00:00+00:00','active');
        INSERT INTO ip_history(tenant_id,mac,ip,from_ts,to_ts) VALUES
          ('default','aa:bb:cc:00:77:0a','10.0.0.1','2026-12-01T10:00:00+00:00',NULL),
          ('default','AA:BB:CC:00:77:0A','10.0.0.2','2026-12-02T10:00:00+00:00',NULL),
          ('default','AA-BB-CC-00-77-0A','10.0.0.3','2026-12-03T10:00:00+00:00',NULL),
          ('default','de:ad:be:ef:00:01','10.0.0.9','2026-12-01T10:00:00+00:00',NULL);
        INSERT INTO protocols(tenant_id,mac,protocol) VALUES
          ('default','aa:bb:cc:00:77:0a','SNMP'), ('default','AA-BB-CC-00-77-0A','SNMP'),
          ('default','AA-BB-CC-00-77-0A','LLDP'), ('default','de:ad:be:ef:00:01','MODBUS');
        """)
    db.commit()
    db.close()


def test_migration():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        _legacy_db(path)
        s = InventoryStore(path)
        macs = sorted((r["tenant_id"], r["mac"]) for r in s.db.execute("SELECT tenant_id, mac FROM assets"))
        check(macs == [("acme", CANON), ("default", CANON), ("default", "DE:AD:BE:EF:00:01"),
                       ("default", "not-a-mac")], f"keys after migration: {macs}")
        a = s.get(CANON)
        check(a is not None, "merged device must be found")
        if a is not None:
            check(a["ip_current"] == "10.0.0.3" and a["last_seen"].startswith("2026-12-03"),
                  f"the newest row gives ip_current/last_seen: {a}")
            check((a["hostname"], a["sector"], a["type"], a["vendor"]) == ("old-name", "bank", "switch", "acme"),
                  f"set fields are kept from any merged row: {a}")
            check(sorted(a["protocols_seen"]) == ["LLDP", "SNMP"], f"protocols merged: {a['protocols_seen']}")
            hist = a["ip_history"]
            check([h["ip"] for h in hist] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"], f"history merged: {hist}")
            check(len(hist) == 3 and [h["to"] for h in hist] == [hist[2]["from"], hist[2]["from"], None],
                  f"one open interval; older ones close where the newest starts: {hist}")
        other = s.get(CANON, tenant_id="acme")
        check(other is not None and other["hostname"] == "other-tenant", "tenants are migrated apart, not merged")
        plc = s.get("de:ad:be:ef:00:01")
        check(plc is not None and plc["protocols_seen"] == ["MODBUS"] and len(plc["ip_history"]) == 1,
              f"a lone non-canonical key is renamed with its history: {plc}")
        left = s.db.execute("SELECT COUNT(*) FROM ip_history WHERE mac <> upper(mac) OR instr(mac,'-') > 0"
                            ).fetchone()[0] + s.db.execute(
            "SELECT COUNT(*) FROM protocols WHERE mac <> upper(mac) OR instr(mac,'-') > 0").fetchone()[0]
        check(left == 0, f"no history or protocol row keeps an old spelling ({left} left)")
        s.db.close()
        again = InventoryStore(path)  # second open: nothing to do, nothing changes
        check(again.get(CANON) == a, "reopening an already-canonical store changes nothing")
        again.db.close()
    finally:
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(path + suffix)
            except OSError:
                pass


def test_merge_keeps_current_ip_open():
    """#338 review M1: the later-SEEN row can hold the EARLIER-opened interval. The merge takes ip_current from
    that row, so its interval must be the one left open, or resolve() misses the device on its current IP (and
    keeps missing it: a later sighting on the same IP opens no new interval)."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        InventoryStore(path).db.close()
        db = sqlite3.connect(path)
        db.executescript(
            """
            INSERT INTO assets(tenant_id,mac,ip_current,last_seen,status,hostname) VALUES
              ('default','aa:bb:cc:00:00:01','10.0.0.1','2026-12-10T00:00:00+00:00','active','lower'),
              ('default','AA:BB:CC:00:00:01','10.0.0.2','2026-12-06T00:00:00+00:00','active','upper');
            INSERT INTO ip_history(tenant_id,mac,ip,from_ts,to_ts) VALUES
              ('default','aa:bb:cc:00:00:01','10.0.0.1','2026-12-01T00:00:00+00:00',NULL),
              ('default','AA:BB:CC:00:00:01','10.0.0.2','2026-12-05T00:00:00+00:00',NULL);
            """)
        db.commit()
        db.close()
        s = InventoryStore(path)
        mac = "AA:BB:CC:00:00:01"
        a = s.get(mac)
        check(a is not None and a["ip_current"] == "10.0.0.1", f"the later-seen row gives ip_current: {a}")
        hist = {h["ip"]: h for h in (a or {}).get("ip_history", [])}
        check(hist.get("10.0.0.1", {}).get("to") is None, f"the ip_current interval stays open: {hist}")
        check(str(hist.get("10.0.0.2", {}).get("to")).startswith("2026-12-06"),
              f"the other interval closes at its row's last_seen: {hist}")

        def who(ip, at):
            r = s.resolve(ip, at)
            return r["mac"] if r else None
        check(who("10.0.0.1", "2026-12-08T00:00:00+00:00") == mac, "resolve finds the device on its current IP")
        check(who("10.0.0.2", "2026-12-08T00:00:00+00:00") is None, "the other IP no longer resolves after 12-06")
        check(who("10.0.0.2", "2026-12-05T12:00:00+00:00") == mac, "the other IP still resolves while it was seen")
        s.upsert({"mac": mac, "ip": "10.0.0.1", "seen_at": "2026-12-11T00:00:00+00:00"})
        check(who("10.0.0.1", "2026-12-11T12:00:00+00:00") == mac, "and after the next sighting on the same IP")
        s.db.close()
    finally:
        for suffix in ("", "-wal", "-shm"):
            try:
                os.remove(path + suffix)
            except OSError:
                pass


def test_ws3_uses_shared_form():
    import inventory_write  # ws3's admin path
    for s in ("aa:bb:cc:00:77:0a", " AA-BB-CC-00-77-0A ", "aabbcc00770a"):
        check(inventory_write.normalize_mac(s) == CANON, f"ws3 normalize_mac({s!r}) must be {CANON}")
    check(inventory_write.normalize_mac("aa:bb-cc:00:77:0a") is None, "ws3 still requires one separator style")


def main() -> int:
    test_helper()
    test_three_spellings_one_key()
    test_invalid_still_rejected()
    test_migration()
    test_merge_keeps_current_ip_open()
    test_ws3_uses_shared_form()
    if FAILS:
        print(f"[FAIL] ws6 MAC canonical key: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] ws6 MAC canonical key: three spellings -> one key, invalid rejected, stored keys migrated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
