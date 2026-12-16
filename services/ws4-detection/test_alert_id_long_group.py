"""Review of #340, M1: a stateful alert_id never embeds an over-long group value.

The stateful alert_id is ``rule:tenant:len:group:bucket``, and `group` is
attacker-controlled log content (e.g. ``actor.user.name``) with no length cap.
The alert_id is the document id WS-10 seals (ADR-013), so an id too long to seal
leaves the alert unsealed. WS-4 now writes a group longer than
``Rule._MAX_ID_GROUP`` characters as ``#len:sha256hex``. Checked here:

- every id with a group of up to 128 characters is byte-identical to the format
  before the change (redelivery stays idempotent across the upgrade), including
  groups with ':' and non-ASCII characters;
- a longer group gives a short id, the same one on every call, distinct per value
  and per tenant, and one no short group can produce;
- the window key is unchanged (only the stored id is shortened);
- such an id is short enough to seal (`shared.sealing.MAX_DOC_LEAF_INPUT`).

Run: python services/ws4-detection/test_alert_id_long_group.py
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from engine import Rule  # noqa: E402
from shared import sealing  # noqa: E402

FAILS: list[str] = []
BASE = 1_700_000_000_000


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _rule() -> Rule:
    return Rule({"id": "bf", "title": "brute-force", "level": "high",
                 "detection": {"s": {"class_uid": 3002, "activity_id": 4}, "condition": "s"},
                 "siem": {"score_weight": 70, "window_seconds": 60, "threshold": 2,
                          "group_by": "actor.user.name"}})


def _event(name: str, tenant: str = "acme") -> dict:
    return {"class_uid": 3002, "activity_id": 4, "time": BASE, "actor": {"user": {"name": name}},
            "siem": {"ingest_id": "i-1", "tenant": tenant}}


def _group(rule: Rule, event: dict) -> str:
    group = rule._group_of(event)
    assert group is not None
    return group


def _old_id(rule: Rule, event: dict) -> str:
    """The id format before the change, from the rule's own group and bucket."""
    group = _group(rule, event)
    bucket = rule.alert_key(event).rsplit(":", 1)[1]
    return f"{rule.id}:{event['siem']['tenant']}:{len(group)}:{group}:{bucket}"


def main() -> int:
    rule = _rule()
    shorts = ["alice", "a:b:c", "12:x", "Ã©" * 10, "é" * 128, "x" * 127, "y" * 128, "#5:abc"]
    for name in shorts:
        ev = _event(name)
        check(rule.alert_key(ev) == _old_id(rule, ev),
              f"a group of {len(_group(rule, ev))} chars keeps the old id byte for byte: {rule.alert_key(ev)!r}")
    check(rule._MAX_ID_GROUP == 128, "the cap is 128 characters")

    long_a, long_b = "é" * 700, "é" * 699 + "f"
    ida, idb = rule.alert_key(_event(long_a)), rule.alert_key(_event(long_b))
    group_a = _group(rule, _event(long_a))
    want = f"bf:acme:#{len(group_a)}:{hashlib.sha256(group_a.encode('utf-8')).hexdigest()}:"
    check(ida.startswith(want), f"a 700-char group is hashed with its length: {ida!r}")
    check(len(ida) < 200, f"the hashed id is short ({len(ida)} chars)")
    check(ida == rule.alert_key(_event(long_a)), "the hashed id is the same on every call (idempotent)")
    check(ida != idb, "two long groups that differ get different ids")
    check(ida != rule.alert_key(_event(long_a, tenant="globex")), "tenants stay apart")
    check(all(rule.alert_key(_event(s)).split(":")[2] != ida.split(":")[2] for s in shorts),
          "no short group's id can take the hashed form ('#' never follows tenant: in a plain id)")
    check(len(sealing.doc_leaf_input("acme", "alert", ida, "0" * 64)) <= sealing.MAX_DOC_LEAF_INPUT,
          "the hashed id is short enough to seal")
    old_long = _old_id(rule, _event(long_a))
    check(len(sealing.doc_leaf_input("acme", "alert", old_long, "0" * 64)) > sealing.MAX_DOC_LEAF_INPUT,
          "the id before the change was too long to seal (the case M1 found)")
    # the window key keeps the full namespaced group: only the stored id changes
    check(rule._namespaced_group("acme", group_a) == f"acme:{len(group_a)}:{group_a}",
          "the window key format is unchanged")

    if FAILS:
        for f in FAILS:
            print("FAIL:", f)
        return 1
    print(f"[OK] stateful alert_id: groups of up to {rule._MAX_ID_GROUP} chars keep their id byte for byte "
          f"({len(shorts)} cases); a longer group is hashed (#len:sha256), short, idempotent, distinct, "
          f"sealable; window key unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
