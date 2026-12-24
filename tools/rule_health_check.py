"""Nightly rule health (roadmap D13): turn red when a loaded rule can no longer fire, and name it.

Every rule the WS-4 Detector loads (default-off rules opted in) is replayed with real parser output
through ``Detector.process``, so the ``class_uid`` buckets and companion suppression are exercised too.
``eval/attack/fire_check.py`` calls ``Rule.evaluate`` directly and covers only MITRE-tagged rules; its
fixtures and replay are reused here. That replay writes the ``distinct_field`` value into the events
itself, so a distinct-count rule is only given events in which the parser's own output already carries
the field: a misspelled or no-longer-parsed field leaves it without any. The verdict is read from the
same ``rule_never_fired:<id>`` series the daemon serves on /metrics/prom. No threshold: one rule that
never fires is a failure.

It proves a rule can fire on its own fixture shape, not that it fires on real attack traffic.

Run: python tools/rule_health_check.py
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval" / "attack"))

import fire_check  # noqa: E402  (also puts services/ and ws4-detection on sys.path)
from engine import get_path  # noqa: E402
from main import Detector  # noqa: E402
from shared.window import DequeWindowCounter  # noqa: E402


class _ThroughDetector:
    """A rule as fire_check's replay sees it, but evaluated by the whole Detector."""

    def __init__(self, detector: Detector, rule) -> None:
        self._detector = detector
        self._rule = rule

    def __getattr__(self, name: str):
        return getattr(self._rule, name)

    def evaluate(self, event: dict) -> bool:
        matched = self._detector.process(event)[1]
        return any(r.id == self._rule.id for r in matched)


def check(rules_dir: Path | None = None) -> tuple[int, list[str]]:
    """(number of rules loaded, ids of the rules that never fired)."""
    ids = [r.id for r in Detector(rules_dir=rules_dir, plugin_rule_dirs=[]).rules]
    detector = Detector(rules_dir=rules_dir, plugin_rule_dirs=[], opt_in_rules=ids)
    events = fire_check._real_events()
    rules, buckets = detector.rules, detector._by_class_uid
    for rule in rules:
        # Empty windows for every rule, so no rule fires on events replayed for another one.
        counter = DequeWindowCounter()
        for other in rules:
            if other.stateful:
                other.set_counter(counter)
        # A companion is dropped from an event its sibling also covers, and exists for the case the
        # sibling cannot see: replay it with the sibling out of the Detector.
        if rule.companion_of:
            detector._by_class_uid = {uid: [r for r in bucket if r.id != rule.companion_of]
                                      for uid, bucket in buckets.items()}
        usable = events
        if rule.distinct_field:
            usable = [e for e in events if get_path(e, rule.distinct_field) is not None]
        # Same call as fire_check.main: distinct-count rules get one made-up value per repetition.
        if fire_check._try_fire(_ThroughDetector(detector, rule), usable)[0]:
            detector.record_fire(rule.id)
        detector._by_class_uid = buckets
    prefix = "rule_never_fired:"
    dead = sorted(k[len(prefix):] for k in detector.rule_health_metrics() if k.startswith(prefix))
    return len(detector.rules), dead


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--rules-dir", type=Path, default=None, help="default: contracts/rules")
    args = ap.parse_args(argv)
    total, dead = check(args.rules_dir)
    if not total:
        print("[FAIL] rule health: no rule was loaded, so nothing was checked")
        return 1
    for rule_id in dead:
        print(f"[FAIL] rule health: rule_never_fired:{rule_id} -- no real parser event makes it fire")
    if dead:
        print(f"[FAIL] rule health: {len(dead)} of {total} loaded rule(s) can no longer fire")
        return 1
    print(f"[OK] rule health: all {total} loaded rules fired through Detector.process")
    return 0


if __name__ == "__main__":
    sys.exit(main())
