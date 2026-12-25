"""A word the engine does not know must never make a rule fire.

An unknown operator, a malformed operator argument or an undefined selection name evaluates to "no match". Under a
``not`` that became "match", so a typo in an exclusion made the rule fire on everything else its condition let through.
``load_rules`` refuses such a rule by name, a directly built ``Rule`` never fires, and tools/validate_rules.py reports it.

Run: python services/ws4-detection/test_unknown_word_under_not.py
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT / "tools"))

import main as ws4  # noqa: E402
from engine import Rule, detection_problems, load_rules  # noqa: E402
from validate_rules import validate_rule  # noqa: E402

FAILS: list[str] = []
RID = "6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01"
EVENT = {"class_uid": 1, "x": "v", "n": 5, "time": 1751500000000}


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def raw_rule(detection: dict) -> dict:
    return {"id": RID, "title": "Typo in an exclusion", "level": "high", "detection": detection,
            "siem": {"sector": "common", "score_weight": 10}}


def load(raw: dict):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "common_typo.yml").write_text(yaml.safe_dump(raw), encoding="utf-8")
        return load_rules(Path(tmp))


def refused(label: str, raw: dict) -> None:
    check(Rule(raw).evaluate(EVENT) is False, f"{label}: a directly built rule must never fire")
    try:
        load(raw)
        check(False, f"{label}: load_rules must refuse the rule")
    except ValueError as exc:
        for part in ("common_typo.yml", RID, "Typo in an exclusion"):
            check(part in str(exc), f"{label}: the refusal must name {part!r}, got: {exc}")
    check(bool(validate_rule(raw)), f"{label}: tools/validate_rules.py must report it too")


# One bad operator mapping per kind. Each is "no match" to the evaluator.
BAD_OPERATORS = {
    "unknown operator": {"startswith": "v"},
    "unknown operator beside a known one": {"exists": True, "startswith": "v"},
    "empty operator mapping": {},
    "numeric operator with a string": {"gt": "60"},
    "numeric operator with NaN": {"gt": float("nan")},
    "not_in without a list name": {"not_in": ["a"]},
    "in without a list": {"in": "v"},
    "in with an empty list": {"in": []},
    "contains with a number": {"contains": 5},
    "contains over the length cap": {"contains": "a" * 201},
    "glob over the length cap": {"glob": "a" * 201},
    "exists with a string": {"exists": "yes"},
    "outside_hours with an unknown key": {"outside_hours": {"start": "08:00", "end": "18:00", "day": ["mon"]}},
    "outside_hours with an unknown day": {"outside_hours": {"start": "08:00", "end": "18:00", "days": ["monday"]}},
}

# `bad` is the selection with the unknown word; nested any/all groups and double negation included.
CONDITIONS = ("base and not bad", "base and not (bad)", "base and not (bad or other)", "base and not (bad and base)",
              "base and not (other or (base and bad))", "not not not bad", "base or not bad")


def test_unknown_words_under_not():
    for label, op in BAD_OPERATORS.items():
        for cond in CONDITIONS:
            refused(f"{label} in {cond!r}", raw_rule(
                {"base": {"class_uid": 1}, "other": {"x": "nope"}, "bad": {"x": op}, "condition": cond}))


def test_unknown_words_in_the_condition():
    for cond in ("base and not ghost", "base and not (ghost or other)", "base and not (other or (base and ghost))",
                 "!other and base", "base and not other*"):
        refused(f"condition {cond!r}", raw_rule(
            {"base": {"class_uid": 1}, "other": {"x": "nope"}, "condition": cond}))
    # "!base" used to be read as "base": the rule fired on exactly what it excludes.
    refused("condition '!base'", raw_rule({"base": {"class_uid": 1}, "condition": "!base"}))


def test_wrong_shapes_are_refused_with_the_name():
    for label, det in {"selection is a list": {"base": [{"x": "v"}], "condition": "base"},
                       "field name is a number": {"base": {5: "v"}, "condition": "base"},
                       "condition is a boolean": {"base": {"x": "v"}, "condition": True}}.items():
        try:
            load(raw_rule(det))
            check(False, f"{label}: load_rules must refuse the rule")
        except ValueError as exc:
            check(RID in str(exc), f"{label}: the refusal must name the rule, got: {exc}")
        except Exception as exc:  # noqa: BLE001 - the point: a clear refusal, not a stray error
            check(False, f"{label}: want a ValueError with the rule's name, got {type(exc).__name__}: {exc}")


def test_well_formed_exclusions_still_work():
    good = {"gt": {"n": {"gt": 9}}, "contains": {"x": {"contains": "zz"}}, "in": {"x": {"in": ["a"]}},
            "exists": {"y": {"exists": True}}, "glob": {"x": {"glob": "z*"}}, "equality": {"x": "zz"}}
    for label, sel in good.items():
        raw = raw_rule({"base": {"class_uid": 1}, "skip": sel, "condition": "base and not (skip or skip)"})
        check(load(raw)[0].evaluate(EVENT) is True, f"{label}: an exclusion that does not apply must let the rule fire")
    raw = raw_rule({"base": {"class_uid": 1}, "skip": {"x": {"contains": "v"}}, "condition": "base and not skip"})
    check(load(raw)[0].evaluate(EVENT) is False, "an exclusion that applies must suppress")


def test_shipped_rules_have_no_unknown_word():
    paths = sorted((ROOT / "contracts" / "rules").glob("*.yml"))
    check(len(paths) >= 60, f"expected the shipped rule set, found {len(paths)} files")
    for path in paths:
        problems = detection_problems(yaml.safe_load(path.read_text(encoding="utf-8")))
        check(not problems, f"{path.name}: {problems}")
    check(len(load_rules(ROOT / "contracts" / "rules")) == len(paths), "every shipped rule must load")


def test_hot_reload_keeps_the_previous_rules():
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "common_typo.yml"
        f.write_text(yaml.safe_dump(raw_rule(
            {"base": {"class_uid": 1}, "skip": {"x": {"in": ["v"]}}, "condition": "base and not skip"})), encoding="utf-8")
        det = ws4.Detector(rules_dir=Path(tmp), plugin_rule_dirs=[])
        f.write_text(yaml.safe_dump(raw_rule(
            {"base": {"class_uid": 1}, "skip": {"x": {"inn": ["v"]}}, "condition": "base and not skip"})), encoding="utf-8")
        check(det.reload() is False, "a reload with an unknown operator must be refused")
        check([r.evaluate(EVENT) for r in det.rules] == [False], "the previous rule, whose exclusion works, must stay live")


def main():
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    if FAILS:
        print(f"[FAIL] unknown word under not: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print(f"[OK] {len(BAD_OPERATORS)} kinds of unknown word in {len(CONDITIONS)} conditions: refused at load by name, "
          "never firing when built directly; shipped rules unaffected; hot reload keeps the previous set")


if __name__ == "__main__":
    main()
