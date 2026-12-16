"""Guards for the WS-4 per-event hot path (perf regression, 2026-12-08).

The zero-infra realistic WS-4 stage fell from ~4,550 to ~780-920 events/s
between the 46-rule build and the 58-rule build. Two causes, both fixed:

1. ``load_allowlist`` ran ``Path.resolve()`` (a filesystem call) on EVERY
   ``not_in`` evaluation. common_large_outbound_flow has two ``not_in``
   selections and every ASA network event reached them: about half of the
   stage time on the profiled host.
2. Every rule matched ALL its selections eagerly, then re-parsed its
   condition tokens, on every event. The eight Windows process-launch rules
   (8-10 selections each, class 1002 / activity 1) are candidates for every
   generic-syslog line, which normalizes to class 1002 / activity 1 too.
   Conditions are now compiled once into a short-circuiting closure tree
   that matches selections lazily.

These tests count work (selection matches, resolve() calls), not time, so
they are deterministic on a busy host. Each fails on the pre-fix code:
test_short_circuit_* (eager: every selection matched) and
test_not_in_does_not_resolve_* (one resolve() per evaluation). The
equivalence tests pin the compiled path to the parser's verdicts.

Zero infra. Run: python services/ws4-detection/test_detect_hot_path.py
"""
from __future__ import annotations

import itertools
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import engine  # noqa: E402
from engine import Rule, _compile_condition, _parse_or, load_rules  # noqa: E402

ROOT = HERE.parent.parent
RULES_DIR = ROOT / "contracts" / "rules"
ALLOWLISTS_DIR = (ROOT / "contracts" / "allowlists").resolve()
TOKEN_RE = r"\(|\)|\band\b|\bor\b|\bnot\b|[\w.]+"

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _rule(condition: str, selections: dict, allowlists_dir: Path | None = None) -> Rule:
    return Rule({"id": "t-hot", "title": "hot path", "level": "low",
                 "detection": {**selections, "condition": condition},
                 "siem": {"score_weight": 1}}, allowlists_dir=allowlists_dir)


def _parser_verdict(tokens, values) -> bool:
    val, end = _parse_or(tokens, 0, values)
    return bool(val) and end == len(tokens)


def _names(tokens) -> list[str]:
    return sorted({t for t in tokens if t not in ("and", "or", "not", "(", ")")})


def test_every_shipped_rule_compiles_and_matches_the_parser():
    """Every shipped rule takes the compiled path (none silently falls back to
    the slow parser path), and for EVERY truth assignment of its selection
    names the compiled closure gives the parser's verdict."""
    rules = load_rules(RULES_DIR)
    check(len(rules) >= 58, f"expected the full shipped rule set, got {len(rules)}")
    for r in rules:
        fn = r._condition_fn
        if fn is None:
            FAILS.append(f"{r.id}: shipped rule condition did not compile (slow parser path)")
            continue
        names = _names(r._condition_tokens)
        if len(names) > 14:
            FAILS.append(f"{r.id}: {len(names)} names, truth table too large for this test")
            continue  # never walk 2^n assignments for an oversized rule
        for bits in itertools.product((False, True), repeat=len(names)):
            values = dict(zip(names, bits))
            if bool(fn(values)) != _parser_verdict(r._condition_tokens, values):
                FAILS.append(f"{r.id}: compiled != parser for {values}")
                break


def test_handwritten_conditions_match_the_parser():
    exprs = [
        "a", "not a", "not not a", "a and b", "a or b", "a or b and c",
        "(a or b) and c", "a and not b", "not (a and b) or c",
        "a and (b or not (c and d))", "((a))", "a and a", "missing or a",
        "a and missing", "not missing", "a or (b and (c or (d and not a)))",
    ]
    for expr in exprs:
        tokens = re.findall(TOKEN_RE, expr)
        fn = _compile_condition(tokens)
        if fn is None:
            FAILS.append(f"{expr!r}: valid condition did not compile")
            continue
        names = [n for n in _names(tokens) if n != "missing"]
        for bits in itertools.product((False, True), repeat=len(names)):
            values = dict(zip(names, bits))
            if bool(fn(values)) != _parser_verdict(tokens, values):
                FAILS.append(f"{expr!r}: compiled != parser for {values}")


def test_broken_conditions_stay_on_the_parser_path():
    """A condition the parser rejects does not compile, so the rule keeps the
    old warn-once + fail-closed behaviour."""
    for expr in ("a b", "(a", "a and", ")", "not", "a or or b"):
        check(_compile_condition(re.findall(TOKEN_RE, expr)) is None,
              f"{expr!r}: a broken condition must not compile")
    broken = _rule("a b", {"a": {"class_uid": 1}, "b": {"class_uid": 1}})
    check(broken._condition_fn is None, "broken rule must have no compiled condition")
    check(broken._eval_condition({"class_uid": 1}) is False, "broken rule must fail closed")
    check(broken._condition_error_warned is True, "broken rule must have warned")


def _count_matches(rule: Rule) -> list:
    calls: list = []
    orig = rule._selection_matches

    def counted(compiled, event):
        calls.append(compiled)
        return orig(compiled, event)
    rule._selection_matches = counted  # type: ignore[method-assign]
    return calls


def test_short_circuit_and_skips_later_selections():
    """`launch and img and cmd` on an event that is not a launch matches ONE
    selection, not three (the eager pre-fix path matched all three)."""
    r = _rule("launch and img and (cmd_a or cmd_b)", {
        "launch": {"class_uid": 1002, "activity_id": 1},
        "img": {"unmapped.process_launch.image_base": "certutil.exe"},
        "cmd_a": {"unmapped.process_launch.command_line_lc": {"contains": "-urlcache"}},
        "cmd_b": {"unmapped.process_launch.command_line_lc": {"contains": "/urlcache"}},
    })
    calls = _count_matches(r)
    check(r._eval_condition({"class_uid": 4001}) is False, "non-launch event must not match")
    check(len(calls) == 1, f"false first conjunct must stop evaluation, matched {len(calls)} selections")
    calls.clear()
    # a syslog-shaped launch event without process fields: launch true, img false, stop
    check(r._eval_condition({"class_uid": 1002, "activity_id": 1}) is False, "syslog line must not match")
    check(len(calls) == 2, f"false second conjunct must stop evaluation, matched {len(calls)} selections")
    calls.clear()
    hit = {"class_uid": 1002, "activity_id": 1, "unmapped": {"process_launch": {
        "image_base": "certutil.exe", "command_line_lc": "certutil -urlcache -f http://x/a"}}}
    check(r._eval_condition(hit) is True, "real certutil download must match")
    check(len(calls) == 3, f"true `or` left side must skip the right side, matched {len(calls)} selections")


def test_short_circuit_or_and_memo():
    r = _rule("a or b or (a and c)", {
        "a": {"class_uid": 1}, "b": {"class_uid": 2}, "c": {"class_uid": 3}})
    calls = _count_matches(r)
    check(r._eval_condition({"class_uid": 1}) is True, "a true -> match")
    check(len(calls) == 1, f"true first disjunct must stop evaluation, matched {len(calls)}")
    calls.clear()
    check(r._eval_condition({"class_uid": 9}) is False, "nothing true -> no match")
    check(len(calls) == 2, f"a repeated selection is matched once per event, matched {len(calls)}")


def test_compiled_verdicts_equal_eager_verdicts_on_events():
    """End to end with real selections: the compiled+lazy verdict of every
    shipped rule equals the old eager verdict (all selections, then parse)."""
    events = [
        {},
        {"class_uid": 1002, "activity_id": 1, "message": "generic syslog line"},
        {"class_uid": 1002, "activity_id": 1, "unmapped": {"process_launch": {
            "image_base": "powershell.exe", "command_line_lc": "powershell.exe -enc aqbfafga "}}},
        {"class_uid": 1002, "activity_id": 1, "unmapped": {"process_launch": {
            "image_base": "certutil.exe", "command_line_lc": "certutil -urlcache -f https://x/y"}}},
        {"class_uid": 4001, "activity_id": 5, "src_endpoint": {"ip": "10.1.2.3"},
         "dst_endpoint": {"ip": "8.8.8.8", "port": 443}},
        {"class_uid": 4001, "activity_id": 2, "siem": {"source_type": "suricata_eve"},
         "dst_endpoint": {"ip": "8.8.8.8"},
         "unmapped": {"suricata": {"flow": {"bytes_toserver": 2_000_000_000}}}},
        {"class_uid": 3002, "status_id": 2, "src_endpoint": {"ip": "203.0.113.5"},
         "user": {"name": "admin"}},
    ]
    for r in load_rules(RULES_DIR):
        for e in events:
            eager = {n: r._selection_matches(c, e) for n, c in r._compiled_selections.items()}
            want = _parser_verdict(r._condition_tokens, eager)
            got = r._eval_condition(e)
            if got != want:
                FAILS.append(f"{r.id}: compiled verdict {got} != eager verdict {want} on {e}")


def test_not_in_does_not_resolve_the_allowlist_dir_per_event():
    """A `not_in` selection must not hit the filesystem on every event: after
    the first evaluation, evaluating it again calls Path.resolve() zero times
    (pre-fix: once per evaluation)."""
    r = _rule("ext", {"ext": {"dst_endpoint.ip": {"not_in": "corp_ranges"}}},
              allowlists_dir=ALLOWLISTS_DIR)
    e = {"dst_endpoint": {"ip": "8.8.8.8"}}
    check(r._eval_condition(e) is True, "public address is not in corp_ranges -> match")
    check(r._eval_condition({"dst_endpoint": {"ip": "10.0.0.1"}}) is False,
          "private address is in corp_ranges -> suppressed")
    calls = []
    orig = Path.resolve

    def counting_resolve(self, *a, **k):
        calls.append(str(self))
        return orig(self, *a, **k)
    Path.resolve = counting_resolve  # type: ignore[method-assign]
    try:
        for _ in range(200):
            r._eval_condition(e)
    finally:
        Path.resolve = orig  # type: ignore[method-assign]
    check(len(calls) == 0, f"not_in resolved the allowlist dir {len(calls)} times in 200 evaluations")


def test_lazy_view_unknown_name_is_false():
    r = _rule("a", {"a": {"class_uid": 1}})
    view = engine._LazySelections(r, {"class_uid": 1})
    check(view.get("a") is True, "known selection matches")
    check(view.get("nope", False) is False, "unknown selection name -> default False")


def run_all():
    test_every_shipped_rule_compiles_and_matches_the_parser()
    test_handwritten_conditions_match_the_parser()
    test_broken_conditions_stay_on_the_parser_path()
    test_short_circuit_and_skips_later_selections()
    test_short_circuit_or_and_memo()
    test_compiled_verdicts_equal_eager_verdicts_on_events()
    test_not_in_does_not_resolve_the_allowlist_dir_per_event()
    test_lazy_view_unknown_name_is_false()


if __name__ == "__main__":
    run_all()
    if FAILS:
        print(f"[FAIL] ws4 detect hot path: {len(FAILS)} problem(s)")
        for f in FAILS[:40]:
            print(f"  - {f}")
        sys.exit(1)
    print("[OK] ws4 detect hot path: shipped conditions compile and match the parser on every "
          "truth assignment, short-circuit + lazy selections, no per-event allowlist resolve()")
