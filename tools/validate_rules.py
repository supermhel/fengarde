#!/usr/bin/env python3
"""B4 (v0.3 plan): rule validation gate.

A single command a rule contributor runs before opening a PR: proves every
`contracts/rules/*.yml` is well-formed, its `condition` parses safely under the
real T4 evaluator (no eval, no crash), every operator it uses is one the engine
actually implements, and every allowlist / time-window it references is valid.

This is the SAFETY + CORRECTNESS gate for the open-source rule flywheel: a
community rule that's malformed, references an undefined selection, uses an
operator the engine doesn't know, or points at a missing allowlist should be
rejected at contribution time with a clear message -- not silently fail-closed
to "never matches" at runtime (a rule that quietly never fires is worse than a
build error, because nobody notices).

It deliberately REUSES the engine's own tokenizer/parser and operator set
(imported from services/ws4-detection/engine.py) so "valid here" means exactly
"the runtime will evaluate this," never a drifting second implementation.

Complements `tools/check_rule_producers.py` (which proves a rule's fields are
actually PRODUCED by some parser -- the anti-dormancy check). Both run in
`run_all_tests.sh` / CI. This one needs no parsers; it is pure static analysis
of the rule files.

Run: python tools/validate_rules.py            (exit 0 = all rules valid)
     python tools/validate_rules.py path.yml   (validate one file)
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "contracts" / "rules"
ALLOWLISTS_DIR = ROOT / "contracts" / "allowlists"
sys.path.insert(0, str(ROOT / "services" / "ws4-detection"))

# Reuse the REAL engine internals so the gate can never drift from runtime.
from engine import (  # noqa: E402
    _NUMERIC_OPS, _parse_or, _parse_hhmm, _time_outside_hours,
    _CONDITION_TOKEN_RE, detection_problems,
)

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                      r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_LEVELS = {"informational", "low", "medium", "high", "critical"}
_SECTORS = {"common", "bank", "datacenter"}

# Gap-hunt R3-47: rule files are named <family>_<name>.yml. Contract D once said <sector>_ (common|bank|dc), but 23 of
# the 46 shipped files use a topic family instead. The convention is now the real one and the validator enforces it;
# a new family is added here and in contracts/sigma-convention.md on purpose, not by accident.
FILENAME_FAMILIES = {"common", "bank", "dc", "win", "ot", "agent", "n8n", "m365", "email", "cloud"}


def validate_filename(name: str) -> "list[str]":
    stem = name[:-4] if name.endswith(".yml") else name
    family = stem.split("_", 1)[0]
    if "_" not in stem or family not in FILENAME_FAMILIES:
        return [f"file name {name!r} must be <family>_<name>.yml with family one of {sorted(FILENAME_FAMILIES)} "
                f"(a new family is added to FILENAME_FAMILIES and contracts/sigma-convention.md deliberately)"]
    return []
# Gap-hunt finding (2026-08-26): siem.* is where a typo ships MOST quietly --
# engine.Rule.__init__ only reads the keys below and is deliberately silent
# about any other key (fail-open posture: a broken field must not crash the
# consumer). A rule with `treshold: 5` instead of `threshold` is therefore
# STATELESS at runtime: the stateful block never engages, the rule fires on
# EVERY matching event instead of after N -- verified live by typo'ing a
# threshold field in common_bruteforce.yml (stateless, alerting on every
# failed login). The engine cannot be the loud one, so this gate must be:
# reject any key the real schema does not define. The canonical set is
# exactly the keys engine.Rule.__init__ consumes (sector, score_weight,
# llm_gate, window_seconds, threshold, group_by, distinct_field,
# periodicity, exposure_gate), cross-checked 2026-08-26 against every shipped
# contracts/rules/*.yml -- no rule uses any other key.
_SIEM_ALLOWED_KEYS = {
    "score_weight", "sector", "window_seconds", "threshold",
    "group_by", "distinct_field", "llm_gate", "periodicity",
    "exposure_gate", "companion_of", "default_enabled",
}
_KNOWN_OPS = set(_NUMERIC_OPS) | {"not_in", "outside_hours", "in", "contains", "glob", "exists"}
# C3: optional MITRE tagging. Enterprise ATT&CK ("Txxxx"/"Txxxx.xxx", "TAxxxx"),
# ATT&CK for ICS (same shape, different id space, OT rules), and ATLAS
# (AI/ML-specific attacks, "AML.Txxxx"/"AML.Txxxx.xxx", "AML.TAxxxx") --
# framework is informational only, the id shape is what's validated.
_MITRE_TECHNIQUE_RE = re.compile(r"^(AML\.)?T\d{4}(\.\d{3})?$")
_MITRE_TACTIC_RE = re.compile(r"^(AML\.)?TA\d{4}$")
_MITRE_FRAMEWORKS = {"attack", "attack-ics", "atlas"}
# _CONDITION_TOKEN_RE imported from engine (single source, R3-#36) -- the
# validator and the runtime must tokenize conditions identically, so a local
# copy here would let the gate drift from the engine.
_KEYWORDS = {"and", "or", "not", "(", ")"}
_DAY_NAMES = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"}


def _validate_outside_hours(spec, errors: list[str], where: str) -> None:
    """Static shape check for the outside_hours operator arg -- catch a broken
    window (which would silently never/always match at runtime) at gate time.
    Then cross-check against the real _time_outside_hours to be certain."""
    if not isinstance(spec, dict):
        errors.append(f"{where}: outside_hours arg must be a mapping, got {type(spec).__name__}")
        return
    allowed = {"start", "end", "days", "tz_offset_minutes"}
    unknown = set(spec) - allowed
    if unknown:
        errors.append(f"{where}: outside_hours has unknown key(s) {sorted(unknown)}")
    for key in ("start", "end"):
        if key not in spec:
            errors.append(f"{where}: outside_hours missing '{key}'")
        elif _parse_hhmm(spec[key]) is None:
            errors.append(f"{where}: outside_hours {key}={spec[key]!r} is not a valid 'HH:MM'")
    if _parse_hhmm(spec.get("start")) is not None and spec.get("start") == spec.get("end"):
        errors.append(f"{where}: outside_hours start == end (empty window)")
    days = spec.get("days", ["mon"])
    if not isinstance(days, list) or not days or any(
            not isinstance(d, str) or d.lower() not in _DAY_NAMES for d in days):
        errors.append(f"{where}: outside_hours days must be a non-empty list of "
                      f"mon..sun, got {days!r}")
    tz = spec.get("tz_offset_minutes", 0)
    if isinstance(tz, bool) or not isinstance(tz, int) or not -14 * 60 <= tz <= 14 * 60:
        errors.append(f"{where}: outside_hours tz_offset_minutes must be an int in "
                      f"[-840, 840], got {tz!r}")
    # Belt-and-suspenders: if the shape looked ok, prove the real evaluator
    # accepts it on a known timestamp without raising (fails closed by design,
    # but a spec that can NEVER return True on any input is a dead rule).
    if not any(where in e for e in errors):
        sample_true = _time_outside_hours(spec, 0)  # epoch 0 = Thu 1970-01-01 00:00 UTC
        sample_false = _time_outside_hours(spec, 12 * 3600 * 1000)  # Thu 12:00 UTC
        if sample_true == sample_false and sample_true is False:
            errors.append(f"{where}: outside_hours window never matches any time "
                          f"(both probe timestamps returned False) -- likely a mistake")
        # R3-#35: the always-matches case. The two fixed probes above can't
        # catch it (a days=mon,tue window legitimately returns True on a
        # Wednesday). Sweep the WHOLE week: if every day x several hours is
        # outside business time, the window is empty for every possible
        # timestamp -> the rule fires on everything, a real defect.
        day_ms = 24 * 3600 * 1000
        hours = (0, 6, 12, 18)
        all_outside = True
        for d in range(7):
            for h in hours:
                if not _time_outside_hours(spec, d * day_ms + h * 3600 * 1000):
                    all_outside = False
                    break
            if not all_outside:
                break
        if all_outside:
            errors.append(f"{where}: outside_hours window matches EVERY timestamp "
                          f"(all 7 days x hours probed are outside business time) "
                          f"-- the business window is empty; likely a mistake (R3-#35)")


def _validate_mitre(mitre, errors: list[str]) -> None:
    """Optional top-level `mitre` block: {framework?, tactic?, technique?}.
    Absent entirely is fine (not every rule has an honest mapping -- see
    contracts/detection-coverage.md for the rules that deliberately omit
    it). When present, technique is required and must look like a real
    ATT&CK/ATLAS id; framework/tactic are optional but shape-checked if
    given. This is a SHAPE check only -- it does not verify the id is a
    real entry in MITRE's current corpus, only that it isn't garbage."""
    if not isinstance(mitre, dict):
        errors.append(f"'mitre' must be a mapping, got {type(mitre).__name__}")
        return
    unknown = set(mitre) - {"framework", "tactic", "technique"}
    if unknown:
        errors.append(f"'mitre' has unknown key(s) {sorted(unknown)}")
    technique = mitre.get("technique")
    if not isinstance(technique, str) or not _MITRE_TECHNIQUE_RE.fullmatch(technique):
        errors.append(f"mitre.technique must look like 'Txxxx', 'Txxxx.xxx', or "
                      f"'AML.Txxxx[.xxx]', got {technique!r}")
    tactic = mitre.get("tactic")
    if tactic is not None and not (isinstance(tactic, str) and _MITRE_TACTIC_RE.fullmatch(tactic)):
        errors.append(f"mitre.tactic must look like 'TAxxxx' or 'AML.TAxxxx', got {tactic!r}")
    framework = mitre.get("framework", "attack")
    if framework not in _MITRE_FRAMEWORKS:
        errors.append(f"mitre.framework must be one of {sorted(_MITRE_FRAMEWORKS)}, "
                      f"got {framework!r}")


def _validate_selection(name: str, sel, errors: list[str]) -> None:
    where = f"selection '{name}'"
    if not isinstance(sel, dict):
        errors.append(f"{where}: must be a mapping of ocsf.path -> value, got "
                      f"{type(sel).__name__}")
        return
    if not sel:
        # The engine returns True for an empty selection (`for` over zero items),
        # so it doesn't match NOTHING -- it matches EVERY event and fires the rule
        # on all traffic. That is a footgun, essentially never intended, so the
        # gate is deliberately stricter than the runtime here and rejects it.
        errors.append(f"{where}: is empty -- an empty selection matches EVERY event "
                      f"(fires the rule on all traffic); add a discriminating field "
                      f"or remove the selection")
    for path, expected in sel.items():
        if not isinstance(path, str) or not path:
            errors.append(f"{where}: field key {path!r} is not a non-empty string")
            continue
        if isinstance(expected, dict):
            if not expected:
                errors.append(f"{where}.{path}: empty operator mapping")
                continue
            for op, arg in expected.items():
                if op not in _KNOWN_OPS:
                    errors.append(f"{where}.{path}: unknown operator {op!r} "
                                  f"(engine knows {sorted(_KNOWN_OPS)})")
                elif op in _NUMERIC_OPS:
                    if isinstance(arg, bool) or not isinstance(arg, (int, float)):
                        errors.append(f"{where}.{path}: operator {op} needs a number, "
                                      f"got {arg!r}")
                elif op == "not_in":
                    if not isinstance(arg, str):
                        errors.append(f"{where}.{path}: not_in needs an allowlist name "
                                      f"(string), got {arg!r}")
                    elif not (ALLOWLISTS_DIR / f"{arg}.yml").exists():
                        errors.append(f"{where}.{path}: not_in references allowlist "
                                      f"'{arg}' but contracts/allowlists/{arg}.yml is missing")
                elif op == "outside_hours":
                    _validate_outside_hours(arg, errors, f"{where}.{path}")
                elif op == "in":
                    if not isinstance(arg, list) or not arg:
                        errors.append(f"{where}.{path}: 'in' needs a non-empty list, "
                                      f"got {arg!r}")
                elif op == "contains":
                    if not isinstance(arg, str) or not arg:
                        errors.append(f"{where}.{path}: 'contains' needs a non-empty "
                                      f"string, got {arg!r}")
                elif op == "glob":
                    if not isinstance(arg, str) or not arg:
                        errors.append(f"{where}.{path}: 'glob' needs a non-empty "
                                      f"string pattern, got {arg!r}")
                elif op == "exists":
                    if not isinstance(arg, bool):
                        errors.append(f"{where}.{path}: 'exists' needs a boolean, "
                                      f"got {arg!r}")
        # A non-dict value (scalar OR list) is an EQUALITY match: engine's
        # _selection_matches does `actual != expected`, so a list value like
        # `some.array.field: ["a", "b"]` legitimately matches an event whose
        # field equals that exact list. Accept it -- only dicts are operators.


def _validate_condition(condition, selection_names: set[str], errors: list[str],
                        not_in_selection_names: "set[str] | None" = None) -> None:
    if not isinstance(condition, str) or not condition.strip():
        errors.append("detection.condition: missing or empty")
        return
    tokens = _CONDITION_TOKEN_RE.findall(condition)
    if not tokens:
        errors.append(f"detection.condition: {condition!r} tokenizes to nothing")
        return
    # Every non-keyword token is a selection name and must be defined.
    for tok in tokens:
        if tok not in _KEYWORDS and tok not in selection_names:
            errors.append(f"detection.condition references undefined selection {tok!r} "
                          f"(defined: {sorted(selection_names)})")
    # `not_in`'s fail-open contract ("broken allowlist -> keep firing, over-
    # alert rather than go dark", see engine.py's _operator_matches) only
    # fails OPEN when the selection is referenced in a non-negated position.
    # A broken allowlist makes the not_in operator resolve to "matched", and
    # `not matched` = False -- so wrapping a not_in selection in `not (...)`
    # silently inverts a documented-safe fail-open into a fail-CLOSED
    # detection blackout on a broken allowlist file. Block it at the gate:
    # no shipped rule does this today, so this closes the trap for good
    # rather than warning after a future contribution ships it.
    if not_in_selection_names:
        for i, tok in enumerate(tokens):
            if tok != "not":
                continue
            j = i + 1
            while j < len(tokens) and tokens[j] == "(":
                j += 1
            if j < len(tokens) and tokens[j] in not_in_selection_names:
                errors.append(
                    f"detection.condition: selection {tokens[j]!r} uses a `not_in` "
                    f"operator and is referenced in a negated position ('not {tokens[j]}'"
                    f") -- this inverts not_in's documented fail-OPEN-on-a-broken-"
                    f"allowlist behavior into fail-closed; reference it without `not`, "
                    f"or restructure the condition")
    # Parse under the REAL evaluator to reject malformed boolean expressions
    # (unbalanced parens, dangling operators) at gate time.
    matched = {n: False for n in selection_names}
    try:
        value, end = _parse_or(tokens, 0, matched)
        if end != len(tokens):
            errors.append(f"detection.condition: {condition!r} has trailing tokens "
                          f"after a complete expression (unbalanced parens/operators?)")
    except (ValueError, IndexError, RecursionError) as exc:
        errors.append(f"detection.condition: {condition!r} does not parse "
                      f"({type(exc).__name__}: {exc})")


def _validate_companion_of(rule: dict, siem: dict, errors: list[str],
                           rules_index: "dict[str, dict] | None") -> None:
    """siem.companion_of links a companion rule to its sibling (WS-4 drops the
    companion's alert when the sibling matched the same event, and a tenant that
    disables the sibling disables the companion). The engine reads it as
    ``isinstance(x, str) and x`` and otherwise silently treats the rule as a
    standalone one, so a typo'd id, a list, or a self-link ships as a
    "companion" that is neither suppressed nor disabled with its sibling.
    Fail loudly here instead.

    The shape checks always run. The cross-rule checks (target exists, target is
    not itself a companion) need ``rules_index`` (rule id -> parsed rule for the
    same rules dir) and are skipped when it is None (single dict validation)."""
    if "companion_of" not in siem:
        return
    target = siem["companion_of"]
    if not isinstance(target, str) or not target:
        errors.append(f"siem.companion_of must be a non-empty string (the sibling "
                      f"rule's id), got {target!r}")
        return
    if target == rule.get("id"):
        errors.append(f"siem.companion_of {target!r} is the rule's own id -- a rule "
                      f"cannot be its own companion")
        return
    if rules_index is None:
        return
    sibling = rules_index.get(target)
    if sibling is None:
        errors.append(f"siem.companion_of {target!r} is not the id of any rule in the "
                      f"same rules directory (typo? the companion would never be "
                      f"suppressed or disabled with a sibling)")
        return
    sibling_siem = sibling.get("siem") if isinstance(sibling, dict) else None
    if isinstance(sibling_siem, dict) and sibling_siem.get("companion_of") is not None:
        errors.append(f"siem.companion_of {target!r} points at a rule that is itself "
                      f"a companion (companion_of chains are not supported: the "
                      f"suppression and tenant-disable logic follow ONE link)")


def load_rules_index(rules_dir: Path) -> "dict[str, dict]":
    """rule id -> parsed rule for every well-formed *.yml in ``rules_dir``.
    Unparseable files are skipped here (main() reports them separately)."""
    index: dict[str, dict] = {}
    for path in sorted(Path(rules_dir).glob("*.yml")):
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (yaml.YAMLError, OSError):
            continue
        if isinstance(raw, dict) and isinstance(raw.get("id"), str):
            index.setdefault(raw["id"], raw)
    return index


def validate_rule(rule: dict, rules_index: "dict[str, dict] | None" = None) -> list[str]:
    errors: list[str] = []
    if not isinstance(rule, dict):
        return [f"top level must be a mapping, got {type(rule).__name__}"]

    title = rule.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("missing/empty 'title'")

    rid = rule.get("id")
    if not isinstance(rid, str) or not _UUID_RE.fullmatch(rid):
        errors.append(f"'id' must be a canonical UUID, got {rid!r}")

    level = rule.get("level")
    if level not in _LEVELS:
        errors.append(f"'level' must be one of {sorted(_LEVELS)}, got {level!r}")

    detection = rule.get("detection")
    selection_names: set[str] = set()
    if not isinstance(detection, dict):
        errors.append("'detection' must be a mapping")
    else:
        selections = {k: v for k, v in detection.items() if k != "condition"}
        selection_names = set(selections)
        before = len(errors)
        if not selections:
            errors.append("'detection' has no selections")
        for name, sel in selections.items():
            _validate_selection(name, sel, errors)
        not_in_selection_names = {
            name for name, sel in selections.items()
            if isinstance(sel, dict)
            and any(isinstance(v, dict) and "not_in" in v for v in sel.values())
        }
        _validate_condition(detection.get("condition"), selection_names, errors,
                            not_in_selection_names)
        if len(errors) == before:
            # what load_rules() refuses beyond the checks above (characters the grammar skips, over-long patterns, NaN)
            errors.extend(f"detection: {p}" for p in detection_problems(rule))

    siem = rule.get("siem", {})
    if not isinstance(siem, dict):
        errors.append("'siem' must be a mapping")
    else:
        unknown_siem = set(siem) - _SIEM_ALLOWED_KEYS
        if unknown_siem:
            # See _SIEM_ALLOWED_KEYS: the engine silently ignores keys it does
            # not read, so an unrecognized key here is a typo that quietly
            # disables the intended behavior (e.g. 'treshold' makes a stateful
            # rule stateless -- fires on every match instead of after N).
            errors.append(f"'siem' has unknown key(s) {sorted(unknown_siem)} "
                          f"-- the engine ignores keys it does not read "
                          f"(allowed: {sorted(_SIEM_ALLOWED_KEYS)}), so a typo "
                          f"here ships silently as disabled behavior")
        sw = siem.get("score_weight", 0)
        if isinstance(sw, bool) or not isinstance(sw, int) or not 0 <= sw <= 100:
            errors.append(f"siem.score_weight must be an int in [0, 100], got {sw!r}")
        sector = siem.get("sector", "common")
        if sector not in _SECTORS:
            errors.append(f"siem.sector must be one of {sorted(_SECTORS)}, got {sector!r}")
        win, thr = siem.get("window_seconds"), siem.get("threshold")
        if (win is None) != (thr is None):
            errors.append("siem.window_seconds and siem.threshold must be set together "
                          "(a stateful rule needs both) or neither")
        for f in ("window_seconds", "threshold"):
            v = siem.get(f)
            if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v <= 0):
                errors.append(f"siem.{f} must be a positive int, got {v!r}")
        for f in ("group_by", "distinct_field"):
            v = siem.get(f)
            if v is not None and (not isinstance(v, str) or not v):
                errors.append(f"siem.{f} must be a non-empty dotted path, got {v!r}")
        _validate_companion_of(rule, siem, errors, rules_index)

        if "llm_gate" in siem and not isinstance(siem["llm_gate"], bool):
            # Design-B (2026-07-29 audit): engine.py's Rule deliberately fails
            # closed (`is not False`) on a non-bool value here, so a typo'd
            # "false" string would silently keep the gate ON rather than
            # crash -- catch the typo here instead, at validate-time, so it
            # doesn't ship silently doing nothing.
            errors.append(f"siem.llm_gate must be a bool, got {siem['llm_gate']!r}")

        if "exposure_gate" in siem and not isinstance(siem["exposure_gate"], bool):
            # Same fail-closed-on-typo reasoning as llm_gate above --
            # engine.py's Rule does `is not False` so a typo'd non-bool
            # silently keeps exposure applied rather than crashing; catch it
            # here at validate-time.
            errors.append(f"siem.exposure_gate must be a bool, got {siem['exposure_gate']!r}")

        if "default_enabled" in siem and not isinstance(siem["default_enabled"], bool):
            # siem.default_enabled: false ships a rule OFF until a tenant opts in
            # (contracts/tenants/<t>.yml enabled_rules / FENGARDE_OPT_IN_RULES).
            # engine.py switches a rule off only for a literal False, so a typo'd
            # "false" string would silently ship the rule ENABLED -- catch it here.
            errors.append(f"siem.default_enabled must be a bool, got {siem['default_enabled']!r}")

        if "periodicity" in siem:
            periodicity = siem["periodicity"]
            if not isinstance(periodicity, dict):
                errors.append(f"siem.periodicity must be a mapping, got "
                              f"{type(periodicity).__name__}")
            else:
                unknown = set(periodicity) - {"max_cv"}
                if unknown:
                    errors.append(f"siem.periodicity has unknown key(s) {sorted(unknown)}")
                max_cv = periodicity.get("max_cv")
                if (isinstance(max_cv, bool) or not isinstance(max_cv, (int, float))
                        or not 0 < max_cv <= 1):
                    errors.append(f"siem.periodicity.max_cv must be a number in "
                                  f"(0, 1], got {max_cv!r}")
            if win is None or thr is None:
                errors.append("siem.periodicity requires window_seconds and threshold "
                              "to also be set (periodicity is a stateful-rule feature)")
            if siem.get("distinct_field"):
                errors.append("siem.periodicity cannot be combined with distinct_field "
                              "-- the two window semantics don't compose")

    if "mitre" in rule:
        _validate_mitre(rule["mitre"], errors)
    return errors


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        paths = [Path(argv[1])]
    else:
        paths = sorted(RULES_DIR.glob("*.yml"))

    # Gap-hunt finding (2026-08-26): with zero rule files (empty/renamed
    # RULES_DIR) every check below is vacuously true -- failures stayed empty,
    # this printed "[OK] all 0 rule(s) valid" and exited 0, so a contributor
    # gate that was validating NOTHING kept the tree green. Count floor: an
    # empty rule set is an explicit failure, never a pass. (A single-file
    # invocation pointing at a path that does not exist used to crash with a
    # bare traceback instead of a verdict; that is the same silence class.)
    missing = [p for p in paths if not p.exists()]
    if missing:
        print(f"[FAIL] rule file(s) not found: {[str(m) for m in missing]}")
        return 1
    if not paths:
        print(f"[FAIL] ZERO rule files found in {RULES_DIR} -- every check below "
              f"is vacuously true over an empty set, so this gate would print "
              f"'all 0 rules valid' and pass while validating NOTHING. The rule "
              f"set did not load (directory missing/renamed?), or the glob is "
              f"pointing somewhere empty.")
        return 1

    # Cross-rule index for siem.companion_of: the rules dir of the file(s) being
    # validated (RULES_DIR for a full run, the file's own dir for a single file).
    rules_index = load_rules_index(paths[0].parent if len(argv) > 1 else RULES_DIR)

    seen_ids: dict[str, str] = {}
    failures: list[tuple[str, list[str]]] = []
    for path in paths:
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            failures.append((path.name, [f"invalid YAML: {exc}"]))
            continue
        if not rule:
            failures.append((path.name, ["file is empty"]))
            continue
        errors = validate_rule(rule, rules_index) + validate_filename(path.name)
        # Global invariant: rule ids must be unique (a duplicate id collapses two
        # rules' dedup/alert identity -- T7 keys on rule id).
        rid = rule.get("id")
        if isinstance(rid, str):
            if rid in seen_ids:
                errors.append(f"duplicate id {rid} (also in {seen_ids[rid]})")
            else:
                seen_ids[rid] = path.name
        if errors:
            failures.append((path.name, errors))

    if failures:
        print("[FAIL] rule validation found problems:")
        for name, errors in failures:
            print(f"  {name}:")
            for e in errors:
                print(f"      {e}")
        return 1

    print(f"[OK] all {len(paths)} rule(s) valid (schema, condition parse, operator "
          f"safety, allowlist + time-window references, unique ids)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
