"""WS-4 Sigma-style detection engine.

Loads rules from contracts/rules/*.yml (Contract D) and evaluates OCSF events
(Contract A) against them. Rules target OCSF dotted field paths, so one rule works
across every source of that class.

Supported rule shape (subset of Sigma, per sigma-convention.md):

    detection:
      <selection_name>:
        <ocsf.dotted.path>: <scalar>        # equality
        <ocsf.dotted.path>: {gt|gte|lt|lte|ne: <number>}   # comparison (fail closed)
        <ocsf.dotted.path>: {not_in: <allowlist-name>}     # suppression via contracts/allowlists/
        <ocsf.dotted.path>: {glob: "svchost*.exe"}         # Sigma-style *?[seq] wildcard, NOT regex
        <ocsf.dotted.path>: {exists: true|false}           # field presence/absence
        time: {outside_hours: {start: "08:00", end: "18:00",   # time-of-day / day-of-week
               days: [mon,tue,wed,thu,fri], tz_offset_minutes: 0}}
      condition: "<sel> [and|or|not] <sel> ..."  # boolean over selection names
    siem:
      score_weight: <int>
      window_seconds: <int>    # optional -> stateful
      threshold: <int>         # optional -> stateful
      group_by: <ocsf.path>    # optional, defaults to src_endpoint.ip
      distinct_field: <ocsf.path>  # optional -> distinct-count instead of count

Stateful rules only "fire" once the count of matching events for a group reaches
`threshold` within `window_seconds`. When `distinct_field` is set, the rule counts
DISTINCT values of that field per group (e.g. distinct dst ports for a port scan, or
distinct dst hosts for lateral movement) rather than the raw number of events.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import os
import re
import sys
import time
from pathlib import Path

import yaml

# Make `shared` resolvable regardless of how engine.py is imported. The
# service entrypoint (main.py) already puts `services/` on sys.path, but
# tools that import engine.py directly (validate_rules.py, fire_check.py,
# the WS-4 rule-firing tests) only add `services/ws4-detection` -- without
# this, `from shared.log import get_logger` below raises ModuleNotFoundError
# in every one of those callers (found 2026-08-07: 14 failures, one root cause).
# window.py moved into shared/ 2026-08-18 (WS-8 correlation reuses the same
# primitive), so this sys.path setup must run BEFORE the window import too.
_SERVICES_DIR = Path(__file__).resolve().parent.parent
if str(_SERVICES_DIR) not in sys.path:
    sys.path.insert(0, str(_SERVICES_DIR))

from shared.envelope import valid_tenant_id  # noqa: E402
from shared.identity_aliases import IdentityAliasError, canonical_account as _canonical_account, configure as _configure_aliases  # noqa: E402,F401
from shared.identity_aliases import commit as _commit_aliases, prepare as _prepare_aliases  # noqa: E402
from shared.log import get_logger  # noqa: E402
from shared.window import DequeWindowCounter  # noqa: E402

_log = get_logger("ws4-detection")
_DEFAULT_TENANT = "default"


def _event_tenant(event: dict) -> str:
    """``siem.tenant``, falling back to ``_DEFAULT_TENANT`` on absent OR
    invalid. `_namespaced_group()`'s length-prefix only defends `group`
    against a colon-collision, not `tenant` -- its own docstring justifies
    that by claiming tenant is "deployment-stamped, not per-event", but this
    is exactly where it's read straight off the per-event `siem.tenant`
    field, the same field every other tenant-trusting call site
    (`tenants.py::tenant_of`/`load_disabled_rules`, `ws3-indexer/router.py`,
    `ws3-indexer/rules_view.py`) validates via `valid_tenant_id()` before
    use. Rejecting (not merely ignoring) a malformed tenant here closes the
    same colon-collision class `_namespaced_group` was written to prevent,
    just on the other side of the join."""
    tenant = (event.get("siem") or {}).get("tenant") or _DEFAULT_TENANT
    return tenant if valid_tenant_id(tenant) else _DEFAULT_TENANT

# Sliding-window counters use the event's own ``time`` as "now" so historical
# replay works on event-time. But log time is attacker-influenced (most parsers
# read it straight off the record), and one event stamped far in the future would
# push the window horizon past every real entry, collapsing the group's count to 1
# -- an attacker could hold every brute-force/spray/scan threshold at bay with one
# spoofed-timestamp event per group. So an event whose time is implausibly ahead of
# wall-clock (beyond benign source clock-drift) is not allowed to drive a stateful
# window. Past timestamps are always fine (that IS replay), so this never impedes
# legitimate historical processing.
_MAX_CLOCK_SKEW_MS = 300_000  # 5 minutes of tolerated source clock drift
# group_by paths that name an account; their window key is the ADR-009 canonical actor (F2)
_ACCOUNT_GROUP_FIELDS = frozenset({"actor.user.name", "unmapped.target_user.name"})

# F2 (2026-10-21): explicit per-tenant realm alias map, shared with WS-8/WS-9 (shared/identity_aliases.py).
# load_rules() (re)loads it, so a malformed map stops rule loading (boot fails; hot reload keeps the
# previous rules) instead of silently running without it. Empty map == strip+casefold only (unchanged).
configure_identity_aliases = _configure_aliases


def _get_path_parts(doc: dict, parts: tuple):
    """Same walk as ``get_path``, over an already-split path tuple. Hot-path
    helper: ``Rule`` precomputes and reuses these tuples (perf #1, 2026-07-29
    audit) instead of calling ``str.split(".")`` on every lookup."""
    node = doc
    for part in parts:
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def get_path(doc: dict, dotted: str):
    return _get_path_parts(doc, tuple(dotted.split(".")))


# --- A3: allowlists -----------------------------------------------------------
# Moved to services/shared/allowlist.py 2026-08-18 so WS-8 correlation can
# reuse the same loader/matcher without a cross-workstream import (see that
# module's docstring). `Allowlist`/`load_allowlist` re-exported here so
# every existing caller of `engine.Allowlist`/`engine.load_allowlist` (this
# module's own `not_in` operator below, `tools/validate_rules.py`, tests)
# keeps working unchanged -- a pure relocation, not a behavior change. A
# missing/malformed allowlist makes the ALLOWLIST ITSELF fail closed
# (`Allowlist.matches()` always returns False -- it can never suppress
# anything), which makes a RULE using it in `not_in` fail OPEN (the
# selection keeps matching/firing -- see `_operator_matches`'s `not_in`
# branch and M2 in this file's history).
from shared.allowlist import Allowlist, invalidate_dir, load_allowlist  # noqa: E402,F401


_NUMERIC_OPS = {"gt", "gte", "lt", "lte", "ne"}
_CONTAINS_MAX = 200  # cap the needle length; contains is a plain (non-regex) match
# Every operator key `_operator_matches` recognizes. Kept in sync manually
# (gap-hunt 2026-09-04) so a rule-load-time check can warn on a typo'd key
# (`not: in`, `exist:`) instead of the rule silently fail-closing to no-match
# forever with zero signal -- same "shows active, never fires" blackout class
# the condition-parse warning above already exists to catch.
_KNOWN_OPS = _NUMERIC_OPS | {"not_in", "outside_hours", "in", "contains", "glob", "exists"}

# Single source for the T4 condition tokenizer. tools/validate_rules.py imports
# this (R3-#41, 2026-08-27): a hand-copied duplicate in the validator used to
# drift from what the runtime actually parses, so the gate could call a rule
# valid while the engine tokenizes it differently. Everything that tokenizes a
# condition must share THIS pattern and nothing else.
_CONDITION_TOKEN_RE = re.compile(r"\(|\)|\band\b|\bor\b|\bnot\b|[\w.]+")


def _in_list(actual, choices: list) -> bool:
    """True if ``actual`` equals a member of ``choices`` (bool-safe: a bool must
    not match a numeric member, since bool is an int subtype in Python)."""
    for c in choices:
        if isinstance(actual, bool) != isinstance(c, bool):
            continue
        if actual == c:
            return True
    return False


def _contains(actual, needle) -> bool:
    """Fail-closed substring test: both operands must be strings and the needle
    bounded. No regex -> no ReDoS on contributor-supplied rules."""
    if not isinstance(actual, str) or not isinstance(needle, str):
        return False
    if not needle or len(needle) > _CONTAINS_MAX:
        return False
    return needle in actual


_GLOB_MAX = 200  # same bound as _CONTAINS_MAX -- patterns are contributor-supplied


def _glob_match(actual, pattern) -> bool:
    """Fail-closed glob match (Sigma-style `*`/`?`/`[seq]` wildcards, M7
    2026-08-05: the cheap partial step toward Sigma-rule portability design-
    review finding D named -- ADR-005's no-regex constraint stays unchanged,
    this does NOT reopen that door).

    ``fnmatch`` translates these four glob metacharacters into a regex built
    from bounded, non-overlapping quantifiers -- there is no construction of
    ``*``/``?``/``[seq]`` alone that produces the nested/alternating
    repetition catastrophic backtracking needs, unlike arbitrary contributor
    regex (which is why ADR-005 excludes regex, not wildcards specifically).
    Both operands must be strings and the pattern length-capped, same
    contributor-safety discipline as ``_contains``."""
    if not isinstance(actual, str) or not isinstance(pattern, str):
        return False
    if not pattern or len(pattern) > _GLOB_MAX:
        return False
    return fnmatch.fnmatchcase(actual, pattern)

# --- A3: time-of-day / day-of-week predicate ----------------------------------
_DAY_NAMES = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}
_WEEKDAYS = ["mon", "tue", "wed", "thu", "fri"]
_HHMM_RE = re.compile(r"([01]\d|2[0-3]):([0-5]\d)\Z")


def _parse_hhmm(s) -> int | None:
    """'HH:MM' -> minute-of-day, or None on any malformed input."""
    if not isinstance(s, str):
        return None
    m = _HHMM_RE.match(s)
    if not m:
        return None
    return int(m.group(1)) * 60 + int(m.group(2))


def _parse_outside_hours(spec):
    """``(start, end, tz, days)`` of an ``outside_hours`` spec, None when it is malformed
    (unknown key or day name, bad HH:MM, empty window, offset out of range)."""
    if not isinstance(spec, dict) or not spec:
        return None
    start = _parse_hhmm(spec.get("start"))
    end = _parse_hhmm(spec.get("end"))
    if start is None or end is None or start == end:
        return None
    tz = spec.get("tz_offset_minutes", 0)
    if isinstance(tz, bool) or not isinstance(tz, int) or not -14 * 60 <= tz <= 14 * 60:
        return None
    days_raw = spec.get("days", _WEEKDAYS)
    if not isinstance(days_raw, list) or not days_raw:
        return None
    days: set[int] = set()
    for d in days_raw:
        if not isinstance(d, str) or d.lower() not in _DAY_NAMES:
            return None
        days.add(_DAY_NAMES[d.lower()])
    for key in spec:
        if key not in ("start", "end", "days", "tz_offset_minutes"):
            return None  # unknown key -> malformed spec
    return start, end, tz, days


def _time_outside_hours(spec, actual) -> bool:
    """True when epoch-ms `actual` falls OUTSIDE the business-hours window in
    `spec` ({start: "HH:MM", end: "HH:MM", days: [mon..], tz_offset_minutes: N}).

    "Within business hours" = the local weekday is in `days` (default Mon-Fri)
    AND start <= minute-of-day < end; a start > end window wraps past midnight.
    Fail closed: a malformed spec or non-numeric event time returns False (the
    selection doesn't match), never raises -- untrusted contributor rules.
    """
    if isinstance(actual, bool) or not isinstance(actual, (int, float)):
        return False
    parsed = _parse_outside_hours(spec)
    if parsed is None:
        return False
    start, end, tz, days = parsed
    local_minutes = int(actual) // 60000 + tz
    # Epoch day 0 (1970-01-01) was a Thursday; Python floor-division keeps this
    # correct for pre-1970 (negative) timestamps too.
    weekday = (local_minutes // 1440 + 3) % 7
    minute_of_day = local_minutes % 1440
    if weekday not in days:
        return True
    if start < end:
        within = start <= minute_of_day < end
    else:  # window wraps midnight, e.g. 22:00-06:00
        within = minute_of_day >= start or minute_of_day < end
    return not within


def _numeric_compare(op: str, actual, expected) -> bool:
    """Fail-closed numeric comparison: any non-numeric operand -> False, never raise."""
    if isinstance(actual, bool) or isinstance(expected, bool):
        return False  # bool is a numeric subtype in Python; exclude to avoid surprises
    if not isinstance(actual, (int, float)) or not isinstance(expected, (int, float)):
        return False
    try:
        if op == "gt":
            return actual > expected
        if op == "gte":
            return actual >= expected
        if op == "lt":
            return actual < expected
        if op == "lte":
            return actual <= expected
        if op == "ne":
            return actual != expected
    except TypeError:
        return False
    return False


def _operator_problem(op, arg) -> str | None:
    """Why ``{op: arg}`` can never be evaluated, or None when it is well formed."""
    if op in _NUMERIC_OPS:
        if isinstance(arg, bool) or not isinstance(arg, (int, float)) or arg != arg:
            return f"operator {op!r} needs a number, got {arg!r}"
    elif op == "not_in":
        if not isinstance(arg, str):
            return f"'not_in' needs an allowlist name (string), got {arg!r}"
    elif op == "outside_hours":
        if _parse_outside_hours(arg) is None:
            return f"'outside_hours' has a malformed window {arg!r}"
    elif op == "in":
        if not isinstance(arg, list) or not arg:
            return f"'in' needs a non-empty list, got {arg!r}"
    elif op in ("contains", "glob"):
        cap = _CONTAINS_MAX if op == "contains" else _GLOB_MAX
        if not isinstance(arg, str) or not 0 < len(arg) <= cap:
            return f"{op!r} needs a string of 1 to {cap} characters"
    elif op == "exists":
        if not isinstance(arg, bool):
            return f"'exists' needs a boolean, got {arg!r}"
    else:
        return f"unknown operator {op!r} (known: {sorted(_KNOWN_OPS)})"
    return None


def detection_problems(raw) -> "list[str]":
    """Every word in a rule's ``detection`` block that the engine does not understand.

    Each of these used to count as "no match" while events were evaluated. Under a ``not`` that turned into
    "match": a typo'd operator, operator argument or selection name in an exclusion made the rule fire on
    everything the rest of the condition let through. ``load_rules`` refuses such a rule, and a ``Rule`` built
    directly never fires. A condition that does not parse is not listed: it fails closed as a whole, so no ``not``
    can invert it. Two things only the rule gate can judge: a field no parser produces
    (tools/check_rule_producers.py) and a missing allowlist (tools/validate_rules.py; ``not_in`` fails open)."""
    if not isinstance(raw, dict):
        return [f"the rule must be a mapping, got {type(raw).__name__}"]
    det = raw.get("detection", {})
    if not isinstance(det, dict):
        return [f"'detection' must be a mapping, got {type(det).__name__}"]
    problems = []
    selections = {k: v for k, v in det.items() if k != "condition"}
    for name, sel in selections.items():
        if not isinstance(sel, dict):
            problems.append(f"selection {name!r} must be a mapping, got {type(sel).__name__}")
            continue
        for path, expected in sel.items():
            if not isinstance(path, str) or not path:
                problems.append(f"selection {name!r}: field {path!r} is not a non-empty string")
            elif isinstance(expected, dict):
                if not expected:
                    problems.append(f"selection {name!r}, field {path!r}: empty operator mapping")
                for op, arg in expected.items():
                    problem = _operator_problem(op, arg)
                    if problem:
                        problems.append(f"selection {name!r}, field {path!r}: {problem}")
    condition = det.get("condition", "")
    if not isinstance(condition, str):
        return [*problems, f"condition must be a string, got {condition!r}"]
    expr = condition.strip() or " and ".join(map(str, selections))
    # findall() skips what the grammar has no token for, so "!a" would be read as "a".
    leftover = "".join(_CONDITION_TOKEN_RE.sub(" ", expr).split())
    if leftover:
        problems.append(f"condition has characters outside the grammar: {leftover!r}")
    unknown = {t for t in _CONDITION_TOKEN_RE.findall(expr)
               if t not in ("(", ")", "and", "or", "not") and t not in selections}
    if unknown:
        problems.append(f"condition names undefined selection(s) {sorted(unknown)} "
                        f"(defined: {sorted(map(str, selections))}; and/or/not are lower case)")
    return problems


def _event_fingerprint(event: dict) -> str:
    """Stable short hash of an event, for deduping non-stateful alerts that lack an
    ingest_id. Deterministic across processes (sorted-key JSON), so redelivery of the
    same event yields the same alert id."""
    try:
        blob = json.dumps(event, sort_keys=True, default=str)
    except (TypeError, ValueError):
        blob = repr(event)
    return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest()[:16]


_WINDOW_TIME_MODES = ("clamp", "event", "ingest")
_DEFAULT_WINDOW_SKEW_MS = 600_000  # F4: 10 min between record clock and receipt clock
#: process-local count of events whose record clock was replaced by the receipt clock (F4 clamp);
#: exported by the WS-4 /metrics provider as detection_time_clamped_total.
CLAMP_STATS = {"time_clamped": 0}
_env_warned: set = set()


def _warn_env_once(name: str, value: str, why: str) -> None:
    if (name, value) not in _env_warned:
        _env_warned.add((name, value))
        _log.warn(f"{name}={value!r} ignored: {why}")


def window_time_mode() -> str:
    """``FENGARDE_WINDOW_TIME_SOURCE``: ``clamp`` (default), ``event`` (replay/backfill opt-out) or
    ``ingest``. An unknown value falls back to the SAFE default (clamp), never to ``event``."""
    raw = os.environ.get("FENGARDE_WINDOW_TIME_SOURCE", "clamp").strip().lower() or "clamp"
    if raw not in _WINDOW_TIME_MODES:
        _warn_env_once("FENGARDE_WINDOW_TIME_SOURCE", raw, f"not one of {_WINDOW_TIME_MODES}; using clamp")
        return "clamp"
    return raw


def window_skew_ms() -> int:
    """``FENGARDE_WINDOW_MAX_SKEW_SECONDS`` (default 600). Invalid/negative -> the default."""
    raw = os.environ.get("FENGARDE_WINDOW_MAX_SKEW_SECONDS", "").strip()
    if not raw:
        return _DEFAULT_WINDOW_SKEW_MS
    try:
        secs = float(raw)
        if secs < 0 or not math.isfinite(secs):
            raise ValueError
    except ValueError:
        _warn_env_once("FENGARDE_WINDOW_MAX_SKEW_SECONDS", raw, "not a non-negative number; using 600")
        return _DEFAULT_WINDOW_SKEW_MS
    return int(secs * 1000)


def effective_skew_ms(window_ms: int | None) -> int:
    """Clamp limit for a rule with a ``window_ms`` window: min(global skew, window/2)."""
    skew = window_skew_ms()
    return skew if not window_ms else min(skew, window_ms // 2)


def _window_time_of(event: dict, periodicity: bool, window_ms: int | None = None, stamp: bool = True):
    """The raw timestamp that drives a stateful window (F4 clamp 2026-10-21, Q12 2026-10-20).

    ``clamp`` (DEFAULT): the record's own ``time``, unless it differs from the WS-1 receipt time
    (``siem.received_ms``, stamped by WS-2) by MORE than the skew limit in either direction -- then
    the receipt time drives the window and the event is flagged ``siem.time_clamped``. The limit is
    WINDOW-AWARE: ``min(global skew, window/2)``. Record times kept inside +-window/2 of receipt
    span at most one window, so a burst that ARRIVES together is counted in one sliding window
    whatever times the log author forges; beyond that the receipt time (which the author does not
    control) is used. Exactly at the limit is still trusted. No usable ``received_ms`` -> the record time (cannot be measured).
    ``event``: always the record time (the pre-clamp behaviour; the explicit opt-out for
    historical replay / backfill, whose record times are legitimately far from receipt time).
    ``ingest`` (Q12): always the receipt time.
    Periodicity rules always use the record time: their verdict IS the regularity of the event
    times, and receipt jitter would destroy it."""
    t = event.get("time", 0)
    if periodicity:
        return t
    mode = window_time_mode()
    if mode == "event":
        return t
    siem = event.get("siem")
    if not isinstance(siem, dict):
        return t
    recv = siem.get("received_ms")
    if not isinstance(recv, int) or isinstance(recv, bool):
        return t
    if mode == "ingest":
        return recv
    if (isinstance(t, (int, float)) and not isinstance(t, bool) and math.isfinite(t)
            and abs(t - recv) > effective_skew_ms(window_ms)):
        if stamp and not siem.get("time_clamped"):
            siem["time_clamped"] = True
            CLAMP_STATS["time_clamped"] += 1
        return recv
    return t


def _valid_window_time(value) -> int | None:
    """Return event ``time`` as epoch-ms int if it can safely drive a stateful
    window, else None (fail closed). Rejects bool, non-numeric, NaN/inf, and
    timestamps implausibly far ahead of wall-clock (see _MAX_CLOCK_SKEW_MS).
    Past timestamps always pass -- that is legitimate historical replay."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    now = int(value)
    if now > int(time.time() * 1000) + _MAX_CLOCK_SKEW_MS:
        return None
    return now



class _WindowPlan:
    """One stateful rule's pending window-counter call (kind: "hit",
    "distinct" or "periodic"), computed by ``Rule._plan_stateful``."""
    __slots__ = ("kind", "key", "now", "window_ms", "value", "member", "evidence_member")

    def __init__(self, kind, key, now, window_ms, value, member, evidence_member=None):
        self.kind, self.key, self.now, self.window_ms = kind, key, now, window_ms
        self.value, self.member = value, member
        # distinct-count windows only: the event's REAL ingest id (None when it has none),
        # recorded in the sibling evidence window so the alert can cite events (roadmap S11)
        self.evidence_member = evidence_member


def evidence_window_key(window_key: str) -> str:
    """Sibling count window of a distinct-count rule: the ingest ids of the events that fed
    the distinct window (the distinct window itself stores VALUES, e.g. ports). Roadmap S11."""
    return f"{window_key}#ev"

class Rule:
    def __init__(self, raw: dict, allowlists_dir: Path | None = None):
        self.raw = raw
        self.id = raw.get("id")
        self.title = raw.get("title", "untitled")
        self.level = raw.get("level", "medium")
        det = raw.get("detection", {})
        self.condition = det.get("condition", "")
        self.selections = {k: v for k, v in det.items() if k != "condition"}
        self._allowlists_dir = allowlists_dir
        # Gap-hunt finding (2026-08-23): an unparseable condition (valid YAML,
        # bad boolean logic) used to fail closed to "no match" in
        # _eval_condition with ZERO logging -- unlike the future-timestamp
        # guard a few hundred lines below, which got an explicit warn
        # specifically because a silent fail-closed drop was judged
        # unacceptable. Net effect before this: a hot-reloaded rule with a
        # typo'd condition showed "active" via /rules and simply never fired
        # again, silently, forever. Warned ONCE per Rule instance (not once
        # per event -- a broken condition fails on every event, and reload()
        # builds a fresh Rule on every edit, so this naturally re-warns on
        # each reload attempt, same "warn once until state changes"
        # convention as ws1-collectors' ingest-silence watchdog).
        self._condition_error_warned = False
        # Perf #1 (2026-07-29 audit): self.condition/self.selections are fixed
        # at load time and never change for this Rule's lifetime (reload()
        # builds fresh Rule instances rather than mutating one), yet
        # _eval_condition used to re-tokenize the condition string and
        # get_path used to re-split every selection's dotted path on EVERY
        # event, for every candidate rule -- pure re-derivation of a value
        # that never changes, sitting in the one stage every event passes
        # through. Precompute both once here; no semantic change.
        self._condition_tokens = re.findall(
            r"\(|\)|\band\b|\bor\b|\bnot\b|[\w.]+",
            self.condition.strip() or " and ".join(self.selections))
        # perf 2026-12-08: the same grammar, compiled once (None when the
        # condition does not parse -> parser path, see _compile_condition)
        self._condition_fn = _compile_condition(self._condition_tokens)
        self._compiled_selections = {
            name: [(tuple(path.split(".")), expected) for path, expected in sel.items()]
            for name, sel in self.selections.items()
        }
        # A word the engine does not know (operator, operator argument, selection
        # name) is "no match" to the evaluator, which a `not` turns into "match".
        # load_rules() refuses such a rule; one built directly never fires. Checked
        # here, not per event: a rule bucketed under a class_uid that never sees an
        # event would never reach a runtime check.
        problems = detection_problems(raw)
        if problems:
            self._condition_fn = lambda values: False
            self._condition_error_warned = True  # this warning covers the parse warning below
            _log.warn(f"rule {self.id} ({self.title}): {'; '.join(problems)}; "
                      f"this rule will never fire until it is fixed")
        # B1: bucket this rule under class_uid X only when X is provably
        # NECESSARY for any match -- i.e. the condition is UNSATISFIABLE when
        # every selection carrying a plain equality class_uid==X is False and
        # every other selection is True (most permissive). Probed with the real
        # T4 parser, so and/or/not are handled exactly like runtime:
        #   "a and b"      (a=class X, b classless) -> bucketable under X
        #   "a or b"       (b classless or other class) -> catch-all
        #   "not a" / any negation that can match other classes -> catch-all
        # The previous first-selection-wins heuristic mis-bucketed a
        # multi-class OR rule under its first class, silently skipping events
        # of the other class -- a missed detection, found in review.
        # Catch-all (self.class_uid None) is always CORRECT, just unfiltered.
        self.class_uid = self._bucketable_class_uid()
        # Gap-hunt follow-up (2026-08-23): _eval_condition's warn-once only
        # fires when the rule is actually evaluated. A rule bucketed under a
        # class_uid that never produces events (or a rule whose condition has
        # unconsumed tokens that still "parses" without raising) would never
        # trigger _eval_condition at all, so the silent fail-closed went
        # undetected. Dry-run the parse here (at load time) so the warning
        # fires regardless of whether any event of the right class ever arrives.
        try:
            value, end = _parse_or(
                self._condition_tokens, 0,
                {name: True for name in self._compiled_selections})
            if end != len(self._condition_tokens):
                raise ValueError(
                    f"{end} unconsumed token(s) after parsing condition")
        except (ValueError, IndexError, RecursionError) as exc:
            if not self._condition_error_warned:
                self._condition_error_warned = True  # suppress duplicate runtime warn
                _log.warn(
                    f"rule {self.id}: condition has a load-time parse problem "
                    f"({type(exc).__name__}: {exc}); it will fail closed to "
                    f"no-match on every event until this rule is fixed and "
                    f"reloaded -- it will show as 'active' via /rules but "
                    f"never fire"
                )
        siem = raw.get("siem", {})
        self.sector = siem.get("sector", "common")
        self.score_weight = int(siem.get("score_weight", 0))
        # COMPANION LINK (2026-10-01). A companion restates its sibling's behaviour
        # on a different key (e.g. brute force keyed on the account instead of the
        # address) so a split attack cannot slip under the sibling's threshold.
        # Tenant disablement is by rule id, so disabling the sibling must also
        # disable its companions -- otherwise "brute-force detection off for this
        # tenant" silently keeps alerting through the companion. None for every
        # ordinary rule.
        _co = siem.get("companion_of")
        self.companion_of = _co if isinstance(_co, str) and _co else None
        # DEFAULT-OFF RULES (2026-10-02). `siem.default_enabled: false` ships a rule
        # that is NOT evaluated for a tenant until that tenant opts in
        # (contracts/tenants/<tenant>.yml `enabled_rules`, or Detector
        # opt_in_rules / FENGARDE_OPT_IN_RULES for every tenant). The gate lives in
        # Detector.process(), not here: load_rules()/evaluate() still see the rule,
        # so tooling that evaluates a rule directly is unaffected. Absent -> True.
        # Only a literal False switches a rule off (`is not False`, the llm_gate
        # convention): a typo'd "false" string keeps the rule ON -- tools/
        # validate_rules.py rejects a non-bool at the gate -- but we also say so.
        _de = siem.get("default_enabled", True)
        if not isinstance(_de, bool):
            _log.warn(f"rule {self.id}: siem.default_enabled must be a bool, got {_de!r}; "
                      f"treating the rule as default-ENABLED")
        self.default_enabled = _de is not False
        # Effective opt-in requirement. Starts as the rule's own flag; the Detector
        # widens it after loading (a companion of a default-off sibling is
        # default-off too -- see Detector._load / tenants.py). True = this rule runs
        # only for a tenant (or Detector) that opted in.
        self.opt_in_required = not self.default_enabled
        # Design-B (2026-07-29 audit): `severity_floor` (scoring.yaml) floors
        # a high/critical rule's score to 70/80, which is always >= llm_min
        # (60) -- so today EVERY high/critical rule always pays for an LLM
        # triage call the moment it fires, and tuning score_weight down does
        # nothing (the floor overrides it). Several shipped high-level rules
        # document themselves as noisy pre-tuning (agent_credential_file_
        # access.yml, ot_config_change.yml, bank_mass_card_read.yml,
        # common_after_hours_admin.yml) with no way to say "keep the
        # analyst-facing severity, but don't burn an LLM call until this is
        # tuned". `llm_gate: false` is that lever: it excludes ONLY this
        # rule's severity floor from the FUNNEL ROUTING decision (Scorer.
        # routing_score) -- the analyst-facing `score` (Scorer.score, still
        # floor-inclusive) and `level` are completely unaffected, so nothing
        # about how the alert LOOKS changes, only whether it queues for LLM
        # triage. Defaults to True (gate stays on): an unmodified rule's
        # routing is byte-for-byte unchanged by this feature existing --
        # opting out is a per-rule decision an operator must make explicitly,
        # never a silent global behavior change. `is not False` (rather than
        # `bool(...)`) so a typo'd non-bool value (e.g. a quoted "false"
        # string) fails closed to the safe side (gate stays ON, more triage
        # rather than less) instead of `bool("false") == True` silently
        # doing the wrong thing.
        self.llm_gate = siem.get("llm_gate", True) is not False
        # Phase 5 review-fix (2026-09-04): same lever as llm_gate, for
        # exposure-aware scoring (Scorer._apply_exposure). A rule can be
        # deliberately scored `low` to stay out of the classifier/LLM funnel
        # for an authorized/ticketed condition (e.g.
        # ot_modbus_unauthorized_write_ticketed.yml) -- exposure's point-add
        # (contracts/scoring.yaml's asset_criticality tiers) must not be
        # allowed to silently push that rule's FUNNEL ROUTING decision back
        # over classifier_min just because the asset happens to be
        # high/critical-tier; the alert still fires and still shows its true
        # exposure-adjusted severity to the analyst (Scorer.score is
        # unaffected), only the funnel action is gated. Defaults to True
        # (exposure applies), same opt-in-to-exemption posture as llm_gate.
        self.exposure_gate = siem.get("exposure_gate", True) is not False
        self.window_seconds = siem.get("window_seconds")
        self.threshold = siem.get("threshold")
        # FIX 2(b) poison-pill guard (2026-08-06): validate the stateful
        # window/threshold TYPES at construction, so a poisoned rule like
        # `window_seconds: "60"` raises a clear ValueError HERE (bad
        # contributor rule spotted at load time) instead of a TypeError inside
        # event evaluation -- `"60" * 1000` or `count >= "10"` would otherwise
        # escape the condition-phase try/except and poison-pill the consumer.
        # Bool is rejected too: it is an int subtype whose arithmetic would be
        # silently nonsense (True * 1000 == 1000).
        for _f in ("window_seconds", "threshold"):
            _v = siem.get(_f)
            if _v is not None and (isinstance(_v, bool)
                                   or not isinstance(_v, (int, float))):
                raise ValueError(
                    f"rule {raw.get('id')}: siem.{_f} must be numeric, "
                    f"got {type(_v).__name__}")
        self.group_by = siem.get("group_by", "src_endpoint.ip")
        self._group_by_parts = tuple(self.group_by.split("."))
        # Optional: count DISTINCT values of this OCSF field per group instead of a
        # raw event count (port scan -> distinct dst ports; lateral movement ->
        # distinct dst hosts). None => plain count (brute-force, mass-delete).
        self.distinct_field = siem.get("distinct_field")
        self._distinct_field_parts = (
            tuple(self.distinct_field.split(".")) if self.distinct_field else None
        )
        # v0.5 A3: optional periodicity/beaconing check on top of the plain
        # count -- {"max_cv": <float>}. Mutually meaningful only alongside
        # window_seconds/threshold; validate_rules.py enforces the shape and
        # that it isn't combined with distinct_field (the two window
        # semantics don't compose). See window.py's design note.
        self.periodicity = siem.get("periodicity")
        self.stateful = self.window_seconds is not None and self.threshold is not None
        # Sliding-window counter (T6). Defaults to an in-process deque (correct for a
        # single replica / tests). main() swaps in a RedisWindowCounter when running
        # on Redis so the count is global across replicas. See window.py.
        self._counter = DequeWindowCounter()

    def _bucketable_class_uid(self):
        """Return the class_uid this rule can safely be bucketed under, or None
        for the catch-all. See the B1 comment in __init__ for the criterion."""
        candidates: list = []
        for sel in self.selections.values():
            if isinstance(sel, dict):
                val = sel.get("class_uid")
                if isinstance(val, (int, str)) and not isinstance(val, bool):
                    if val not in candidates:
                        candidates.append(val)
        if not candidates:
            return None
        expr = self.condition.strip() or " and ".join(self.selections)
        tokens = re.findall(r"\(|\)|\band\b|\bor\b|\bnot\b|[\w.]+", expr)
        for cand in candidates:
            # Two probes bound satisfiability without `cand`'s own selections:
            # every OTHER selection forced True, and every OTHER selection
            # forced False. Forcing True alone (the original probe) is
            # unsound for a negated classless selection -- `not other_sel` is
            # naturally True at runtime for the common case of a legitimately
            # different-class event that simply doesn't match other_sel's
            # fields, which the True-only probe never tries. That let a rule
            # like `class_x_sel or not other_sel` get bucketed under
            # class_x_sel's class_uid and silently skipped for every other
            # class it can genuinely still match. (Names the condition
            # references but doesn't define stay absent -> the parser
            # resolves them to False in either probe, same as at runtime.)
            satisfiable_without = False
            for force_others in (True, False):
                probe = {}
                for name, sel in self.selections.items():
                    val = sel.get("class_uid") if isinstance(sel, dict) else None
                    is_cand = (val == cand and isinstance(val, (int, str))
                               and not isinstance(val, bool))
                    probe[name] = False if is_cand else force_others
                try:
                    value, end = _parse_or(tokens, 0, probe)
                    if end == len(tokens) and bool(value):
                        satisfiable_without = True
                        break
                except (ValueError, IndexError, RecursionError):
                    satisfiable_without = True  # can't prove safety -> catch-all
                    break
            if not satisfiable_without:
                return cand
        return None

    def set_counter(self, counter) -> None:
        """Swap the window backend (e.g. RedisWindowCounter for multi-replica)."""
        self._counter = counter

    @staticmethod
    def _namespaced_group(tenant: str, group: str) -> str:
        """``tenant:len(group):group`` -- the shared prefix for both the
        window-counter key and the stateful alert_id (security-medium #1,
        2026-07-29 audit).

        `group` comes straight from `group_by` (e.g. `actor.user.name`) and is
        attacker-controlled with no length cap or character filtering -- a raw
        `f"{tenant}:{group}"` join lets a crafted `group` containing ':'
        produce the SAME joined string as a different (tenant, group) pair,
        letting an attacker deliberately collide their alert_id/window-key
        with someone else's and overwrite it (idempotent-upsert storage keys
        on this exact id). Length-prefixing `group` makes the join unambiguous
        regardless of what characters `group` contains: the digits before the
        first ':' are never part of `group` itself, so they always disclose
        exactly how many of the following characters belong to `group` --
        two different `group` values can never encode to the same string.
        `tenant` and `self.id` don't need this treatment: tenant is
        deployment-stamped, not per-event, and rule id is fixed.
        """
        return f"{tenant}:{len(group)}:{group}"

    #: The longest group value a stateful alert_id embeds as is (characters).
    _MAX_ID_GROUP = 128

    @classmethod
    def _id_group(cls, tenant: str, group: str) -> str:
        """The group part of a stateful alert_id: ``_namespaced_group`` for a
        group of at most ``_MAX_ID_GROUP`` characters (byte-identical to the
        ids before, so redelivery stays idempotent), else
        ``tenant:#len:sha256hex`` (review of #340, M1).

        `group` is attacker-controlled log content with no length cap, and the
        alert_id is the document id WS-10 seals: an id too long to seal would
        leave the alert unsealed. The hashed form keeps the id short and keeps
        the alert distinct per value. It cannot equal a plain one: after
        ``tenant:`` a plain id has digits, a hashed one has ``#``. Window keys
        (`_namespaced_group`) are unchanged; only the stored id is shortened.
        """
        if len(group) <= cls._MAX_ID_GROUP:
            return cls._namespaced_group(tenant, group)
        digest = hashlib.sha256(group.encode("utf-8", "surrogatepass")).hexdigest()
        return f"{tenant}:#{len(group)}:{digest}"

    def _group_of(self, event: dict) -> str | None:
        """The window group for ``event``: ``str(group_by value)``, None if absent.

        F2 (owner decision 2026-10-14, ADR-009 as ratified): an ACCOUNT group key
        is canonicalised with ``strip().casefold()``, the same canonical actor
        WS-8 uses. A raw key let one Windows account respelled "Admin" /
        "admin " (the same principal to the source) split one burst into two
        windows that each stay under threshold. DOMAIN\\ / UPN forms collapse ONLY
        through the operator's explicit per-tenant alias map
        (configure_identity_aliases, contracts/identity_aliases.yaml); without a
        map they stay distinct (never guess two names are one person). Every alert_key of an account-grouped rule changes once."""
        value = _get_path_parts(event, self._group_by_parts)
        if value is None:
            return None
        if self.group_by in _ACCOUNT_GROUP_FIELDS and isinstance(value, str):
            return _canonical_account(_event_tenant(event), value)
        return str(value)

    def _selection_matches(self, compiled_sel: list, event: dict) -> bool:
        for parts, expected in compiled_sel:
            actual = _get_path_parts(event, parts)
            if isinstance(expected, dict):
                if not self._operator_matches(expected, actual):
                    return False
                continue
            if actual != expected:
                return False
        return True

    def _operator_matches(self, expected: dict, actual) -> bool:
        """A3: evaluate an operator-shaped selection value, e.g. {gt: 60} or
        {not_in: "corp_ranges"}. Unknown/malformed operator dicts fail closed
        (return False), never raise -- this runs on untrusted contributor rules.
        """
        if not expected:
            return False
        for op, arg in expected.items():
            if op in _NUMERIC_OPS:
                if not _numeric_compare(op, actual, arg):
                    return False
            elif op == "not_in":
                if not isinstance(arg, str):
                    return False  # malformed allowlist reference -> fail closed
                allowlist = load_allowlist(self._allowlists_dir or _default_allowlists_dir(), arg)
                # FAIL-OPEN on a broken allowlist (2026-08-06, matches the
                # project's established intent in test_v03_rule_grammar /
                # test_v04_rule_tuning / test_v05_agent_rules -- see M2).
                # `not_in` is a SUPPRESSION allowlist ("fire when the field is
                # NOT in this known-good list"). If the list cannot be loaded,
                # over-alerting (keep firing = noise) is strictly safer than
                # silently disabling the rule (detection blackout). This is
                # deliberate and tested; do not flip to fail-closed.
                if allowlist.matches(actual):
                    return False  # value IS in the allowlist -> suppressed -> no match
            elif op == "outside_hours":
                if not _time_outside_hours(arg, actual):
                    return False
            elif op == "in":
                # list membership: actual must equal one of the listed scalars.
                if not isinstance(arg, list) or not _in_list(actual, arg):
                    return False
            elif op == "contains":
                # bounded substring match (attacker-safe: plain str.__contains__,
                # no regex, arg length capped). Both operands must be strings.
                if not _contains(actual, arg):
                    return False
            elif op == "glob":
                # M7 2026-08-05: Sigma-style */?/[seq] wildcard via fnmatch, NOT
                # regex (see _glob_match's docstring for why this doesn't reopen
                # ADR-005's no-regex/ReDoS-safety constraint).
                if not _glob_match(actual, arg):
                    return False
            elif op == "exists":
                # Presence predicate: {exists: true} matches when the field is
                # populated (not None); {exists: false} matches when it's
                # missing/None. Lets a rule discriminate on an out-of-band
                # context field a parser only sometimes sets (e.g.
                # unmapped.ot.change_ticket_id) without hard-coding every
                # possible value via equality. arg must be a real bool (not a
                # truthy int/string) -> fail closed on a typo'd non-bool value.
                if not isinstance(arg, bool):
                    return False
                if (actual is not None) != arg:
                    return False
            else:
                return False  # unknown operator -> fail closed
        return True

    def _eval_condition(self, event: dict) -> bool:
        fn = self._condition_fn
        if fn is not None:
            # Compiled condition: short-circuits and matches selections lazily
            # (see _compile_condition). It compiled, so it cannot hit the
            # parse errors handled below. A selection's own exception
            # propagates exactly as when every selection was matched up
            # front, outside any handler. RecursionError (a deep condition
            # evaluated from a deeper stack than it was compiled on) fails
            # closed with the same warn-once as a parse error.
            try:
                return bool(fn(_LazySelections(self, event)))
            except RecursionError as exc:
                self._warn_condition_error(exc)
                return False
        # Parser path: only a condition that failed to compile gets here, and
        # it fails closed below with the same warn-once as before.
        matched = {name: self._selection_matches(compiled, event)
                   for name, compiled in self._compiled_selections.items()}
        tokens = self._condition_tokens
        # T4: explicit recursive-descent boolean evaluator over the tokens.
        # No eval(): rule files are contributor-supplied (open source), so executing
        # them as Python — even with __builtins__ stripped — is an RCE surface.
        # RecursionError is caught too: a rule with deeply nested parens would
        # otherwise blow the stack and escape as an uncaught error, poison-pilling
        # the consumer (message unacked -> redelivered forever). A malformed
        # condition must fail closed to "no match", never crash the worker.
        try:
            value, end = _parse_or(tokens, 0, matched)
            if end != len(tokens):
                # Trailing garbage tokens (e.g. "a b", no connective) parsed
                # without raising, but never consumed the full condition --
                # same silent-forever-no-match shape as the except below.
                raise ValueError(f"condition left {len(tokens) - end} "
                                 f"unconsumed token(s) after parsing")
            return bool(value)
        except (ValueError, IndexError, RecursionError) as exc:
            self._warn_condition_error(exc)
            return False

    def _warn_condition_error(self, exc: BaseException) -> None:
        if not self._condition_error_warned:
            self._condition_error_warned = True
            _log.warn(
                f"rule {self.id}: condition failed to parse/evaluate "
                f"({type(exc).__name__}: {exc}); failing closed to "
                f"no-match on every event until this rule is fixed and "
                f"reloaded -- it will show as 'active' via /rules but "
                f"never fire"
            )

    def alert_key(self, event: dict) -> str:
        """Deterministic alert identity (T7).

        Redelivery / duplicate processing of the same triggering event must yield the
        SAME alert id, never a fresh uuid4 — otherwise at-least-once delivery produces
        undeduplicatable duplicate alerts. Keyed by (rule, group, window-bucket) for
        stateful rules, (rule, ingest_id) otherwise.

        This is a PURE function of the event on purpose: a stateful "open incident"
        anchor would key the id on processing order, so a redelivery arriving after a
        later event could get a different id — the exact undeduplicatable-duplicate
        failure this key exists to prevent. We keep determinism and accept two known
        edge behaviors of the fixed epoch bucket instead:
          * two distinct bursts from one group that fall in the same `window`-aligned
            bucket share an id (deduped as one incident — acceptable for a burst rule);
          * a single burst straddling a bucket boundary yields two ids (a duplicate
            alert for one incident).
        Both are minor and self-healing; neither can drop or fabricate a *detection*.
        """
        if self.stateful:
            # evaluate() gates on group_by being present, so a fired stateful
            # alert always has a real group here -- str() of None can only
            # appear if alert_key is called for an event evaluate() rejected.
            group = str(self._group_of(event))
            window_ms = int(self.window_seconds) * 1000
            # The bucket follows the SAME clock that drove the window (F4 clamp): a forged record
            # time must not mint a different alert id, and a byte-identical redelivery of a forged
            # burst (which can fire on an earlier event the second time) must land on the same id.
            # Live-proof finding 2026-10-22: with the raw record time, redelivery duplicated the doc.
            now = int(_window_time_of(event, bool(self.periodicity), window_ms, stamp=False) or 0)
            bucket = now // window_ms if window_ms else now
            # F1 follow-up (adversarial review of 6e3fbe4): the window COUNTER
            # key was namespaced by tenant in evaluate() above, but this id --
            # the actual alert_id stored in OpenSearch/MemoryStore and returned
            # to callers -- was not. Two tenants sharing a group_by value whose
            # bursts land in the same window bucket produced the SAME alert_id;
            # WS-3's find_alert()/find_report() search alerts-* indices by id
            # and return the first match, so one tenant's alert could shadow
            # (become unreachable behind) the other's under find_alert-by-id --
            # the same cross-tenant pooling class F1 fixed for the counter,
            # left open here. Tenant-scoped storage (F3's separate
            # alerts-{tenant}-* indices) does NOT save us: the collision is on
            # the id used to look a doc up, not on where it's physically stored.
            tenant = _event_tenant(event)
            return f"{self.id}:{self._id_group(tenant, group)}:{bucket}"
        # Non-stateful: prefer ingest_id (one alert per source event). When absent,
        # fall back to a content hash rather than a shared "noingest" constant --
        # otherwise every ingest_id-less event of this rule collapses onto ONE alert
        # id and all but the first are silently deduped away downstream.
        #
        # P1-1 (2026-07-21 audit): this branch was missing the tenant namespacing
        # the stateful branch above already has (the F1 follow-up). Two tenants
        # whose ingest-less events hash to the same content fingerprint -- or,
        # simpler, two tenants who happen to reuse the same ingest_id value --
        # got the IDENTICAL alert_id; storage/opensearch.py's _search_alert()
        # queries alerts-* by _id and returns the first match, so one tenant's
        # alert could shadow (become unreachable behind) the other's. Same
        # class of bug F1 fixed for the counter and its own follow-up fixed for
        # the stateful id; this was the one spot it was missed. Always include
        # tenant, matching the stateful branch's unconditional format (no
        # special-casing "default" -- consistency matters more than a few
        # bytes for the common single-tenant case).
        tenant = _event_tenant(event)
        ingest = (event.get("siem") or {}).get("ingest_id")
        if not ingest:
            ingest = "sha:" + _event_fingerprint(event)
        return f"{self.id}:{tenant}:{ingest}"

    _MAX_CONTRIBUTING_IDS = 50

    def contributing_event_ids(self, event: dict) -> list:
        """Design-A (2026-07-29 audit): best-effort list of ingest_ids behind
        this alert, for the analyst/audit trail. Before this, a stateful
        alert's `event_ids` was always a single-element list -- just the one
        event that happened to cross the threshold -- even though the alert's
        own rule_title claims N events occurred (a `common_bruteforce` alert
        cites "10 failed logins" but referenced only 1 of the 10). That gap
        compounds with alert retention (365d) outliving common-sector event
        retention (30d): after 30 days the alert can no longer be
        substantiated even for the one id it does keep.

        Best-effort, not exhaustive: this reads whatever the window counter
        currently remembers (bounded by member-dedup + the window itself), so
        it can under-report if the caller checks long after the window aged
        entries out, but it can never fabricate an id that wasn't a real hit.
        Capped at _MAX_CONTRIBUTING_IDS so one very-high-threshold rule can't
        bloat every alert document.

        Returns the plain, clean list of ids only. Callers who need to know
        whether the cap actually bit should use
        :meth:`contributing_event_ids_with_omitted` -- review finding
        (2026-08-27): an earlier version of this method stamped an in-band
        `"<truncated: N omitted>"` STRING into the returned list itself, so
        any caller treating `event_ids` as "a list of ids" (a wire/UI
        consumer, a join against raw events) would treat that sentinel as a
        real id. This method is kept id-list-only; the count is a sibling.
        """
        ids, _omitted = self.contributing_event_ids_with_omitted(event)
        return ids

    def contributing_event_ids_with_omitted(self, event: dict) -> tuple[list, int]:
        """Same as :meth:`contributing_event_ids`, but returns
        ``(ids, omitted_count)`` -- ``omitted_count`` is 0 unless the
        ``_MAX_CONTRIBUTING_IDS`` cap actually bit, in which case it is the
        number of ids that were dropped (not embedded into ``ids`` itself)."""
        own_id = (event.get("siem") or {}).get("ingest_id")
        if not self.stateful:
            return ([own_id] if own_id else []), 0
        # Same tenant normalisation as evaluate(): reading the raw siem.tenant here
        # looked up a different window key for an invalid tenant, so the alert
        # cited only its own id.
        tenant = _event_tenant(event)
        group_value = self._group_of(event)
        if group_value is None:
            return ([own_id] if own_id else []), 0
        window_key = f"{self.id}:{self._namespaced_group(tenant, group_value)}"
        keyed_capped = getattr(self._counter, "keyed_members_capped", None)
        if self.distinct_field and keyed_capped is not None:
            # Roadmap S11: one real event per distinct value (its newest), oldest value
            # first; `omitted` counts the distinct values past the cap. Repeats of an
            # already-cited value are not stored, so they are neither cited nor counted.
            ids, omitted = keyed_capped(evidence_window_key(window_key), self._MAX_CONTRIBUTING_IDS)
            ids = [str(i) for i in ids]
            if not ids and own_id:
                ids = [own_id]
            return ids, omitted
        capped = getattr(self._counter, "members_capped", None)
        if capped is not None:
            # O(cap) read (the full window can hold thousands of entries);
            # `omitted` is the same number the slice below would compute.
            # A distinct-count rule on a counter without keyed windows reads its
            # sibling count window of ingest ids, never the distinct values (S11).
            key = evidence_window_key(window_key) if self.distinct_field else window_key
            ids, omitted = capped(key, self._MAX_CONTRIBUTING_IDS, distinct=False)
            ids = [str(i) for i in ids]
            if not ids and own_id:
                ids = [own_id]
            return ids, omitted
        if self.distinct_field:
            # Roadmap S11 (2026-12-02): the distinct window stores the distinct
            # VALUES (e.g. dst ports), which this used to return as event_ids --
            # a port-scan alert cited "20", "27", ... and no event could be
            # joined to it (evidence package provenance: 20 unresolved ids).
            # The ingest ids now live in a sibling count window.
            ids = self._counter.members(evidence_window_key(window_key))
        else:
            ids = self._counter.members(window_key)
        ids = [str(i) for i in ids]
        # R4-29 (2026-08-27): the old `[: _MAX_CONTRIBUTING_IDS]` slice silently
        # dropped every id past the cap, so an analyst looking at an N-event
        # stateful alert could not tell whether the list was truncated or truly
        # only held those ids (the alert's own rule_title claims N events occurred
        # -- silent loss is exactly the gap Design-A was written to close). Cap
        # explicitly and report how many were omitted as a SEPARATE value
        # (review finding, 2026-08-27: not embedded into the ids list itself --
        # see contributing_event_ids's docstring for why). Un-truncated lists
        # are byte-identical to the pre-fix behavior.
        omitted = max(0, len(ids) - self._MAX_CONTRIBUTING_IDS)
        if omitted:
            ids = ids[: self._MAX_CONTRIBUTING_IDS]
        if not ids and own_id:
            ids = [own_id]
        return ids, omitted

    def window_evidence(self, event: dict):
        """``(kind, frozenset)`` this rule's alert for ``event`` would cite, read
        from the window counter WITHOUT the contributing-id cap; None when the
        rule cannot name its evidence.

        Used by Detector.process to decide whether a companion's alert adds
        anything its sibling's alert does not already carry. kind is "event"
        (stateless: the event itself), "events" (count window: its ingest ids)
        or "values:<distinct_field>" (distinct-count window: it stores the
        distinct VALUES -- ports, host names -- not the events)."""
        own = (event.get("siem") or {}).get("ingest_id")
        if not self.stateful:
            return ("event", frozenset([str(own)])) if own else None
        group_value = self._group_of(event)
        if group_value is None:
            return None
        window_key = f"{self.id}:{self._namespaced_group(_event_tenant(event), group_value)}"
        if self.distinct_field:
            vals = frozenset(str(v) for v in self._counter.distinct_members(window_key))
            return (f"values:{self.distinct_field}", vals) if vals else None
        ids = frozenset(str(i) for i in self._counter.members(window_key))
        # events without an ingest_id are not listed by members(): an empty set
        # names nothing, it does not prove "nothing new"
        return ("events", ids) if ids else None

    def evaluate(self, event: dict) -> bool:
        """Return True if this rule fires for the event (incl. stateful threshold)."""
        if not self._eval_condition(event):
            return False
        if not self.stateful:
            return True
        # FIX 2(a) poison-pill guard (2026-08-06): the stateful evaluation runs
        # window arithmetic (`window_seconds * 1000`, `count >= threshold`) that
        # is out of reach of the condition-phase try/except in _eval_condition.
        # A poisoned rule that slipped past load-time validation (Part B here +
        # validate_rules wiring in load_rules) must fail CLOSED to no-match,
        # never escape as an uncaught TypeError/ValueError that crashes the
        # consumer (message unacked -> redelivered forever).
        try:
            return self._evaluate_stateful(event)
        except (TypeError, ValueError):
            return False

    def begin_evaluate(self, event: dict):
        """First half of :meth:`evaluate` for the batched window path. Returns a
        final ``bool`` (stateless rule, condition false, or a stateful rule that
        fails closed) or a ``_WindowPlan`` whose single counter call the caller
        runs (possibly pipelined with other rules' plans) and hands to
        :meth:`finish_evaluate`. Same TypeError/ValueError fail-closed guard as
        :meth:`evaluate`."""
        if not self._eval_condition(event):
            return False
        if not self.stateful:
            return True
        try:
            plan = self._plan_stateful(event)
        except (TypeError, ValueError):
            return False
        return plan if plan is not None else False

    def finish_evaluate(self, plan, count) -> bool:
        try:
            return self._finish_stateful(plan, count)
        except (TypeError, ValueError):
            return False

    def _plan_stateful(self, event: dict):
        """Everything :meth:`_evaluate_stateful` does BEFORE its one counter call.
        Returns None (fail closed -> False) or a ``_WindowPlan``."""
        group_value = self._group_of(event)
        if group_value is None:
            # An event without the group_by field cannot be attributed to any
            # group. Counting it anyway would pool ALL such events under one
            # shared "None" bucket -- two unrelated agent sessions missing
            # session_id would sum toward one burst threshold, fabricating a
            # correlation. Fail closed: no group, no count. (Same convention
            # as every other malformed-input path in this evaluator.)
            return None
        group = group_value
        raw_time = _window_time_of(event, bool(self.periodicity), self.window_seconds * 1000)
        now = _valid_window_time(raw_time)
        if now is None:
            # Non-numeric/NaN/inf time would crash the counter arithmetic
            # (now_ms - window_ms) and poison-pill the consumer; a far-future
            # time would corrupt the window (see _MAX_CLOCK_SKEW_MS). Fail closed
            # -- same discipline as the time-of-day predicate (_time_outside_hours).
            raw = raw_time
            if (isinstance(raw, (int, float)) and not isinstance(raw, bool)
                    and math.isfinite(raw)
                    and int(raw) > int(time.time() * 1000) + _MAX_CLOCK_SKEW_MS):
                # FIX L1 (2026-08-06): a future-dated event is dropped here by
                # the anti-window-poisoning guard -- surface it at WARN so these
                # silent fail-closed drops (source clock-skew / spoofed timestamps)
                # are visible to operators instead of vanishing without a trace.
                _log.warn(
                    f"rule {self.id}: dropping future-dated event (time={raw}); "
                    f"beyond {_MAX_CLOCK_SKEW_MS}ms clock-skew guard, not driving "
                    f"stateful window"
                )
            return None
        # WINDOW-POISONING GUARD (2026-10-01). The eviction horizon is
        # ``now - window``, so an event stamped ``wall + 299 s`` -- inside the
        # 5-minute skew allowance above -- moved the horizon to ``wall + 239 s``
        # and evicted every real hit in the window; one such event per N-1
        # probes kept a port scan / distinct-count rule below threshold
        # forever (reproduced in test_window_poisoning.py). A "future" event
        # inside the allowance is therefore treated as happening NOW: the
        # window is driven by ``min(event_time, wall_clock)``. Past timestamps
        # (historical replay, fixed-epoch test fixtures) are unaffected.
        #
        # NOT for a periodicity rule (external review 2026-10-14): its verdict is
        # the regularity of the event TIMES themselves, and clamping a source
        # whose clock runs a little ahead replaced those times with processing
        # times -- a consumer catching up a short backlog stacked a 60 s beacon
        # into one millisecond and the CV check could never pass. The poisoning
        # above needs a forged event in the victim's group; for a beacon the group
        # is the beaconing host, which the attacker already controls (and can
        # simply jitter), so the clamp protected nothing there.
        if not self.periodicity:
            now = min(now, int(time.time() * 1000))
        member = (event.get("siem") or {}).get("ingest_id") or str(now)
        # Namespace the window by rule id AND tenant so two rules (or two
        # tenants) grouping on the same field don't share a counter. Without
        # the tenant component, two tenants whose events share a group_by
        # value (e.g. overlapping RFC1918 source IPs -- the normal case for
        # an MSP) would pool their event counts into one window, letting one
        # tenant's traffic push another tenant's rule over threshold. This is
        # a real isolation gap the M4.1 gate test didn't catch because it
        # used distinct source IPs per tenant. The counter returns the
        # in-window count after add.
        tenant = _event_tenant(event)
        window_key = f"{self.id}:{self._namespaced_group(tenant, group)}"
        window_ms = self.window_seconds * 1000
        if self.distinct_field:
            assert self._distinct_field_parts is not None
            value = _get_path_parts(event, self._distinct_field_parts)
            if value is None:
                # A non-value must not count as a distinct value. The two
                # backends previously DISAGREED here: MemoryStore counted None
                # as one distinct value, RedisWindowCounter turned every
                # None-valued event into a FRESH member (str(now_ms)) -- so N
                # unenriched events alone could satisfy any distinct threshold
                # (e.g. impossible-travel firing on 2 logins with no geo
                # enrichment). Fail closed on both.
                return None
            return _WindowPlan("distinct", window_key, now, window_ms, value, member,
                               evidence_member=(event.get("siem") or {}).get("ingest_id") or None)
        if self.periodicity:
            return _WindowPlan("periodic", window_key, now, window_ms, None, member)
        return _WindowPlan("hit", window_key, now, window_ms, None, member)

    def _finish_unbatched(self, plan) -> bool:
        """Run one plan's counter call on its own, with evaluate()'s guard."""
        try:
            return self._finish_stateful(plan, self._run_plan(plan))
        except (TypeError, ValueError):
            return False

    def _run_plan(self, plan):
        """The one counter call a plan stands for, issued on its own."""
        if plan.kind == "distinct":
            count = self._counter.hit_distinct(plan.key, plan.now, plan.window_ms,
                                               plan.value, plan.member)
            self.record_distinct_evidence(plan)
            return count
        if plan.kind == "periodic":
            return self._counter.hit_periodic(plan.key, plan.now, plan.window_ms, plan.member)
        return self._counter.hit(plan.key, plan.now, plan.window_ms, plan.member)

    def record_distinct_evidence(self, plan) -> None:
        """Distinct-count rules: remember the event's real ingest id in the sibling
        evidence window (same window length), keyed by the counted value, so the alert
        cites one real event per distinct value, never the values themselves.
        An event without an ingest id records nothing (never a fabricated id).
        ``record_keyed`` keeps one id per value (bounded like the distinct window) and
        does not move the in-process counter's idle-key sweep; a counter without it
        (a minimal test double) falls back to a plain count window."""
        if plan.kind == "distinct" and plan.evidence_member:
            keyed = getattr(self._counter, "record_keyed", None)
            if keyed is not None:
                keyed(evidence_window_key(plan.key), plan.now, plan.window_ms, plan.value, plan.evidence_member)
            else:
                self._counter.hit(evidence_window_key(plan.key), plan.now, plan.window_ms, plan.evidence_member)

    def _finish_stateful(self, plan, result) -> bool:
        if plan.kind == "periodic":
            count, cv = result
            if cv is None:
                # Fewer than 3 events in-window yet -- not enough data to judge
                # regularity. Fail closed: never treat "can't tell" as "is
                # periodic" (that would fabricate a beacon signal from noise).
                return False
            return count >= self.threshold and cv <= self.periodicity.get("max_cv", 1.0)
        return result >= self.threshold

    def _evaluate_stateful(self, event: dict) -> bool:
        """Stateful threshold path. Caller wraps this in a TypeError/ValueError
        guard (FIX 2(a)); f(n) must never let window arithmetic raise."""
        plan = self._plan_stateful(event)
        if plan is None:
            return False
        return self._finish_stateful(plan, self._run_plan(plan))


# --- T4 boolean expression evaluator (replaces eval) -------------------------
# Grammar:  or_expr := and_expr ("or" and_expr)*
#           and_expr := not_expr ("and" not_expr)*
#           not_expr := "not" not_expr | atom
#           atom     := "(" or_expr ")" | <selection-name>
# Each function returns (value, next_index). Unknown selection names are False.

def _parse_or(tokens, i, values):
    val, i = _parse_and(tokens, i, values)
    while i < len(tokens) and tokens[i] == "or":
        rhs, i = _parse_and(tokens, i + 1, values)
        val = val or rhs
    return val, i


def _parse_and(tokens, i, values):
    val, i = _parse_not(tokens, i, values)
    while i < len(tokens) and tokens[i] == "and":
        rhs, i = _parse_not(tokens, i + 1, values)
        val = val and rhs
    return val, i


def _parse_not(tokens, i, values):
    if i < len(tokens) and tokens[i] == "not":
        val, i = _parse_not(tokens, i + 1, values)
        return (not val), i
    return _parse_atom(tokens, i, values)


def _parse_atom(tokens, i, values):
    if i >= len(tokens):
        raise ValueError("unexpected end of condition")
    t = tokens[i]
    if t == "(":
        val, i = _parse_or(tokens, i + 1, values)
        if i >= len(tokens) or tokens[i] != ")":
            raise ValueError("missing closing paren")
        return val, i + 1
    if t in ("and", "or", "not", ")"):
        raise ValueError(f"unexpected token {t!r}")
    return bool(values.get(t, False)), i + 1


# --- compiled conditions (perf, 2026-12-08) ----------------------------------
# The parser above re-walked a rule's condition tokens on EVERY event, after
# matching EVERY selection eagerly. Both grew expensive with the 2026-11-21
# Windows process-launch rules: 8-10 selections and 15-25 tokens each, all
# keyed on class 1002 / activity 1 -- which is also what generic syslog
# normalizes to, i.e. ~60% of the zero-infra realistic mix. Each of the eight
# rules cost 25-60 us per syslog line (benchmark/loadtest.md, perf note).
#
# _compile_condition turns the same token list, by the same grammar, into a
# closure tree ONCE at load time. Evaluating it short-circuits (`a and b`
# never matches b when a is false) and matches each selection lazily, at most
# once per event (_LazySelections). Selections hold no state that affects a
# verdict, so skipping one changes no verdict, only the work. What a skipped
# selection no longer does: raise its own exception, or emit a broken
# allowlist's one-time load log (that now happens when a `not_in` on it is
# first reached). A RecursionError while evaluating a compiled condition fails
# closed with the condition warn-once. A condition that does not compile (any
# error the parser would raise) leaves the rule on the parser path, so its
# warn-once + fail-closed behaviour is unchanged.

def _compile_or(tokens, i):
    fn, i = _compile_and(tokens, i)
    parts = [fn]
    while i < len(tokens) and tokens[i] == "or":
        fn, i = _compile_and(tokens, i + 1)
        parts.append(fn)
    if len(parts) == 1:
        return parts[0], i
    ps = tuple(parts)

    def any_of(values):
        for p in ps:
            if p(values):
                return True
        return False
    return any_of, i


def _compile_and(tokens, i):
    fn, i = _compile_not(tokens, i)
    parts = [fn]
    while i < len(tokens) and tokens[i] == "and":
        fn, i = _compile_not(tokens, i + 1)
        parts.append(fn)
    if len(parts) == 1:
        return parts[0], i
    ps = tuple(parts)

    def all_of(values):
        for p in ps:
            if not p(values):
                return False
        return True
    return all_of, i


def _compile_not(tokens, i):
    if i < len(tokens) and tokens[i] == "not":
        fn, i = _compile_not(tokens, i + 1)
        return (lambda values: not fn(values)), i
    return _compile_atom(tokens, i)


def _compile_atom(tokens, i):
    if i >= len(tokens):
        raise ValueError("unexpected end of condition")
    t = tokens[i]
    if t == "(":
        fn, i = _compile_or(tokens, i + 1)
        if i >= len(tokens) or tokens[i] != ")":
            raise ValueError("missing closing paren")
        return fn, i + 1
    if t in ("and", "or", "not", ")"):
        raise ValueError(f"unexpected token {t!r}")
    return (lambda values: bool(values.get(t, False))), i + 1


def _compile_condition(tokens):
    """Closure ``values -> bool`` equal to ``_parse_or(tokens, 0, values)[0]``
    for every ``values``, or None when the parser would raise on ``tokens``
    (the caller then keeps the parser path, see the block comment above)."""
    try:
        fn, end = _compile_or(tokens, 0)
    except (ValueError, IndexError, RecursionError):
        return None
    return fn if end == len(tokens) else None


class _LazySelections:
    """Per-event ``name -> bool`` view that matches a selection only when the
    condition asks for it, at most once per event."""

    __slots__ = ("_rule", "_event", "_memo")

    def __init__(self, rule, event):
        self._rule = rule
        self._event = event
        self._memo: dict = {}

    def get(self, name, default=False):
        memo = self._memo
        if name in memo:
            return memo[name]
        compiled = self._rule._compiled_selections.get(name)
        if compiled is None:
            return default
        v = self._rule._selection_matches(compiled, self._event)
        memo[name] = v
        return v


def _find_up(*parts: str) -> "Path | None":
    """First ``<ancestor>/<parts>`` that exists, walking up from this file.

    Gap-hunt R3-31: the old fixed-depth walks (``parent.parent.parent``, ``parents[2]``) are right in the source tree
    (``<repo>/services/ws4-detection/engine.py``) and wrong in the image (``/app/ws4-detection/engine.py``, no
    ``services/`` level), where they resolved to ``/contracts`` and ``/tools``: the allowlist default pointed nowhere
    and the poison-pill validator was silently skipped."""
    for base in Path(__file__).resolve().parents:
        cand = base.joinpath(*parts)
        if cand.exists():
            return cand
    return None


def _default_allowlists_dir() -> Path:
    """contracts/allowlists sibling to contracts/rules, best-effort. If neither
    exists, callers fail closed via load_allowlist's missing-file handling."""
    return _find_up("contracts", "allowlists") or (
        Path(__file__).resolve().parent.parent.parent / "contracts" / "allowlists")


def _validate_loaded_rule(raw: dict, path: Path) -> None:
    """FIX 2(c) poison-pill guard (2026-08-06): run the rule validator
    (tools/validate_rules.validate_rule) on each loaded YAML dict BEFORE
    constructing its ``Rule``, so a poisoned rule (e.g. ``window_seconds:
    "60"``) is rejected at load time with a clear error instead of raising
    inside event evaluation and poison-pilling the consumer. Only the
    poison-pill class (bad window_seconds/threshold types) blocks a load; the
    validator's other strict-gate findings are tolerated by the runtime (see
    the filter below).

    Loaded lazily and by ABSOLUTE FILE PATH on purpose:
      * deferred import -- tools/validate_rules.py imports engine at module
        scope, so a module-level import here would be circular;
      * file-path load -- the repo's ``tools/`` is a namespace package (no
        ``__init__.py``) and can be shadowed on ``sys.path`` by an unrelated
        regular ``tools`` package (e.g. the hermes-agent ``tools`` dir), so
        ``import tools.validate_rules`` is not reliable in every runtime.
        Loading by resolved path works regardless of what else sits on
        ``sys.path``. If the file is genuinely absent, we fall back to
        engine.Rule.__init__'s own type checks, which still guard the actual
        poison-pill case.
    """
    import importlib.util  # noqa: E402  (module-level would bloat hot imports)
    vrf = _find_up("tools", "validate_rules.py")
    if vrf is None:
        return  # tools/ not deployed; Rule.__init__ still guards
    spec = importlib.util.spec_from_file_location("_fengarde_validate_rules", vrf)
    if spec is None or spec.loader is None:
        return  # could not build a spec/loader; Rule.__init__ still guards
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_fengarde_validate_rules"] = mod
    spec.loader.exec_module(mod)
    errors = mod.validate_rule(raw)
    # The rule validator is a strict CONTRIBUTION gate (UUID id, title,
    # level, ... required for the open-source rule flywheel). The runtime,
    # by contrast, is deliberately tolerant: Rule defaults a missing `level`
    # to "medium", and a malformed rule fails CLOSED at evaluate -- it never
    # refuses to load. So applying the full gate here would reject rules that
    # are perfectly valid AT RUNTIME (e.g. a rule missing an optional `level`
    # field). Words the engine does not know are refused by load_rules itself
    # (detection_problems). From this gate, the one error class that MUST stop a load is a poison-pill
    # window -- a non-numeric window_seconds/threshold that would crash the
    # stateful path (guarded anyway by FIX 2(a)/(b), but far better to reject
    # the rule here with a clear file+field message). Surface only that class.
    poison = [e for e in errors
              if "window_seconds" in e or "threshold" in e]
    if poison:
        raise ValueError(f"rule file {path.name} failed validation: "
                         f"{poison[0]}")


def load_rules(rules_dir: Path, allowlists_dir: Path | None = None, *, strict_empty: bool = False) -> list[Rule]:
    """``strict_empty``: raise instead of skipping a zero-byte/truncated rule file (used by hot reload so a bad
    edit keeps the PREVIOUS rule set live; boot keeps the lenient skip + warning). gap-hunt R4 #17."""
    # Load the alias map first (a bad map stops the load) but install it only after the rules loaded too, so a failed
    # reload keeps the previous rules AND the previous map together.
    prepared_aliases = _prepare_aliases()
    rules = []
    empty_files: list = []
    resolved_allowlists = allowlists_dir or (Path(rules_dir).parent / "allowlists")
    # Drop this dir's cached allowlists before the pass. Without this, an
    # allowlist that failed to load once (ok=False, cached) stays cached for
    # the life of the process even after an operator fixes the file on disk
    # and a hot-reload picks up the new rules -- load_allowlist() would keep
    # returning the stale broken-allowlist object forever, so a `not_in`
    # suppression the operator just repaired would silently stay disabled
    # (fail-open noise) instead of resuming suppression.
    invalidate_dir(resolved_allowlists)
    for path in sorted(Path(rules_dir).glob("*.yml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not raw:
            # Gap-hunt (2026-08-26): an empty/zero-byte/truncated rule file
            # parses to None/{} and was silently SKIPPED by the old `if raw:`
            # guard -- the rule set just shrank with no error, and a
            # hot-reload logged SUCCESS with fewer rules live. Warn instead so
            # "rules hot-reloaded, N rules" is cross-checkable against disk.
            _log.warn(
                "rule file parsed to empty/None (zero-byte or truncated?); "
                "ignoring it -- the loaded rule set is smaller than the dir "
                "contains", file=path.name)
            empty_files.append(path.name)
            continue
        _validate_loaded_rule(raw, path)  # FIX 2(c): reject bad rules at load time
        problems = detection_problems(raw)
        if problems:
            who = f"rule {raw.get('id')} ({raw.get('title', 'untitled')})" if isinstance(raw, dict) else "rule"
            raise ValueError(f"rule file {path.name}: {who} refused: {'; '.join(problems)}")
        rules.append(Rule(raw, allowlists_dir=resolved_allowlists))
    if strict_empty and empty_files:
        raise ValueError(f"rule file(s) parsed empty (zero-byte or truncated?): {empty_files}")
    _commit_aliases(prepared_aliases)
    return rules
