"""Strict OCSF 1.10.0 format test in COUNT MODE (S6b, WP1 of docs/design/proposals/2026-12-ocsf-conformance.md).

No event FENGARDE emits today passes strict validation, and the rebuild that fixes them (WP2 to WP5) lands in steps.
Until then this gate pins the number of errors per parser and per problem and fails when one rises. It does NOT show
that events are valid OCSF. The gate is in zero-error mode once every number in the record is gone (WP7).

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Zero infra, offline. Run:

    python tools/test_ocsf_strict.py
    python tools/test_ocsf_strict.py --record                       # after a fix: write the lower numbers
    python tools/test_ocsf_strict.py --record --reason "<why>"      # a number rises on purpose (the corpus grew)
    python tools/test_ocsf_strict.py --guard origin/main            # is every rise since main in the log, with a reason?

  (a) PIN       the vendored schema (contracts/ocsf/1.10.0/) has the sha256 pinned here and holds every class the WP0
                table names, with every object those classes reach. Nothing here downloads;
                tools/ocsf_schema_pin.py --update does.
  (b) CORPUS    S6's corpus (tools/test_ocsf_profile.py): every registered parser emits at least one event. What has no
                event there is not seen at all; the run prints which class/activity pairs of the WP0 table have none.
  (c) COUNTS    no number is above tools/ocsf_strict_counts.json, no parser emits fewer events than recorded, and a
                number that fell is recorded in the same change (as eval/twin/ratchet.py does), because an unrecorded
                gain is room for a later loss that nobody sees.
  (d) NEGATIVE  one fault at a time is planted in a real event and must turn (c) red, naming the parser and problem;
                whole groups of events are moved to a wrong class or activity; the record is deleted and edited by hand.

Each event is checked against the class and activity it should have: those of its row in the frozen WP0 table. A row
is found by source, class and activity: the pair of today, or the proposed one once the row is in MOVED_ROWS. A parser
change that moves events therefore names its rows there. The record holds the number of events per pair, and events
that leave a pair for one their row does not give them are worse, even when their errors fall.

--record and --guard compare with the record on main (at the fork point), not with the file in the working tree, so
deleting or editing the file hides nothing: every number above main's needs an entry in ``raised`` with a reason, and
that log only grows. A machine cannot judge a reason; it only refuses one that is not made of different words.

Problem kinds, ``*`` = not in the proposal's measure_gaps.py, from which this checker
was promoted:

  required_missing      required attribute absent or null, at the top level and in every object present
  unknown_attribute     key the class or object does not define
  profile_undeclared    key of an OCSF profile that the event does not list in metadata.profiles
  profile_unknown     * metadata.profiles names a profile OCSF does not define
  enum_violation        value outside the attribute's enum
  type_mismatch         value does not fit the attribute's type
  value_out_of_range  * number outside its type's range (a port above 65535)
  value_too_long      * string longer than its type allows
  constraint_failed   * none, or more than one, of the attributes of which the schema wants at least / just one
  constraint_null     * the attributes that meet such a rule are all null. The official server accepts that
  class_mismatch        the event is in another class than the WP0 table gives it
  activity_mismatch   * the event has another activity than the WP0 table gives it
  activity_ambiguous  * the table gives the pair to several event kinds, not all with this activity, and the event does
                        not say which it is
  target_ambiguous    * the same for two classes; nothing else is checked then
  pair_not_in_table   * the table gives this source no event with this class and activity
  class_unknown         the class is not in the vendored schema
  type_uid_mismatch     type_uid is not class_uid * 100 + activity_id
  version_mismatch    * metadata.version is not the schema's version
  activity_name_missing * activity_id 99 without the source's own name in activity_name. The official server accepts
                        that; the WP0 table does not

``recommended_missing`` is printed, never gated (WP6).

Not seen: the form of a value (an address that is no address passes, here and in the official server, although the
schema has a pattern for it); which events of a pair move, when the table splits the pair (cloudtrail 6003/2: reads
stay, unknown actions become 99) or two groups of the same size swap places; an error traded for the same one in
another event of the same parser. Looser than the official server: names inside ``observables`` and the
sibling names of enum arrays are not checked. No event carries either today, and tools/ocsf_server_crosscheck.py fails
on any server error this file does not report.
"""
from __future__ import annotations

import argparse
import collections
import copy
import contextlib
import datetime
import functools
import hashlib
import io
import itertools
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import test_ocsf_profile as profile_test  # noqa: E402  (also puts the parsers and the twin on sys.path)

SCHEMA_DIR = ROOT / "contracts" / "ocsf" / "1.10.0"
SCHEMA_FILE = SCHEMA_DIR / "schema-export-v2.json"
TYPES_FILE = SCHEMA_DIR / "data-types.json"
#: sha256 of the two vendored files. tools/ocsf_schema_pin.py --update rewrites these lines.
PINNED = {
    "schema-export-v2.json": "b9be967ce721714622aea24b118be6b15ec0e6fc4c80b2820795b16411452419",
    "data-types.json": "35363f3bdcab3e9c6615500406e79940cc34bc31f204ef4a6c7c02128ba6ca86",
}
WP0_TABLE = ROOT / "docs" / "design" / "proposals" / "2026-12-ocsf-conformance" / "wp0-mapping.md"
WP0_ROWS = 115
#: sha256 of what wp0_rows() reads. The owner froze the table on 2026-12-23: another value needs a new owner decision.
WP0_SHA256 = "7dd655d14f7a89ddb0bafcd8407517a84070fa98781ce9f4e75336a6508dc99d"
#: The second activity a row allows in its Reason column or through owner decision 5 (99 with the source's name, 0
#: without one). Row 14: Close, or Reset when the line gives a reset as the reason.
OTHER_ACTIVITY = {14: 3, 21: 0, 27: 0, 42: 0, 50: 0, 58: 0, 97: 0}
#: Rows of the WP0 table that WP5 has carried out. Their events must then have the proposed class and activity.
MOVED_ROWS: frozenset[int] = frozenset()
COUNTS = "tools/ocsf_strict_counts.json"
COUNTS_FILE = ROOT / COUNTS
MIN_REASON, MIN_WORDS = 20, 4


class Problem(NamedTuple):
    kind: str
    path: str           # the attribute, as in "connection_info.direction_id"
    note: str = ""      # what is wrong with it, where the kind alone does not say


Pair = tuple[int, int]              # (class_uid, activity_id)


class Row(NamedTuple):
    """One row of the WP0 table: an event kind of one source, what it is today and what it should be."""
    number: int
    source: str
    today: Pair
    proposed: tuple[Pair, ...]      # one class; a second activity only where OTHER_ACTIVITY has one


Error = tuple[str, str]             # (kind, path + note) with array indexes dropped: what is counted
Events = list[tuple[str, dict]]     # (source_type, event)
Targets = dict[tuple[str, int, int], list[Row]]
_FAILURES: list[str] = []


def _check(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'OK' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        _FAILURES.append(name)


# ----------------------------------------------------------------------------------------------- schema and targets
def load_schema(directory: Path = SCHEMA_DIR) -> tuple[dict, dict]:
    """(schema, data types) from the vendored files; refuses bytes that are not the pinned ones."""
    docs = []
    for name, want in PINNED.items():
        raw = (directory / name).read_bytes()
        got = hashlib.sha256(raw).hexdigest()
        if got != want:
            raise ValueError(f"{name}: sha256 {got} is not the pinned {want}")
        docs.append(json.loads(raw))
    return docs[0], docs[1]


@functools.cache
def wp0_rows() -> tuple[Row, ...]:
    """Every row of the frozen WP0 table."""
    rows = []
    for line in WP0_TABLE.read_text(encoding="utf-8").split("\n"):
        cells = [c.strip() for c in line.split("|")]
        if len(cells) < 8 or not cells[1].isdigit():
            continue
        today = re.fullmatch(r"(\d+)/(\d+) = \d+", cells[4])
        proposed = re.fullmatch(r"\d+ · (\d+) [^·]+ · (\d+) [^·]+ · (\d+)", cells[6])
        if today and proposed and int(proposed[1]) * 100 + int(proposed[2]) == int(proposed[3]):
            number, uid = int(cells[1]), int(proposed[1])
            activities = [int(proposed[2]), *([OTHER_ACTIVITY[number]] if number in OTHER_ACTIVITY else [])]
            rows.append(Row(number, cells[2].split(":")[0], (int(today[1]), int(today[2])), tuple((uid, a) for a in activities)))
    return tuple(rows)


def places(row: Row, moved: Iterable[int]) -> tuple[Pair, ...]:
    return row.proposed if row.number in moved else (row.today,)


def wp0_targets(rows: Iterable[Row], moved: Iterable[int] = MOVED_ROWS) -> Targets:
    """{(source, class, activity): the rows whose events have that pair now}."""
    out: Targets = collections.defaultdict(list)
    for row in rows:
        for pair in places(row, moved):
            out[row.source, *pair].append(row)
    return dict(out)


def _has_service(event: dict) -> bool:
    return isinstance(event.get("unmapped"), dict) and "service" in event["unmapped"]


#: Pairs that hold several event kinds: the row, from what in the event tells them apart. A pair with two target classes
#: and no entry here is reported as target_ambiguous, never guessed (cisco_asa 4001/7 is one; no corpus event).
SPLIT_PAIRS: dict[tuple[str, int, int], Callable[[dict], int]] = {
    ("windows_eventlog", 1002, 3): lambda ev: 104 if _has_service(ev) else 102,    # 4697 / 7045, or 4689
}


def rows_of(source: str, event: dict, targets: Targets) -> list[Row]:
    """The rows of the WP0 table that the event can belong to."""
    pair = (source, event.get("class_uid"), event.get("activity_id"))
    rows, split = targets.get(pair, []), SPLIT_PAIRS.get(pair)    # type: ignore[arg-type]
    return [r for r in rows if r.number == split(event)] if split else rows


def target_uid(source: str, event: dict, targets: Targets) -> int | None:
    """The class the event should be in; None when the table gives two and the event does not say which. An event that
    is not in the table is judged in its own class (and reported as pair_not_in_table)."""
    classes = {r.proposed[0][0] for r in rows_of(source, event, targets)}
    if not classes:
        return event.get("class_uid")
    return next(iter(classes)) if len(classes) == 1 else None


# ----------------------------------------------------------------------------------------------- the checker
def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_integer_t(value: object) -> bool:
    return _is_int(value) and -2**63 <= value < 2**63    # type: ignore[operator]


def _enum_key(value: object) -> str:
    """The value as the schema spells enum keys. An object or a list becomes text that is no key of any enum."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


class Checker:
    """Strict validation of one event against one class. Written to agree with ocsf-server's lib/schema/validator2.ex
    on every error; ``recommended_missing``, ``activity_name_missing`` and ``constraint_null`` are ours."""

    def __init__(self, schema: dict, types: dict) -> None:
        self.version = schema["version"]
        self.classes = {c["uid"]: c for c in schema["classes"].values()}
        self.objects = schema["objects"]
        self.profiles = set(schema["profiles"])
        self.types = types

    def check(self, event: dict, target: int | None = None) -> list[Problem]:
        """Problems of ``event`` against class ``target`` (default: the class it says it is in)."""
        out: list[Problem] = []
        emitted = event.get("class_uid")
        uid = emitted if target is None else target
        if "class_uid" not in event:
            return [Problem("required_missing", "class_uid")]
        if not _is_integer_t(emitted):
            return [Problem("type_mismatch", "class_uid")]
        cls = self.classes.get(uid)    # type: ignore[arg-type]
        if cls is None:
            return [Problem("class_unknown", "class_uid", f"={uid}")]
        if emitted != uid:
            out.append(Problem("class_mismatch", "class_uid", f" {emitted} -> {uid}"))
        metadata = event.get("metadata")
        listed = metadata.get("profiles") if isinstance(metadata, dict) else None
        profiles = {p for p in listed if isinstance(p, str)} if isinstance(listed, list) else set()
        out += [Problem("profile_unknown", "metadata.profiles", f"={p}") for p in sorted(profiles - self.profiles)]
        self._item(cls, event, "", profiles, out)
        out += [Problem("recommended_missing", n) for n, a in self._allowed(cls, profiles).items()
                if a.get("requirement") == "recommended" and event.get(n) is None]
        activity, type_uid = event.get("activity_id"), event.get("type_uid")
        if _is_int(activity) and _is_int(type_uid) and type_uid != cls["uid"] * 100 + activity:    # type: ignore[operator]
            out.append(Problem("type_uid_mismatch", "type_uid", f" {type_uid} -> {cls['uid'] * 100 + activity}"))    # type: ignore[operator]
        version = metadata.get("version") if isinstance(metadata, dict) else None
        if isinstance(version, str) and version != self.version:
            out.append(Problem("version_mismatch", "metadata.version", f" {version} -> {self.version}"))
        name = event.get("activity_name")
        if activity == 99 and not (isinstance(name, str) and name.strip()):
            out.append(Problem("activity_name_missing", "activity_name", f" for {emitted}/99"))
        return out

    @staticmethod
    def _allowed(item: dict, profiles: set[str]) -> dict[str, dict]:
        return {n: a for n, a in item["attributes"].items() if not a.get("profiles") or set(a["profiles"]) & profiles}

    def _item(self, item: dict, value: dict, path: str, profiles: set[str], out: list[Problem]) -> None:
        """A class or object: its attributes, then its at_least_one / just_one constraints."""
        allowed = self._allowed(item, profiles)
        for name, attr in allowed.items():
            here = f"{path}{name}"
            if value.get(name) is None:
                if attr.get("requirement") == "required":
                    out.append(Problem("required_missing", here))
            elif attr.get("is_array"):
                if isinstance(value[name], list):
                    for i, element in enumerate(value[name]):
                        self._value(attr, element, f"{here}[{i}]", profiles, out)
                else:
                    out.append(Problem("type_mismatch", here))
            else:
                self._value(attr, value[name], here, profiles, out)
            if attr.get("enum") and name in value:
                many = attr.get("is_array") and isinstance(value[name], list)
                for spot, v in ([(f"{here}[{i}]", v) for i, v in enumerate(value[name])] if many else [(here, value[name])]):
                    key = _enum_key(v)
                    if key not in attr["enum"]:
                        out.append(Problem("enum_violation", spot, f"={key or 'null'}"))
        for key in value if allowed else ():    # an object without attributes ("object": unmapped) is open-ended
            if key in item["attributes"] and key not in allowed:
                needs = "/".join(sorted(item["attributes"][key]["profiles"]))
                out.append(Problem("profile_undeclared", f"{path}{key}", f" ({needs})"))
            elif key not in allowed:
                out.append(Problem("unknown_attribute", f"{path}{key}"))
        for rule, names in (item.get("constraints") or {}).items():
            present = sum(n in value for n in names)
            if rule not in ("at_least_one", "just_one"):
                raise ValueError(f"unknown constraint {rule!r} in the vendored schema")
            if present == 0 or (rule == "just_one" and present != 1):
                out.append(Problem("constraint_failed", path.rstrip(".") or "event", f": {rule} of {', '.join(names)}"))
            elif all(value.get(n) is None for n in names):
                out.append(Problem("constraint_null", path.rstrip(".") or "event", f": {rule} of {', '.join(names)}"))

    def _value(self, attr: dict, value: object, path: str, profiles: set[str], out: list[Problem]) -> None:
        if attr["type"] == "object_t":
            if isinstance(value, dict):
                self._item(self.objects[attr["object_type"]], value, f"{path}.", profiles, out)
            else:
                out.append(Problem("type_mismatch", path))
            return
        spec = self.types[attr["type"]]
        base = spec.get("type", attr["type"])
        fits = {"boolean_t": lambda: isinstance(value, bool), "float_t": lambda: isinstance(value, float),
                "integer_t": lambda: _is_integer_t(value),
                "long_t": lambda: _is_int(value) and -2**127 <= value < 2**127,           # type: ignore[operator]
                "string_t": lambda: isinstance(value, str), "json_t": lambda: True}[base]()
        if not fits:
            out.append(Problem("type_mismatch", path))
            return
        rule = {**self.types[base], **spec}     # a subtype's own limit wins over its base type's
        if "range" in rule and base != "json_t" and not rule["range"][0] <= value <= rule["range"][1]:    # type: ignore[operator]
            out.append(Problem("value_out_of_range", path))
        if "max_len" in rule and isinstance(value, str) and len(value) > rule["max_len"]:
            out.append(Problem("value_too_long", path))


# ----------------------------------------------------------------------------------------------- counting
def as_json(event: dict) -> dict:
    """The event as a consumer reads it from the wire. NaN is not JSON, so it stops the run."""
    return json.loads(json.dumps(event, allow_nan=False))


def problems_of(source: str, event: dict, checker: Checker, targets: Targets) -> list[Problem]:
    rows, target = rows_of(source, event, targets), target_uid(source, event, targets)
    activity = event.get("activity_id")
    here = f" {event.get('class_uid')}/{activity}"
    if rows and target is None:
        return [Problem("target_ambiguous", "class_uid", f"{here}: the WP0 table gives two classes, add the pair to SPLIT_PAIRS")]
    out = checker.check(event, target if rows else None)
    right = [activity in {a for _uid, a in r.proposed} for r in rows]
    wanted = " or ".join(str(a) for a in sorted({a for r in rows for _uid, a in r.proposed}))
    if not rows:
        out.append(Problem("pair_not_in_table", "class_uid", here))
    elif not any(right):
        out.append(Problem("activity_mismatch", "activity_id", f"{here} -> {wanted}"))
    elif not all(right):
        out.append(Problem("activity_ambiguous", "activity_id", f"{here} -> {wanted}"))
    return out


def measure(events: Events, checker: Checker, targets: Targets) -> dict:
    """Per source: events, strict-clean events, events per class/activity, events per kind, errors per (kind, detail).
    Array indexes are dropped."""
    out: dict = {}
    for source, event in events:
        s = out.setdefault(source, {"events": 0, "clean": 0, "pairs": collections.Counter(),
                                    "affected": collections.Counter(), "errors": collections.Counter()})
        problems = problems_of(source, as_json(event), checker, targets)
        gated = [(p.kind, re.sub(r"\[\d+\]", "[]", p.path) + p.note) for p in problems if p.kind != "recommended_missing"]
        s["events"] += 1
        s["clean"] += not gated
        s["pairs"][f"{event.get('class_uid')}/{event.get('activity_id')}"] += 1
        s["affected"].update({p.kind for p in problems})
        s["errors"].update(gated)
    return out


def record_of(measured: dict, moved: Iterable[int] = MOVED_ROWS) -> dict:
    """The committed form, without the log: {"moved_rows": [...], "sources": {source: {"events": n, "pairs":
    {"class/activity": n}, "errors": {kind: {detail: n}}}}}."""
    sources: dict = {}
    for source, s in sorted(measured.items()):
        errors: dict = {}
        for (kind, detail), n in sorted(s["errors"].items()):
            errors.setdefault(kind, {})[detail] = n
        sources[source] = {"events": s["events"], "pairs": dict(sorted(s["pairs"].items())), "errors": errors}
    return {"moved_rows": sorted(moved), "sources": sources}


def _flat(record: dict, source: str) -> dict[Error, int]:
    errors = record["sources"].get(source, {}).get("errors", {})
    return {(kind, detail): n for kind, details in errors.items() for detail, n in details.items()}


def strays(source: str, was: dict, now: dict) -> list[str]:
    """Events that left their class and activity for one that the WP0 table does not give them.

    A record has only the number of events per pair, so this asks whether every group of pairs still fits into the pairs
    where its rows are now (Hall's condition). A pair outside the table is an error of its own and may go anywhere."""
    had, has = (r["sources"].get(source, {}).get("pairs", {}) for r in (was, now))
    moved_was, moved_now = (r.get("moved_rows", []) for r in (was, now))
    if (had, moved_was) == (has, moved_now):
        return []
    goes: dict[str, set[str]] = collections.defaultdict(set)
    for (_source, uid, activity), rows in wp0_targets([r for r in wp0_rows() if r.source == source], moved_was).items():
        if had.get(f"{uid}/{activity}"):
            goes[f"{uid}/{activity}"] |= {f"{c}/{a}" for r in rows for c, a in places(r, moved_now)}
    out: list[str] = []
    seen: list[set[str]] = []
    for size in range(1, len(goes) + 1):
        for group in itertools.combinations(sorted(goes), size):
            to = set().union(*(goes[p] for p in group))
            left = sum(had[p] for p in group) - sum(has.get(p, 0) for p in to)
            if left > 0 and not any(s <= set(group) for s in seen):
                seen.append(set(group))
                out.append(f"{source}: {left} event(s) recorded as {' + '.join(group)} are not where the WP0 table puts them "
                           f"({' or '.join(sorted(to))})")
    return out


def compare(was: dict, now: dict) -> tuple[list[str], list[str]]:
    """(worse, better) lines between two records. Worse: a number rose, events went where the WP0 table does not put
    them, or a source emits fewer events, so fewer errors prove nothing."""
    worse: list[str] = []
    better: list[str] = []
    rows_was, rows_now = (set(r.get("moved_rows", [])) for r in (was, now))
    if rows_was != rows_now:
        (worse if rows_was - rows_now else better).append(f"moved rows of the WP0 table: {sorted(rows_was)} -> {sorted(rows_now)}")
    for source in sorted(was["sources"].keys() | now["sources"].keys()):
        old, new = _flat(was, source), _flat(now, source)
        events_was, events_now = (r["sources"].get(source, {}).get("events", 0) for r in (was, now))
        pairs_was, pairs_now = (r["sources"].get(source, {}).get("pairs", {}) for r in (was, now))
        grew = f" (events {events_was} -> {events_now})" if events_was != events_now else ""
        if events_now < events_was:
            worse.append(f"{source}: emits {events_now} events, {events_was} recorded")
        elif events_now > events_was:
            better.append(f"{source}: emits {events_now} events, {events_was} recorded")
        lost = strays(source, was, now)
        worse += lost
        if pairs_was != pairs_now and not lost:
            better.append(f"{source}: events per class/activity {pairs_was} -> {pairs_now}")
        for kind in sorted({k for k, _ in old.keys() | new.keys()}):
            a, b = (sum(n for (k, _), n in d.items() if k == kind) for d in (old, new))
            if b > a:
                worse.append(f"{source}: {kind} rose from {a} to {b}{grew}")
        for problem in sorted(old.keys() | new.keys()):
            a, b = old.get(problem, 0), new.get(problem, 0)
            if a != b:
                (worse if b > a else better).append(f"{source}: {problem[0]} {problem[1]}: {a} -> {b}{grew}")
    return worse, better


# ----------------------------------------------------------------------------------------------- the record and main
def _git(root: Path, *args: str) -> str:
    # a git hook sets these, and they would point at another repository than root
    env = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    proc = subprocess.run(["git", *args], cwd=root, env=env, capture_output=True, encoding="utf-8")
    if proc.returncode:
        raise RuntimeError(f"git {args[0]}: {proc.stderr.strip() or proc.returncode}")
    return proc.stdout


def committed(root: Path, commit: str) -> dict | None:
    """The record in that commit; None when it has none."""
    return json.loads(_git(root, "show", f"{commit}:{COUNTS}")) if _git(root, "ls-tree", commit, "--", COUNTS) else None


def fork_point(root: Path, ref: str) -> str:
    return _git(root, "merge-base", ref, "HEAD").strip()


def real_reason(text: object) -> bool:
    """Long enough, and different words. Whether it is a good reason is for the reviewer."""
    return (isinstance(text, str) and len(text.strip()) >= MIN_REASON
            and len(set(re.findall(r"[^\W\d_]{2,}", text.lower()))) >= MIN_WORDS)


def unexplained(worse: list[str], entries: list[dict]) -> list[str]:
    said = {line for e in entries if real_reason(e.get("reason")) for line in e.get("worse", [])}
    return [line for line in worse if line not in said]


def guard_problems(was: dict, now: dict | None) -> list[str]:
    """What the record ``now`` does not own up to, compared with main's."""
    if now is None:
        return [f"{COUNTS} was deleted"]
    log = was.get("raised", [])
    if now.get("raised", [])[:len(log)] != log:
        return ["the log of accepted rises (`raised`) was shortened or rewritten; it only grows"]
    return [f"no reason in `raised` for: {line}" for line in unexplained(compare(was, now)[0], now.get("raised", [])[len(log):])]


def guard(ref: str, root: Path = ROOT) -> int:
    try:
        was = committed(root, fork_point(root, ref))
    except RuntimeError as exc:
        print(f"[FAIL] cannot read the record on {ref}: {exc}")
        return 1
    if was is None:
        print(f"[OK] {ref} has no {COUNTS} yet: nothing to compare with")
        return 0
    path = root / COUNTS
    found = guard_problems(was, json.loads(path.read_text(encoding="utf-8")) if path.exists() else None)
    for line in found:
        print(f"[FAIL] {line}")
    if found:
        print('Record a rise with: python tools/test_ocsf_strict.py --record --reason "<why>"')
        return 1
    print(f"[OK] every strict-OCSF number above the one on {ref} has a reason in {COUNTS}")
    return 0


def _log_in(path: Path) -> list[dict]:
    """``raised`` of the file in the working tree; empty when it is gone or unreadable (a merge conflict)."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))["raised"]
    except (OSError, ValueError, KeyError):
        return []


def record(now: dict, reason: str, ref: str, root: Path = ROOT) -> int:
    """Write the record. What is worse than on main needs a reason; one already given on this branch stays."""
    path = root / COUNTS
    try:
        was = committed(root, fork_point(root, ref)) or committed(root, "HEAD")    # HEAD: main has no record yet
    except RuntimeError as exc:
        print(f"[FAIL] cannot read the record to compare with, so nothing is written: {exc}")
        return 1
    raised: list[dict] = []
    if was:
        log, worse = was.get("raised", []), compare(was, now)[0]
        mine = _log_in(path)
        kept = [{**e, "worse": [line for line in e["worse"] if line in worse]} for e in mine[len(log):]
                if real_reason(e.get("reason"))] if mine[:len(log)] == log else []
        kept = [e for e in kept if e["worse"]]
        new = unexplained(worse, kept)
        for line in new:
            print(f"      WORSE  {line}")
        if new and not real_reason(reason):
            print(f"[FAIL] {len(new)} number(s) are worse than recorded: --reason says why (at least {MIN_REASON} characters "
                  f"and {MIN_WORDS} different words)")
            return 1
        if new:
            kept.append({"date": datetime.date.today().isoformat(), "reason": reason.strip(), "worse": new})
        raised = [*log, *kept]
    doc = {"_comment": "Strict OCSF 1.10.0 errors per parser, kind and attribute. Written by tools/test_ocsf_strict.py --record; "
                       "the test fails when a number rises. `pairs`: events per class/activity. `raised` keeps every rise that "
                       "was accepted, with its reason; --guard compares both with main.",
           **now, "raised": raised}
    path.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"[OK] wrote {COUNTS}")
    return 0


# ----------------------------------------------------------------------------------------------- report
def print_report(measured: dict) -> None:
    kinds = sorted({k for s in measured.values() for k, _ in s["errors"]})
    print("      errors per parser and kind (events affected)")
    for source, s in sorted(measured.items()):
        per_kind = {k: sum(n for (kind, _), n in s["errors"].items() if kind == k) for k in kinds}
        cells = ", ".join(f"{k} {n} ({s['affected'][k]})" for k, n in per_kind.items() if n)
        print(f"      {source}: {sum(per_kind.values())} errors, {s['clean']} of {s['events']} events clean: {cells}")
    total = sum(sum(s["errors"].values()) for s in measured.values())
    affected = {k: sum(s["affected"][k] for s in measured.values()) for k in [*kinds, "recommended_missing"]}
    print(f"      all: {total} errors, {sum(s['clean'] for s in measured.values())} of "
          f"{sum(s['events'] for s in measured.values())} events clean; events affected: {affected}")


# ----------------------------------------------------------------------------------------------- faults
def _drop(*path: str) -> Callable[[dict], None]:
    def edit(ev: dict) -> None:
        for key in path[:-1]:
            ev = ev[key]
        del ev[path[-1]]
    return edit


def _put(value: object, *path: str) -> Callable[[dict], None]:
    def edit(ev: dict) -> None:
        for key in path[:-1]:
            ev = ev.setdefault(key, {})
        ev[path[-1]] = value
    return edit


def _without(*names: str) -> Callable[[dict], None]:
    def edit(ev: dict) -> None:
        for name in names:
            ev.pop(name, None)
    return edit


def _all(*edits: Callable[[dict], None]) -> Callable[[dict], None]:
    def edit(ev: dict) -> None:
        for e in edits:
            e(ev)
    return edit


#: (what is planted, source whose event gets it (see plant), class, edit, the problems it must add).
#: The first five are the proposal's (section 4.2); tools/ocsf_server_crosscheck.py sends all of them to the server.
#: They use pairs that the WP0 table leaves alone, or numbers it never gives, so that the rebuild does not touch them.
FAULTS: list[tuple[str, str, int, Callable[[dict], None], set[Error]]] = [
    ("a required attribute dropped", "linux_ssh", 3002, _drop("time"), {("required_missing", "time")}),
    ("an unknown key added", "k8s_audit", 6003, _put(1, "made_up"), {("unknown_attribute", "made_up")}),
    ("an id outside its enum", "db_audit", 6005, _put(42, "severity_id"), {("enum_violation", "severity_id=42")}),
    ("a wrong type_uid", "k8s_audit", 6003, _put(600302, "type_uid"), {("type_uid_mismatch", "type_uid 600302 -> 600301")}),
    ("a profile attribute without its profile", "linux_ssh", 3002, _put({"provider": "x"}, "cloud"),
     {("profile_undeclared", "cloud (cloud)")}),
    # and our own
    ("a required attribute present but null", "cef", 3002, _put(None, "time"), {("required_missing", "time")}),
    ("neither endpoint on a network event", "cisco_asa", 4001, _all(_drop("src_endpoint"), _drop("dst_endpoint")),
     {("constraint_failed", "event: at_least_one of dst_endpoint, src_endpoint")}),
    ("a port above 65535", "zeek_json", 4001, _put(70000, "dst_endpoint", "port"),
     {("value_out_of_range", "dst_endpoint.port")}),
    ("an address longer than its type allows", "linux_ssh", 3002, _put("1" * 80, "src_endpoint", "ip"),
     {("value_too_long", "src_endpoint.ip")}),
    ("a class_uid written as text", "m365_audit", 6003, _put("6003", "class_uid"),
     {("type_mismatch", "class_uid"), ("pair_not_in_table", "class_uid 6003/1")}),
    ("a missing attribute replaced by a null", "linux_ssh", 3002, _all(_without("dst_endpoint"), _put(None, "service")),
     {("constraint_null", "event: at_least_one of service, dst_endpoint")}),
    ("a number written as text", "modbus_anomaly", 4001, _put("502", "dst_endpoint", "port"),
     {("type_mismatch", "dst_endpoint.port")}),
    ("an object inside an array without its required id", "vmware_vsphere", 6003, _put([{"name": "actor"}], "observables"),
     {("required_missing", "observables[].type_id")}),
    ("activity 99 without activity_name", "cisco_asa", 4001,
     _all(_put(99, "activity_id"), _put(400199, "type_uid"), _without("activity_name")),
     {("activity_name_missing", "activity_name for 4001/99"), ("pair_not_in_table", "class_uid 4001/99")}),
    ("one more activity 99 without activity_name where some are recorded", "suricata_eve", 4001,
     _all(_put(99, "activity_id"), _put(400199, "type_uid"), _without("activity_name")),
     {("activity_name_missing", "activity_name for 4001/99")}),
    ("activity 99 with a blank activity_name", "sysmon", 4001,
     _all(_put(99, "activity_id"), _put(400199, "type_uid"), _put(" ", "activity_name")),
     {("activity_name_missing", "activity_name for 4001/99"), ("pair_not_in_table", "class_uid 4001/99")}),
    ("an older metadata.version", "m365_audit", 6003, _put("1.9.0", "metadata", "version"),
     {("version_mismatch", "metadata.version 1.9.0 -> 1.10.0")}),
    ("a profile that OCSF does not define", "n8n_audit", 6003, _put(["fengarde"], "metadata", "profiles"),
     {("profile_unknown", "metadata.profiles=fengarde")}),
]
#: What neither validator objects to, though the schema has a pattern for it. tools/ocsf_server_crosscheck.py sends it
#: too, so the day the official server starts to object is noticed.
ACCEPTED: list[tuple[str, str, int, Callable[[dict], None]]] = [
    ("an address that is no address", "linux_ssh", 3002, _put("999.1.2.3", "src_endpoint", "ip")),
]


def plant(events: Events, source: str, class_uid: int, edit: Callable[[dict], None]) -> tuple[Events, dict]:
    """The corpus with ``edit`` applied to a copy of the source's first event of that class with an activity other than
    99, and that event."""
    i = next(i for i, (s, ev) in enumerate(events)
             if s == source and ev["class_uid"] == class_uid and ev["activity_id"] != 99)
    event = copy.deepcopy(events[i][1])
    edit(event)
    return [*events[:i], (source, event), *events[i + 1:]], event


# ----------------------------------------------------------------------------------------------- checks
def test_pin(schema: dict, types: dict) -> None:
    import ocsf_schema_pin as pin  # noqa: PLC0415  (it imports this module)
    rows = wp0_rows()
    _check(f"(a) the vendored schema has the pinned sha256 and is OCSF {profile_test.PROFILE['ocsf_version']}",
           schema["version"] == profile_test.PROFILE["ocsf_version"], str(schema["version"]))
    _check(f"(a) every row of the frozen WP0 table is read ({WP0_ROWS})",
           [r.number for r in rows] == list(range(1, WP0_ROWS + 1)), f"read {len(rows)}")
    got = hashlib.sha256(json.dumps(rows).encode()).hexdigest()
    _check("(a) no class or activity in it has changed since the owner accepted it", got == WP0_SHA256, f"sha256 {got}")
    want = pin.wanted_classes(rows)
    have = {c["uid"] for c in schema["classes"].values()}
    _check("(a) the vendored schema holds exactly the classes that table names, today and proposed", have == want,
           f"missing {sorted(want - have)}, extra {sorted(have - want)}")
    again = pin.render(pin.subset(schema, want))
    _check("(a) it holds every object those classes reach, no other, in the form ocsf_schema_pin.py writes",
           again == SCHEMA_FILE.read_bytes())
    _check("(a) data-types.json has the content of the official file, whatever its key order",
           pin.content_sha256(json.dumps(dict(reversed(types.items()))).encode()) == pin.SOURCES[TYPES_FILE.name][1])
    _check("(a) data-types.json in the key order of 2026-12-04 has the sha256 of the download of that day",
           hashlib.sha256(pin.types_2026_12_04(types)).hexdigest() == pin.TYPES_SHA256_2026_12_04)
    _check("(a) no type but boolean_t has a fixed list of values, so the type check covers them",
           {n for n, t in types.items() if "values" in t} == {"boolean_t"})
    used = {a["type"] for item in [*schema["classes"].values(), *schema["objects"].values()] for a in item["attributes"].values()}
    _check("(a) every attribute type is in data-types.json", used - {"object_t"} <= types.keys(),
           str(sorted(used - types.keys())))
    tampered = {**schema, "version": "1.10.1"}
    _check("(a) NEGATIVE: a changed schema does not have the pinned sha256",
           hashlib.sha256(pin.render(tampered)).hexdigest() != PINNED[SCHEMA_FILE.name])


def test_corpus(events: Events, targets: Targets) -> None:
    from parsers import known_sources  # noqa: PLC0415
    silent = sorted(set(known_sources()) - {s for s, _ in events})
    _check(f"(b) every registered parser emits an event ({len(set(known_sources()))} parsers, {len(events)} events)",
           not silent, f"none from {silent}")
    unseen = sorted(targets.keys() - {(s, ev["class_uid"], ev["activity_id"]) for s, ev in events})
    print(f"      NOT SEEN: {len(unseen)} of the {len(targets)} class/activity pairs of the WP0 table have no corpus event, so "
          "nothing here checks them:")
    for source, pairs in itertools.groupby(unseen, key=lambda p: p[0]):
        print(f"      {source}: {', '.join(f'{c}/{a}' for _s, c, a in pairs)}")


def test_counts(recorded: dict, measured: dict) -> None:
    print_report(measured)
    worse, better = compare(recorded, record_of(measured))
    for line in worse:
        print(f"      WORSE  {line}")
    for line in better:
        print(f"      BETTER {line}")
    _check("(c) no number of strict errors is above the recorded one", not worse,
           "fix the parser; if the corpus grew: --record --reason \"<why>\"")
    _check("(c) every number that fell is recorded", not better or bool(worse), "run with --record and commit the file")
    poor = [e.get("reason") for e in recorded["raised"] if not real_reason(e.get("reason"))]
    _check("(c) every accepted rise has a reason in words", not poor, str(poor))


def test_negative(events: Events, checker: Checker, targets: Targets) -> None:
    base = record_of(measure(events, checker, targets))
    for what, source, class_uid, edit, expected in FAULTS:
        faulty, _ = plant(events, source, class_uid, edit)
        now = record_of(measure(faulty, checker, targets))
        was, got = _flat(base, source), _flat(now, source)
        rose = {p for p in got if got[p] > was.get(p, 0)}
        red = compare(base, now)[0]
        _check(f"(d) NEGATIVE: {what} ({source}) turns the count red", rose == expected and len(red) >= 2,
               f"rose {sorted(rose)}, expected {sorted(expected)}")
    _check("(d) the same events without a fault stay green", compare(base, record_of(measure(events, checker, targets))) == ([], []))
    for what, source, class_uid, edit in ACCEPTED:
        now = record_of(measure(plant(events, source, class_uid, edit)[0], checker, targets))
        _check(f"(d) KNOWN GAP: {what} ({source}) is not seen", compare(base, now) == ([], []))

    named = _all(_put(99, "activity_id"), _put(400199, "type_uid"), _put("Teardown", "activity_name"))
    ev = plant(events, "cisco_asa", 4001, named)[1]
    _check("(d) activity 99 with the source's name is accepted",
           "activity_name_missing" not in {p.kind for p in checker.check(as_json(ev))})
    ev = plant(events, "linux_ssh", 3002, _all(_put({"provider": "x"}, "cloud"), _put(["cloud"], "metadata", "profiles")))[1]
    _check("(d) a profile attribute with its profile listed is accepted",
           not {p.kind for p in checker.check(as_json(ev))} & {"profile_undeclared", "profile_unknown"})

    def swap(ev: dict) -> None:     # one missing attribute repaired, another broken: the sum per kind stays the same
        ev["user"] = {"name": "x"}
        del ev["time"]
    nobody = record_of(measure(plant(events, "linux_ssh", 3002, _without("user"))[0], checker, targets))
    worse, _ = compare(nobody, record_of(measure(plant(events, "linux_ssh", 3002, swap)[0], checker, targets)))
    _check("(d) NEGATIVE: one error traded for another of the same kind is caught",
           worse == ["linux_ssh: required_missing time: 0 -> 1"], str(worse))
    worse, _ = compare(base, record_of(measure([e for e in events if e[0] != "modbus_anomaly"], checker, targets)))
    _check("(d) NEGATIVE: a parser that stops emitting is caught, although its errors are gone",
           "modbus_anomaly: emits 0 events, 4 recorded" in worse, str(worse))
    today = wp0_targets(wp0_rows(), ())
    _check("(d) NEGATIVE: an event for which the WP0 table gives two classes is reported, not guessed",
           problems_of("cisco_asa", {"class_uid": 4001, "activity_id": 7}, checker, today)[0].kind == "target_ambiguous")
    stopped = {"class_uid": 1002, "activity_id": 3}
    kinds: list[dict] = [{**stopped, "unmapped": {"service": {}}}, {**stopped, "unmapped": {}}]
    _check("(d) windows 1002/3 is Windows Service Activity for a service install and Process Activity otherwise",
           [target_uid("windows_eventlog", ev, today) for ev in kinds] == [201004, 1007])


#: (what happens, source, events per pair before and after, rows then named in MOVED_ROWS, a part of the line that must
#: turn it red, or None when it is the move that the WP0 table asks for). The events are made here from one of the source,
#: so these controls stay the same when the rebuild moves the real ones.
Groups = dict[Pair, int]
MOVES: list[tuple[str, str, Groups, Groups, set[int], str | None]] = [
    ("DNS goes to Network Activity", "dns_query", {(4002, 1): 3}, {(4001, 6): 3}, set(), "pair_not_in_table class_uid 4001/6"),
    ("the same, with its row named as moved", "dns_query", {(4002, 1): 3}, {(4001, 6): 3}, {28},
     "pair_not_in_table class_uid 4001/6"),
    ("DNS goes to the right class with activity Traffic", "dns_query", {(4002, 1): 3}, {(4003, 6): 3}, {28},
     "pair_not_in_table class_uid 4003/6"),
    ("DNS goes where the table puts it, but no row is named", "dns_query", {(4002, 1): 3}, {(4003, 1): 3}, set(),
     "pair_not_in_table class_uid 4003/1"),
    ("a row is named as moved, but its events stay", "dns_query", {(4002, 1): 3}, {(4002, 1): 3}, {28},
     "pair_not_in_table class_uid 4002/1"),
    ("DNS goes where the table puts it", "dns_query", {(4002, 1): 3}, {(4003, 1): 3}, {28}, None),
    ("failed logons become logoffs", "linux_ssh", {(3002, 4): 3}, {(3002, 2): 3}, set(), "recorded as 3002/4 are not where"),
    ("the same, with their row named as moved", "linux_ssh", {(3002, 4): 3}, {(3002, 2): 3}, {37}, "recorded as 3002/4 are not where"),
    ("failed logons become logons", "linux_ssh", {(3002, 4): 3}, {(3002, 1): 3}, {37}, None),
    ("failed logons become logons, and the accepted one a logoff", "linux_ssh", {(3002, 1): 1, (3002, 4): 3},
     {(3002, 1): 3, (3002, 2): 1}, {37}, "1 event(s) recorded as 3002/1 + 3002/4 are not where"),
    ("DNS requests become responses", "suricata_eve", {(4002, 1): 3}, {(4003, 2): 3}, {82, 83}, "recorded as 4002/1 are not where"),
]


def test_moves(events: Events, checker: Checker) -> None:
    def recorded(source: str, groups: Groups, rows: set[int]) -> dict:
        one = next(ev for s, ev in events if s == source)
        made = [(source, {**one, "class_uid": c, "activity_id": a, "category_uid": c // 1000, "type_uid": c * 100 + a})
                for (c, a), n in groups.items() for _ in range(n)]
        return record_of(measure(made, checker, wp0_targets(wp0_rows(), rows)), rows)

    for what, source, had, has, rows, expected in MOVES:
        worse, better = compare(recorded(source, had, set()), recorded(source, has, rows))
        if expected is None:
            _check(f"(d) {what} ({source}): better, needs no reason", not worse and bool(better), str(worse))
        else:
            _check(f"(d) NEGATIVE: {what} ({source}) turns the count red", any(expected in line for line in worse), str(worse))
    named, unnamed = (recorded("dns_query", {}, rows) for rows in ({45}, set()))
    _check("(d) NEGATIVE: a row that is no longer named as moved is caught, even without an event",
           compare(named, unnamed)[0] == ["moved rows of the WP0 table: [45] -> []"])


def test_record(events: Events, checker: Checker, targets: Targets) -> None:
    """--record and --guard in a throwaway repository whose main has a record with one accepted rise."""
    base = record_of(measure(events, checker, targets))
    now = record_of(measure(plant(events, *FAULTS[0][1:4])[0], checker, targets))    # "time" dropped from one ssh event
    rise = "required_missing time: 0 -> 1"
    log = [{"date": "2026-01-01", "reason": "an earlier rise that main accepted", "worse": ["x"]}]
    why = "one more ssh sample without a time stamp"

    def edited(**change: object) -> str:
        return json.dumps({**now, "raised": log, **change})

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / COUNTS
        path.parent.mkdir()
        as_someone = ("-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false")

        def commit(text: str) -> None:
            path.write_text(text, encoding="utf-8")
            _git(root, "add", "-A")
            _git(root, *as_someone, "commit", "-q", "-m", "x")

        def quiet(call: Callable[[], int]) -> tuple[int, str]:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = call()
            return code, out.getvalue()

        _git(root, "init", "-q", "-b", "main")
        commit(json.dumps({**base, "raised": log}))
        _git(root, "checkout", "-q", "-b", "work")
        for what, reason in (("without a reason", ""), ("with 'aaaaaaaaaaaaaaaaaaaa' as the reason", "a" * 20),
                             ("with one word four times as the reason", "because because because because")):
            path.unlink(missing_ok=True)
            code, out = quiet(lambda reason=reason: record(now, reason, "main", root))    # type: ignore[misc]
            _check(f"(d) NEGATIVE: the record is deleted and written again {what}: refused", code == 1 and not path.exists(), out)
        code, out = quiet(lambda: guard("main", root))
        _check("(d) NEGATIVE: --guard is red when the record is gone", code == 1 and "was deleted" in out, out)
        for what, text, expected in (
                ("a number raised by hand", edited(), rise),
                ("a number raised by hand with 'aaaaaaaaaaaaaaaaaaaa'",
                 edited(raised=[*log, {"reason": "a" * 20, "worse": compare(base, now)[0]}]), rise),
                ("a reason for something else", edited(raised=[*log, {"reason": why, "worse": ["x"]}]), rise),
                ("the log emptied by hand", json.dumps({**base, "raised": []}), "shortened or rewritten")):
            path.write_text(text, encoding="utf-8")
            code, out = quiet(lambda: guard("main", root))
            _check(f"(d) NEGATIVE: --guard is red for {what}", code == 1 and expected in out, out)
        path.unlink()
        code, out = quiet(lambda: record(now, why, "main", root))
        written = json.loads(path.read_text(encoding="utf-8"))["raised"] if path.exists() else []
        _check("(d) with a reason the rise is recorded and main's log is kept, even after the file was deleted",
               code == 0 and written[:1] == log and [e["reason"] for e in written[1:]] == [why], out)
        code, out = quiet(lambda: guard("main", root))
        _check("(d) --guard is green for it", code == 0 and "has a reason" in out, out)
        commit(path.read_text(encoding="utf-8"))
        code, out = quiet(lambda: record(now, "", "main", root))
        _check("(d) a reason given on this branch is not asked for again",
               code == 0 and json.loads(path.read_text(encoding="utf-8"))["raised"] == written, out)
        code, out = quiet(lambda: record(now, why, "no-such-ref", root))
        _check("(d) NEGATIVE: without main to compare with nothing is written", code == 1 and "cannot read" in out, out)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])    # type: ignore[union-attr]
    ap.add_argument("--record", action="store_true", help=f"write the current numbers to {COUNTS}")
    ap.add_argument("--reason", default="", help="why a number may rise (needed only then)")
    ap.add_argument("--base", default="origin/main", help="the branch whose record --record compares with")
    ap.add_argument("--guard", metavar="REF", help="only compare the committed numbers with those on REF")
    args = ap.parse_args(argv)
    if args.guard:
        return guard(args.guard)
    schema, types = load_schema()
    checker, targets = Checker(schema, types), wp0_targets(wp0_rows())
    events: Events = profile_test.emitted_events()
    measured = measure(events, checker, targets)
    if args.record:
        return record(record_of(measured), args.reason, args.base)
    test_pin(schema, types)
    test_corpus(events, targets)
    test_counts(json.loads(COUNTS_FILE.read_text(encoding="utf-8")), measured)
    test_negative(events, checker, targets)
    test_moves(events, checker)
    test_record(events, checker, targets)
    print()
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("strict OCSF count mode: no number rose. This is not conformance: "
          f"{sum(s['clean'] for s in measured.values())} of {len(events)} events pass")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
