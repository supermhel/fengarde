"""Strict OCSF 1.10.0 format test in COUNT MODE (S6b, WP1 of docs/design/proposals/2026-12-ocsf-conformance.md).

No event FENGARDE emits today passes strict validation, and the rebuild that fixes them (WP2 to WP5) lands in steps.
Until then this gate pins the number of errors per parser and per problem and fails when one rises. It does NOT show
that events are valid OCSF. The gate is in zero-error mode once every number in the record is gone (WP7).

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Zero infra, offline. Run:

    python tools/test_ocsf_strict.py
    python tools/test_ocsf_strict.py --record                       # after a fix: write the lower numbers
    python tools/test_ocsf_strict.py --record --reason "<why>"      # a number rises on purpose (the corpus grew)

  (a) PIN       the vendored schema (contracts/ocsf/1.10.0/) has the sha256 pinned here and holds every class the WP0
                table names, with every object those classes reach. Nothing here downloads;
                tools/ocsf_schema_pin.py --update does.
  (b) CORPUS    S6's corpus (tools/test_ocsf_profile.py): every registered parser emits at least one event.
  (c) COUNTS    no number is above tools/ocsf_strict_counts.json, no parser emits fewer events than recorded, and a
                number that fell is recorded in the same change (as eval/twin/ratchet.py does), because an unrecorded
                gain is room for a later loss that nobody sees.
  (d) NEGATIVE  one fault at a time is planted in a real event and must turn (c) red, naming the parser and problem.

Each event is checked against the class it should be in: the class the frozen WP0 table gives for its source, class
and activity (``target_uid``). Problem kinds, ``*`` = not in the proposal's measure_gaps.py, from which this checker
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
  class_mismatch        the event is in another class than the WP0 table gives it
  class_unknown         the class is not in the vendored schema
  type_uid_mismatch     type_uid is not class_uid * 100 + activity_id
  version_mismatch    * metadata.version is not the schema's version
  activity_name_missing * activity_id 99 without the source's own name in activity_name. The official server accepts
                        that; the WP0 table does not

``recommended_missing`` is printed, never gated (WP6). Known to be looser than the official server: names inside
``observables`` and the sibling names of enum arrays are not checked. No event carries either today, and
tools/ocsf_server_crosscheck.py fails on any server error this file does not report.
"""
from __future__ import annotations

import argparse
import collections
import copy
import datetime
import hashlib
import json
import re
import sys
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
#: Rows of the WP0 table that WP5 has carried out. Their events are then checked against the class they are in.
MOVED_ROWS: frozenset[int] = frozenset()
COUNTS_FILE = ROOT / "tools" / "ocsf_strict_counts.json"
MIN_REASON = 20


class Problem(NamedTuple):
    kind: str
    path: str           # the attribute, as in "connection_info.direction_id"
    note: str = ""      # what is wrong with it, where the kind alone does not say


Error = tuple[str, str]             # (kind, path + note) with array indexes dropped: what is counted
Events = list[tuple[str, dict]]     # (source_type, event)
Targets = dict[tuple[str, int, int], set[int]]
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


def wp0_rows(text: str | None = None) -> list[tuple[int, str, int, int, int]]:
    """(row, source, class today, activity today, proposed class) for every row of the frozen WP0 table."""
    rows = []
    for line in (WP0_TABLE.read_text(encoding="utf-8") if text is None else text).split("\n"):
        cells = [c.strip() for c in line.split("|")]
        if len(cells) < 8 or not cells[1].isdigit():
            continue
        today = re.fullmatch(r"(\d+)/(\d+) = \d+", cells[4])
        proposed = re.match(r"\d+ · (\d+) ", cells[6])
        if today and proposed:
            rows.append((int(cells[1]), cells[2].split(":")[0], int(today[1]), int(today[2]), int(proposed[1])))
    return rows


def wp0_targets(rows: Iterable[tuple[int, str, int, int, int]], moved: frozenset[int] = MOVED_ROWS) -> Targets:
    out: Targets = collections.defaultdict(set)
    for row, source, class_uid, activity_id, proposed in rows:
        if row not in moved:
            out[source, class_uid, activity_id].add(proposed)
    return dict(out)


def _has_service(event: dict) -> bool:
    return isinstance(event.get("unmapped"), dict) and "service" in event["unmapped"]


#: Pairs that hold two event kinds with two target classes: what in the event tells them apart. A pair that needs an
#: entry here and has none is reported as target_ambiguous, never guessed (cisco_asa 4001/7 is one; no corpus event).
SPLIT_PAIRS: dict[tuple[str, int, int], Callable[[dict], int]] = {
    ("windows_eventlog", 1002, 3): lambda ev: 201004 if _has_service(ev) else 1007,    # 4697 / 7045, or 4689
}


def target_uid(source: str, event: dict, targets: Targets) -> int | None:
    """The class the event should be in; None when the table gives two and the event does not say which."""
    pair = (source, event.get("class_uid"), event.get("activity_id"))
    classes = targets.get(pair) or {event.get("class_uid")}    # type: ignore[arg-type]
    if len(classes) == 1:
        return next(iter(classes))
    split = SPLIT_PAIRS.get(pair)                              # type: ignore[arg-type]
    return split(event) if split else None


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
    on every error; ``recommended_missing`` and ``activity_name_missing`` are ours."""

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
    target = target_uid(source, event, targets)
    if target is None:
        pair = f" {event['class_uid']}/{event['activity_id']}: the WP0 table gives two classes, add the pair to SPLIT_PAIRS"
        return [Problem("target_ambiguous", "class_uid", pair)]
    return checker.check(event, target)


def measure(events: Events, checker: Checker, targets: Targets) -> dict:
    """Per source: events, strict-clean events, events per kind, errors per (kind, detail). Array indexes are dropped."""
    out: dict = {}
    for source, event in events:
        s = out.setdefault(source, {"events": 0, "clean": 0, "affected": collections.Counter(),
                                    "errors": collections.Counter()})
        problems = problems_of(source, as_json(event), checker, targets)
        gated = [(p.kind, re.sub(r"\[\d+\]", "[]", p.path) + p.note) for p in problems if p.kind != "recommended_missing"]
        s["events"] += 1
        s["clean"] += not gated
        s["affected"].update({p.kind for p in problems})
        s["errors"].update(gated)
    return out


def record_of(measured: dict) -> dict:
    """The committed form: {source: {"events": n, "errors": {kind: {detail: n}}}}."""
    out: dict = {}
    for source, s in sorted(measured.items()):
        errors: dict = {}
        for (kind, detail), n in sorted(s["errors"].items()):
            errors.setdefault(kind, {})[detail] = n
        out[source] = {"events": s["events"], "errors": errors}
    return out


def _flat(record: dict, source: str) -> dict[Error, int]:
    errors = record.get(source, {}).get("errors", {})
    return {(kind, detail): n for kind, details in errors.items() for detail, n in details.items()}


def compare(recorded: dict, current: dict) -> tuple[list[str], list[str]]:
    """(worse, better) lines. Worse: a number rose, or a source emits fewer events, so fewer errors prove nothing."""
    worse, better = [], []
    for source in sorted(recorded.keys() | current.keys()):
        was, now = _flat(recorded, source), _flat(current, source)
        events_was, events_now = (r.get(source, {}).get("events", 0) for r in (recorded, current))
        grew = f" (events {events_was} -> {events_now})" if events_was != events_now else ""
        if events_now < events_was:
            worse.append(f"{source}: emits {events_now} events, {events_was} recorded")
        elif events_now > events_was:
            better.append(f"{source}: emits {events_now} events, {events_was} recorded")
        for kind in sorted({k for k, _ in was.keys() | now.keys()}):
            a, b = (sum(n for (k, _), n in d.items() if k == kind) for d in (was, now))
            if b > a:
                worse.append(f"{source}: {kind} rose from {a} to {b}{grew}")
        for problem in sorted(was.keys() | now.keys()):
            a, b = was.get(problem, 0), now.get(problem, 0)
            if a != b:
                (worse if b > a else better).append(f"{source}: {problem[0]} {problem[1]}: {a} -> {b}{grew}")
    return worse, better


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


def _all(*edits: Callable[[dict], None]) -> Callable[[dict], None]:
    def edit(ev: dict) -> None:
        for e in edits:
            e(ev)
    return edit


#: (what is planted, source whose event gets it (see plant), class, edit, the problems it must add).
#: The first five are the proposal's (section 4.2); tools/ocsf_server_crosscheck.py sends all of them to the server.
FAULTS: list[tuple[str, str, int, Callable[[dict], None], set[Error]]] = [
    ("a required attribute dropped", "linux_ssh", 3002, _drop("time"), {("required_missing", "time")}),
    ("an unknown key added", "k8s_audit", 6003, _put(1, "made_up"), {("unknown_attribute", "made_up")}),
    ("an id outside its enum", "db_audit", 6005, _put(42, "severity_id"), {("enum_violation", "severity_id=42")}),
    ("a wrong type_uid", "linux_ssh", 3002, _put(300202, "type_uid"), {("type_uid_mismatch", "type_uid 300202 -> 300204")}),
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
    ("a class_uid written as text", "linux_ssh", 3002, _put("3002", "class_uid"), {("type_mismatch", "class_uid")}),
    ("a number written as text", "modbus_anomaly", 4001, _put("502", "dst_endpoint", "port"),
     {("type_mismatch", "dst_endpoint.port")}),
    ("an object inside an array without its required id", "vmware_vsphere", 6003, _put([{"name": "actor"}], "observables"),
     {("required_missing", "observables[].type_id")}),
    ("activity 99 without activity_name", "cisco_asa", 4001, _all(_put(99, "activity_id"), _put(400199, "type_uid")),
     {("activity_name_missing", "activity_name for 4001/99")}),
    ("one more activity 99 without activity_name where some are recorded", "suricata_eve", 4001,
     _all(_put(99, "activity_id"), _put(400199, "type_uid")), {("activity_name_missing", "activity_name for 4001/99")}),
    ("activity 99 with a blank activity_name", "sysmon", 4001,
     _all(_put(99, "activity_id"), _put(400199, "type_uid"), _put(" ", "activity_name")),
     {("activity_name_missing", "activity_name for 4001/99")}),
    ("an older metadata.version", "m365_audit", 6003, _put("1.9.0", "metadata", "version"),
     {("version_mismatch", "metadata.version 1.9.0 -> 1.10.0")}),
    ("a profile that OCSF does not define", "n8n_audit", 6003, _put(["fengarde"], "metadata", "profiles"),
     {("profile_unknown", "metadata.profiles=fengarde")}),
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
    _check(f"(a) every row of the frozen WP0 table is read ({WP0_ROWS})", [r[0] for r in rows] == list(range(1, WP0_ROWS + 1)),
           f"read {len(rows)}")
    want = pin.wanted_classes(rows)
    have = {c["uid"] for c in schema["classes"].values()}
    _check("(a) the vendored schema holds exactly the classes that table names, today and proposed", have == want,
           f"missing {sorted(want - have)}, extra {sorted(have - want)}")
    again = pin.render(pin.subset(schema, want))
    _check("(a) it holds every object those classes reach, no other, in the form ocsf_schema_pin.py writes",
           again == SCHEMA_FILE.read_bytes())
    _check("(a) data-types.json has the content of the official file, whatever its key order",
           pin.content_sha256(json.dumps(dict(reversed(types.items()))).encode()) == pin.SOURCES[TYPES_FILE.name][1])
    _check("(a) no type but boolean_t has a fixed list of values, so the type check covers them",
           {n for n, t in types.items() if "values" in t} == {"boolean_t"})
    used = {a["type"] for item in [*schema["classes"].values(), *schema["objects"].values()] for a in item["attributes"].values()}
    _check("(a) every attribute type is in data-types.json", used - {"object_t"} <= types.keys(),
           str(sorted(used - types.keys())))
    tampered = {**schema, "version": "1.10.1"}
    _check("(a) NEGATIVE: a changed schema does not have the pinned sha256",
           hashlib.sha256(pin.render(tampered)).hexdigest() != PINNED[SCHEMA_FILE.name])


def test_corpus(events: Events) -> None:
    from parsers import known_sources  # noqa: PLC0415
    silent = sorted(set(known_sources()) - {s for s, _ in events})
    _check(f"(b) every registered parser emits an event ({len(set(known_sources()))} parsers, {len(events)} events)",
           not silent, f"none from {silent}")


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
    worse, _ = compare(base, record_of(measure(plant(events, "linux_ssh", 3002, swap)[0], checker, targets)))
    _check("(d) NEGATIVE: one error traded for another of the same kind is caught",
           worse == ["linux_ssh: required_missing time: 0 -> 1"], str(worse))
    worse, _ = compare(base, record_of(measure([e for e in events if e[0] != "modbus_anomaly"], checker, targets)))
    _check("(d) NEGATIVE: a parser that stops emitting is caught, although its errors are gone",
           worse == ["modbus_anomaly: emits 0 events, 4 recorded"], str(worse))
    split = plant(events, "cisco_asa", 4001, _all(_put(7, "activity_id"), _put(400107, "type_uid")))[1]
    _check("(d) NEGATIVE: an event for which the WP0 table gives two classes is reported, not guessed",
           problems_of("cisco_asa", split, checker, targets)[0].kind == "target_ambiguous")
    service = next(ev for s, ev in events if s == "windows_eventlog" and _has_service(ev))
    exited = {**service, "unmapped": {}}
    _check("(d) windows 1002/3 is Windows Service Activity for a service install and Process Activity otherwise",
           (target_uid("windows_eventlog", service, targets), target_uid("windows_eventlog", exited, targets)) == (201004, 1007))


def record(measured: dict, reason: str) -> int:
    old = json.loads(COUNTS_FILE.read_text(encoding="utf-8")) if COUNTS_FILE.exists() else {}
    current = record_of(measured)
    worse, better = compare(old.get("sources", {}), current)
    for line in worse + better if old else []:
        print(f"      {line}")
    raised = old.get("raised", [])
    if worse and old:
        if len(reason.strip()) < MIN_REASON:
            print(f"[FAIL] {len(worse)} number(s) are worse than recorded: --reason (at least {MIN_REASON} characters) says why")
            return 1
        raised = [*raised, {"date": datetime.date.today().isoformat(), "reason": reason.strip(), "worse": worse}]
    doc = {"_comment": "Strict OCSF 1.10.0 errors per parser, kind and attribute. Written by tools/test_ocsf_strict.py --record; "
                       "the test fails when a number rises. `raised` keeps every rise that was accepted, with its reason.",
           "sources": current, "raised": raised}
    COUNTS_FILE.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"[OK] wrote {COUNTS_FILE.relative_to(ROOT)}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])    # type: ignore[union-attr]
    ap.add_argument("--record", action="store_true", help=f"write the current numbers to {COUNTS_FILE.relative_to(ROOT)}")
    ap.add_argument("--reason", default="", help="why a number may rise (needed only then)")
    args = ap.parse_args(argv)
    schema, types = load_schema()
    checker, targets = Checker(schema, types), wp0_targets(wp0_rows())
    events: Events = profile_test.emitted_events()
    measured = measure(events, checker, targets)
    if args.record:
        return record(measured, args.reason)
    test_pin(schema, types)
    test_corpus(events)
    test_counts(json.loads(COUNTS_FILE.read_text(encoding="utf-8"))["sources"], measured)
    test_negative(events, checker, targets)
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
