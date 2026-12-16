"""S6b design measurement: how far is every event FENGARDE's parsers emit from strict OCSF 1.10.0?

Design artefact for docs/design/proposals/2026-12-ocsf-conformance.md. NOT a gate test and NOT wired into
run_all_tests.sh: it measures, it does not enforce. Zero infra, standard library only.

    curl -sL -o ocsf-1.10.0-export-v2.json https://schema.ocsf.io/1.10.0/export/v2/schema
    curl -sL -o ocsf-1.10.0-data-types.json https://schema.ocsf.io/1.10.0/api/data_types
    python docs/design/proposals/2026-12-ocsf-conformance/measure_gaps.py \
        --schema ocsf-1.10.0-export-v2.json --types ocsf-1.10.0-data-types.json \
        --out /tmp/gap-measurement.json   # not the committed file: that one is dated (c77b5fb2, 2026-12-04)

Both downloads are checked against the sha256 pinned below (read 2026-12-04); a mismatch stops the run, because a
different file is a different measurement. ``--allow-unpinned`` runs anyway and records the new hashes.

Events: the same corpus as S6's contract test (tools/test_ocsf_profile.py on #270): the ws2 mock samples, every twin
storyline's raw records at seed 7, and one generic_syslog line, each parsed directly by its registered parser (no
bus, no enrichment). ws2 enrichment adds fields later in the pipeline; this measures the parser output only.

Each event is checked against its TARGET class: the upstream class with the same uid, except FENGARDE's three
deviating classes, which are checked against the class S6's profile names as their upstream home (1002 -> 1007
Process Activity, 3003 -> 3007 User Management because 3001 Account Change is deprecated since 1.9.0, 4002 -> 4003
DNS Activity). Checks, per event:

  required_missing      required attribute absent (top level, then inside every present object, recursively)
  recommended_missing   recommended attribute absent (top level only; nested recommended attributes are not counted)
  unknown_attribute     key the class / object does not define (top level and nested)
  profile_undeclared    key that belongs only to an OCSF profile the event does not list in metadata.profiles
  enum_violation        integer *_id value outside the attribute's enum (activity_id, severity_id, status_id, ...)
  type_uid_mismatch     type_uid != class_uid * 100 + activity_id, or category_uid != the class's category
  class_mismatch        emitted class_uid differs from the target class uid (the three deviating classes)
  type_mismatch         value does not fit the attribute's base type (string / integer / float / boolean / object)

Profile attributes count only when the event lists that profile in metadata.profiles; no parser lists any today.
An event is "strict clean" when it has no problem of any kind except recommended_missing.
"""
from __future__ import annotations

import argparse
import collections
import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
for _p in (ROOT / "services" / "ws2-normalization", ROOT / "services", ROOT / "eval" / "twin",
           ROOT / "eval" / "adversarial"):
    sys.path.insert(0, str(_p))

PINNED = {
    "schema": "66bfcbc7d92861b2c5614526317d73f389928747edbe420f4ff24bc43dc042ec",
    "types": "3cf2f5f4823cfcc4be50f09cd3c2a805212f84c941bf41ed4d2bbd82032f31cb",
}
SCHEMA_URL = "https://schema.ocsf.io/1.10.0/export/v2/schema"
TYPES_URL = "https://schema.ocsf.io/1.10.0/api/data_types"
TARGET_UID = {1002: 1007, 3003: 3007, 4002: 4003}
MAX_DEPTH = 6
INT_TYPES = ("integer_t", "long_t", "timestamp_t", "port_t")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def emitted_events() -> list:
    """(source_type, event) for the S6 corpus (see module docstring)."""
    from parsers import get_parser  # noqa: PLC0415
    import scenario_registry as reg  # noqa: PLC0415

    payloads = list(json.loads((ROOT / "services" / "ws2-normalization" / "mocks" / "raw_samples.json")
                               .read_text(encoding="utf-8"))["samples"])
    for sdef in reg.ALL:
        payloads += [p for _spec, p in sdef.build(7)[0]]
    payloads.append({"source_type": "generic_syslog", "ingest_id": "ocsf-gap-generic-syslog",
                     "raw": "<38>Dec  3 10:00:00 edge-fw01 kernel: link eth1 up",
                     "meta": {"ip": "10.0.0.5", "sector": "common"}})
    out = []
    for p in payloads:
        parser = get_parser(p.get("source_type"))
        if parser is None:
            continue
        try:
            ev = parser.parse(copy.deepcopy(p))
        except Exception:  # noqa: BLE001 - parse errors are the parser tests' business
            continue
        if ev is not None:
            out.append((p["source_type"], ev))
    return out


class Checker:
    def __init__(self, schema: dict, types: dict) -> None:
        self.classes = {c["uid"]: c for c in schema["classes"].values()}
        self.objects = schema["objects"]
        self.base = {name: (t.get("type", name) if isinstance(t, dict) else name) for name, t in types.items()}

    def base_type(self, t: str) -> str:
        seen = set()
        while t in self.base and self.base[t] != t and t not in seen:
            seen.add(t)
            t = self.base[t]
        return t

    def _fits(self, spec: dict, value) -> bool:
        if spec.get("is_array"):
            return isinstance(value, list)
        bt = self.base_type(spec.get("type", "string_t"))
        if bt == "object_t":
            return isinstance(value, dict)
        if bt in INT_TYPES:
            return isinstance(value, int) and not isinstance(value, bool)
        if bt == "float_t":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        if bt == "boolean_t":
            return isinstance(value, bool)
        if bt == "json_t":
            return True
        return isinstance(value, str)

    def _attrs(self, attrs: dict, value: dict, path: str, profiles: set, out: list, top: bool, depth: int) -> None:
        for name, spec in attrs.items():
            in_profile = spec.get("profiles")
            if in_profile and not (set(in_profile) & profiles):
                continue
            if name not in value:
                req = spec.get("requirement")
                if req == "required":
                    out.append(("required_missing", f"{path}{name}"))
                elif req == "recommended" and top:
                    out.append(("recommended_missing", f"{path}{name}"))
        for key, val in value.items():
            spec = attrs.get(key)
            if spec is None:
                out.append(("unknown_attribute", f"{path}{key}"))
                continue
            in_profile = spec.get("profiles")
            if in_profile and not (set(in_profile) & profiles):
                out.append(("profile_undeclared", f"{path}{key} ({'/'.join(in_profile)})"))
            if not self._fits(spec, val):
                out.append(("type_mismatch", f"{path}{key}"))
                continue
            bt = self.base_type(spec.get("type", ""))
            enum = spec.get("enum")
            if enum and bt in ("integer_t", "long_t") and key != "type_uid" and str(val) not in enum:
                out.append(("enum_violation", f"{path}{key}={val}"))
            if depth >= MAX_DEPTH or bt != "object_t" or spec.get("object_type") in (None, "object"):
                continue
            obj = self.objects.get(spec["object_type"])
            if obj is None:
                continue
            for item in (val if isinstance(val, list) else [val]):
                if isinstance(item, dict):
                    self._attrs(obj["attributes"], item, f"{path}{key}.", profiles, out, False, depth + 1)

    def check(self, ev: dict) -> tuple:
        emitted = ev.get("class_uid")
        target_uid = TARGET_UID.get(emitted, emitted)
        cls = self.classes.get(target_uid)
        if cls is None:
            return None, [("class_unknown", str(emitted))]
        out = []
        if emitted != target_uid:
            out.append(("class_mismatch", f"{emitted} -> {target_uid}"))
        profiles = set((ev.get("metadata") or {}).get("profiles") or [])
        self._attrs(cls["attributes"], ev, "", profiles, out, True, 0)
        act = ev.get("activity_id")
        if isinstance(act, int) and ev.get("type_uid") != target_uid * 100 + act:
            out.append(("type_uid_mismatch", f"type_uid {ev.get('type_uid')} -> {target_uid * 100 + act}"))
        if ev.get("category_uid") != cls.get("category_uid"):
            out.append(("type_uid_mismatch", f"category_uid {ev.get('category_uid')} -> {cls.get('category_uid')}"))
        return cls, out


def _sorted(counter: collections.Counter) -> dict:
    return dict(sorted(counter.items(), key=lambda x: (-x[1], x[0])))


def measure(events: list, checker: Checker) -> dict:
    per_src: dict = {}
    per_cls: dict = {}
    totals = collections.Counter()
    clean = 0
    for src, ev in events:
        cls, problems = checker.check(ev)
        key_c = str(ev.get("class_uid"))
        s = per_src.setdefault(src, {"events": 0, "strict_clean": 0, "classes": collections.Counter(),
                                     "kinds": collections.Counter(), "problems": collections.Counter()})
        c = per_cls.setdefault(key_c, {"target": f"{cls['uid']} {cls['name']}" if cls else None, "events": 0,
                                       "strict_clean": 0, "sources": collections.Counter(),
                                       "kinds": collections.Counter(), "problems": collections.Counter()})
        s["events"] += 1
        c["events"] += 1
        s["classes"][key_c] += 1
        c["sources"][src] += 1
        kinds = {k for k, _ in problems}
        if not (kinds - {"recommended_missing"}):
            s["strict_clean"] += 1
            c["strict_clean"] += 1
            clean += 1
        for k in kinds:
            s["kinds"][k] += 1
            c["kinds"][k] += 1
            totals[k] += 1
        for k, detail in set(problems):
            s["problems"][f"{k}: {detail}"] += 1
            c["problems"][f"{k}: {detail}"] += 1

    def plain(d: dict) -> dict:
        return {k: (_sorted(v) if isinstance(v, collections.Counter) else v) for k, v in d.items()}

    return {
        "events": len(events),
        "strict_clean_events": clean,
        "events_with_problem_kind": dict(sorted(totals.items())),
        "per_source": {k: plain(v) for k, v in sorted(per_src.items())},
        "per_class": {k: plain(v) for k, v in sorted(per_cls.items(), key=lambda x: int(x[0]))},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--schema", type=Path, required=True, help=f"download of {SCHEMA_URL}")
    ap.add_argument("--types", type=Path, required=True, help=f"download of {TYPES_URL}")
    ap.add_argument("--out", type=Path, help="write the measurement JSON here")
    ap.add_argument("--allow-unpinned", action="store_true")
    args = ap.parse_args()
    got = {"schema": sha256(args.schema), "types": sha256(args.types)}
    if got != PINNED and not args.allow_unpinned:
        print(f"[FAIL] downloads differ from the pinned sha256: {got} != {PINNED}", file=sys.stderr)
        return 2
    checker = Checker(json.loads(args.schema.read_text(encoding="utf-8")),
                      json.loads(args.types.read_text(encoding="utf-8")))
    events = emitted_events()
    result = {
        "schema": {"url": SCHEMA_URL, "sha256": got["schema"], "types_url": TYPES_URL, "types_sha256": got["types"],
                   "pinned": got == PINNED},
        "corpus": "ws2 mock samples + twin storylines seed 7 + one generic_syslog line, parser output only",
        "target_uid_remap": {str(k): v for k, v in TARGET_UID.items()},
        **measure(events, checker),
    }
    if args.out:
        args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"events={result['events']} strict_clean={result['strict_clean_events']} "
          f"kinds={result['events_with_problem_kind']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
