"""OCSF mapping contract test (roadmap S6): FENGARDE events name OCSF ``contracts/ocsf-profile.json:ocsf_version``,
and the class / activity deviations and per-source mismatches that file and ``contracts/ocsf-classes.md`` declare
are kept in step. It does not prove strict OCSF validity: the attribute-level gaps are measured by S6b (PR #282).

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Zero infra. Run:

    python tools/test_ocsf_profile.py

  (a) VERSION   ``shared.ocsf.OCSF_VERSION`` is the profile's version, and every event every registered parser emits
                (ws2 mock samples + every twin storyline's raw records, seed 7) carries it in ``metadata.version``.
  (b) PAIRS     every emitted (class_uid, activity_id) is declared in the profile; the profile's classes are exactly
                the schema's class_uid enum.
  (c) DEVIATIONS recomputed from the hand-written captions, never read from a flag: a class deviates when OCSF names its uid
                differently or files the meaning under another uid; an activity deviates when its class does or its
                FENGARDE meaning differs from the upstream caption at that id. ``contracts/ocsf-classes.md`` lists
                exactly that set (no more, no less), and ``status_id`` (not emitted) is listed too. Its
                per-source mismatch table equals the profile's ``source_mismatches``, and its
                attribute-level gaps section names the undefined ``siem`` object.
  (d) WORDING   public docs never call FENGARDE "OCSF-conformant" / "compliant" or its events "valid OCSF"; README and
                the claims register say the events name the version but do not yet validate against it.
  (e) NEGATIVE  an event still saying 1.1.0, an undeclared pair, a deviation table that lost a row and a mismatch
                table that lost a row are each caught.
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "services" / "ws2-normalization", ROOT / "services", ROOT / "eval" / "twin",
           ROOT / "eval" / "adversarial"):
    sys.path.insert(0, str(_p))

PROFILE = json.loads((ROOT / "contracts" / "ocsf-profile.json").read_text(encoding="utf-8"))
SCHEMA = json.loads((ROOT / "contracts" / "ocsf-event.schema.json").read_text(encoding="utf-8"))
CLASSES_MD = ROOT / "contracts" / "ocsf-classes.md"
_FAILURES: list = []
_DEV_HEADER = "## FENGARDE mapping deviations"
_MISMATCH_HEADER = "## Per-source mismatches"
_GAPS_HEADER = "## Attribute-level gaps"
_MISMATCH_ROW = re.compile(r"^\|\s*`(\d{4}/\d{1,2})`\s*\|\s*`(\w+)`\s*\|", re.M)
_PAIR = re.compile(r"`(\d{4})/(\d{1,2}|\*)`")


def _check(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'OK' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        _FAILURES.append(name)


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s)).strip().lower()


# ----------------------------------------------------------------------------------------------- emitted events
def emitted_events() -> list:
    """(source_type, event) for every event the registered parsers emit on the ws2 mock samples and on every twin
    storyline's raw records (seed 7). Parsers are called directly: no bus, no enrichment."""
    from parsers import get_parser  # noqa: PLC0415
    import scenario_registry as reg  # noqa: PLC0415

    payloads = list(json.loads((ROOT / "services" / "ws2-normalization" / "mocks" / "raw_samples.json")
                               .read_text(encoding="utf-8"))["samples"])
    for sdef in reg.ALL:
        payloads += [p for _spec, p in sdef.build(7)[0]]
    # generic_syslog is the catch-all parser; no mock sample or storyline names it, so one RFC 3164 line stands in.
    payloads.append({"source_type": "generic_syslog", "ingest_id": "ocsf-profile-generic-syslog",
                     "raw": "<38>Dec  3 10:00:00 edge-fw01 kernel: link eth1 up",
                     "meta": {"ip": "10.0.0.5", "sector": "common"}})
    out = []
    for p in payloads:
        parser = get_parser(p.get("source_type"))
        if parser is None:
            continue
        try:
            ev = parser.parse(copy.deepcopy(p))
        except Exception:  # noqa: BLE001 - a parse error is the parser test's business, not this one's
            continue
        if ev is not None:
            out.append((p["source_type"], ev))
    return out


def version_problems(events: list, want: str) -> list:
    return sorted({f"{st}: {ev.get('metadata', {}).get('version')!r}" for st, ev in events
                   if ev.get("metadata", {}).get("version") != want})


def undeclared_pairs(events: list, profile: dict) -> list:
    seen = {(ev["class_uid"], ev["activity_id"], st) for st, ev in events}
    return sorted(f"{c}/{a} ({st})" for c, a, st in seen
                  if str(a) not in profile["classes"].get(str(c), {}).get("activities", {}))


# ----------------------------------------------------------------------------------------------- deviations
def class_deviates(uid: str, c: dict) -> bool:
    return c["upstream_equivalent_uid"] != int(uid) or _norm(c["upstream_name"]) != _norm(c["fengarde_name"])


def deviations(profile: dict) -> set:
    """``{"1002/*", "3002/4", ...}``: a whole class (``/*``) or one activity whose meaning differs from upstream."""
    out = set()
    for uid, c in profile["classes"].items():
        if class_deviates(uid, c):
            out.add(f"{uid}/*")
            continue
        for aid, a in c["activities"].items():
            if _norm(c["upstream_activities"].get(aid, "")) != _norm(a["fengarde"]):
                out.add(f"{uid}/{aid}")
    return out


def _section(md: str, header: str) -> str:
    return md.split(header, 1)[1].split("\n## ", 1)[0] if header in md else ""


def declared_mismatches(profile: dict) -> set:
    """``{("6003/1", "opcua_audit"), ...}`` from the profile's ``source_mismatches``."""
    return {(m["pair"], m["source"]) for m in profile.get("source_mismatches", [])}


def documented_mismatches(md: str) -> set:
    return set(_MISMATCH_ROW.findall(_section(md, _MISMATCH_HEADER)))


def documented_deviations(md: str) -> set:
    if _DEV_HEADER not in md:
        return set()
    section = md.split(_DEV_HEADER, 1)[1].split("\n## ", 1)[0]
    return {f"{c}/{a}" for c, a in _PAIR.findall(section)}


# ----------------------------------------------------------------------------------------------- checks
def test_version(events: list) -> None:
    from shared import ocsf  # noqa: PLC0415
    want = PROFILE["ocsf_version"]
    _check(f"(a) shared.ocsf.OCSF_VERSION is the profile's ocsf_version ({want})",
           getattr(ocsf, "OCSF_VERSION", None) == want, str(getattr(ocsf, "OCSF_VERSION", None)))
    sources = {st for st, _ in events}
    from parsers import known_sources  # noqa: PLC0415
    missing = sorted(set(known_sources()) - sources)
    _check(f"(a) the sample set exercises every registered parser ({len(sources)} sources, {len(events)} events)",
           not missing, f"no sample for {missing}")
    bad = version_problems(events, want)
    _check(f"(a) every emitted event carries metadata.version {want}", not bad, str(bad[:5]))


def test_pairs(events: list) -> None:
    bad = undeclared_pairs(events, PROFILE)
    _check("(b) every emitted (class_uid, activity_id) is declared in contracts/ocsf-profile.json", not bad,
           str(bad[:8]))
    schema_classes = set(SCHEMA["properties"]["class_uid"]["enum"])
    _check("(b) the profile's classes are exactly the schema's class_uid enum",
           {int(k) for k in PROFILE["classes"]} == schema_classes,
           f"{sorted(int(k) for k in PROFILE['classes'])} vs {sorted(schema_classes)}")
    seen = {f"{ev['class_uid']}/{ev['activity_id']}" for _, ev in events}
    declared = {f"{c}/{a}" for c, v in PROFILE["classes"].items() for a in v["activities"]}
    unseen = sorted(declared - seen)
    print(f"      declared pairs not produced by the sample set (informational): {unseen}")


def test_deviations() -> None:
    dev = deviations(PROFILE)
    md = CLASSES_MD.read_text(encoding="utf-8")
    doc = documented_deviations(md)
    _check("(c) contracts/ocsf-classes.md lists exactly the deviations recomputed from the profile captions",
           doc == dev, f"missing {sorted(dev - doc)}, extra {sorted(doc - dev)}")
    section = md.split(_DEV_HEADER, 1)[1] if _DEV_HEADER in md else ""
    _check("(c) the deviation section names the OCSF version and the status_id gap",
           PROFILE["ocsf_version"] in section and "status_id" in section)
    expected = {"1002/*", "3003/*", "4002/*", "3002/4", "4001/6", "4001/7", "6005/1", "6005/2", "6005/3",
                "6005/4", "6005/5"}
    _check("(c) the recomputed set is the one measured against OCSF 1.10 on 2026-12-03 (change both together)",
           dev == expected, f"now {sorted(dev)}")
    mism = declared_mismatches(PROFILE)
    _check("(c) the per-source mismatch table lists exactly the profile's source_mismatches",
           bool(mism) and documented_mismatches(md) == mism,
           f"profile {sorted(mism)}, doc {sorted(documented_mismatches(md))}")
    declared = {f"{c}/{a}" for c, v in PROFILE["classes"].items() for a in v["activities"]}
    _check("(c) every source mismatch names a declared pair", {pr for pr, _ in mism} <= declared)
    gaps = _section(md, _GAPS_HEADER)
    _check("(c) the attribute-level gaps section names the undefined siem object and the S6b measurement",
           "`siem`" in gaps and "metadata.schema_version" in gaps and "#282" in gaps)


BANNED = re.compile(r"(?i)ocsf[- ](conformant|compliant)|(conformant|compliant) (to|with) ocsf|fully ocsf|\bvalid ocsf")


def test_wording() -> None:
    texts = {p: (ROOT / p).read_text(encoding="utf-8") for p in
             ("README.md", "SSOT.md", "docs/claims.yml", "contracts/ocsf-classes.md",
              "docs/guides/capabilities.md")}
    hits = [f"{p}: {m.group(0)}" for p, t in texts.items() for m in BANNED.finditer(t)]
    _check("(d) no public doc calls FENGARDE OCSF-conformant / compliant, or its events valid OCSF", not hits, str(hits))
    v = PROFILE["ocsf_version"]
    phrase = f"name OCSF {v} but do not yet validate against it"
    _check(f"(d) README and the claims register say '{phrase}'",
           phrase in re.sub(r"\s+", " ", texts["README.md"]) and phrase in re.sub(r"\s+", " ", texts["docs/claims.yml"]))
    _check("(d) the schema's metadata.version description names the profile version, not 1.1.0",
           v in SCHEMA["properties"]["metadata"]["properties"]["version"]["description"]
           and "1.1.0" not in SCHEMA["properties"]["metadata"]["properties"]["version"]["description"])


def test_negative(events: list) -> None:
    v = PROFILE["ocsf_version"]
    st, ev = events[0]
    stale = copy.deepcopy(ev)
    stale["metadata"]["version"] = "1.1.0"
    _check("(e) NEGATIVE: an event still saying 1.1.0 is caught", bool(version_problems([(st, stale)], v)))
    odd = copy.deepcopy(ev)
    odd["class_uid"], odd["activity_id"] = 4001, 3
    _check("(e) NEGATIVE: an undeclared pair (4001/3 Reset) is caught", bool(undeclared_pairs([(st, odd)], PROFILE)))
    _check("(e) NEGATIVE: 'stops producing valid OCSF' is caught, because it says that the events were valid",
           bool(BANNED.search("A parser stops producing valid OCSF")) and not BANNED.search("the output is invalid OCSF"))
    md = CLASSES_MD.read_text(encoding="utf-8")
    cut = "\n".join(line for line in md.split("\n") if "`3002/4`" not in line)
    _check("(e) NEGATIVE: a deviation table that lost the 3002/4 row no longer matches",
           documented_deviations(cut) != deviations(PROFILE))
    p2 = copy.deepcopy(PROFILE)
    p2["classes"]["3002"]["activities"]["4"]["fengarde"] = "Service Ticket Request"
    _check("(e) the deviation set comes from the captions: renaming 3002/4 to the upstream caption drops it",
           "3002/4" not in deviations(p2))
    cut = "\n".join(line for line in md.split("\n") if "`opcua_audit`" not in line)
    _check("(e) NEGATIVE: a mismatch table that lost the opcua_audit row no longer matches",
           documented_mismatches(cut) != declared_mismatches(PROFILE))


def main() -> int:
    events = emitted_events()
    test_version(events)
    test_pairs(events)
    test_deviations()
    test_wording()
    test_negative(events)
    print()
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        for f in _FAILURES:
            print(f"  - {f}")
        return 1
    print("all OCSF profile checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
