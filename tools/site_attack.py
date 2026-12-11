"""The facts behind the site's ATT&CK page (/attack), read from committed repo files only.

Used by tools/build_site.py; nothing here is typed in by hand.

Sources:
  contracts/rules/*.yml                 which rule claims which technique (its `mitre:` block)
  eval/SCORECARD.md                     the per-technique table: end-to-end column (storyline steps where the
                                        technique FIRED, or **NOT EXERCISED END-TO-END**) and `verified`
  eval/adversarial/technique_waivers.yaml   dated waivers (`unexercised`) and rules with no technique
                                        (`no_technique`), each with its reason
  tools/check_rule_producers.py         FIXTURES: one real record per parser. A parser "feeds" a rule when one
                                        of its fixture events, parsed and enriched, satisfies the rule's field
                                        tests the way that gate checks them (equality selections plus the
                                        fields it needs to count, per way the condition can be true)

Status of a technique (never anything else):
  fired     the scorecard's end-to-end cell is "yes: <storyline/step>, ..."
  waived    the cell is NOT EXERCISED END-TO-END and every rule tagging it is on the waiver list
  notex     the cell is NOT EXERCISED END-TO-END: measured only on the rules' own producer fixtures

What "fired" rests on: tools/generate_scorecard.py fills the end-to-end cell from each storyline step's
DECLARED `expected_rules`. It means the rule fired there only because the gate's oracle-consistency check
counts declared rules that did not fire (the scorecard's `decorative_expectations` row) and that count is 0.
So this module reads that row and fails when it is missing or above 0, rather than show a declared
expectation as firing.

Drift fails the build (errors returned to build_site, so --check exits 1):
  - a technique a rule claims has no scorecard row, or a scorecard row no rule claims;
  - the scorecard's rule count for a technique differs from the rule files;
  - the scorecard's tactic set for a technique differs from the tactics in the rules' `mitre:` blocks;
  - an end-to-end cell is neither "yes: ..." nor the NOT EXERCISED flag;
  - the scorecard's decorative_expectations count is missing or above 0;
  - a waiver (`unexercised` or `no_technique`) names a rule that does not exist, or is not "YYYY-MM-DD reason";
  - a `no_technique` entry names a rule that now has a `mitre:` block (stale entry);
  - a rule without a `mitre:` block has no `no_technique` reason;
  - a rule's `mitre:` is a list with more than one entry (the page shows one technique per rule).
"""
from __future__ import annotations

import contextlib
import io
import re
import sys
from pathlib import Path

import yaml

SCORECARD = Path("eval/SCORECARD.md")
WAIVERS = Path("eval/adversarial/technique_waivers.yaml")
RULES = Path("contracts/rules")
# framework value in a rule's mitre block -> page section; order is the page order
FRAMEWORKS = ("attack", "attack-ics", "atlas")
NOT_EXERCISED = "**NOT EXERCISED END-TO-END**"
TECH_HEAD = "## Per-technique coverage"
DECORATIVE_ROW = "| decorative_expectations (all storylines) |"
WAIVER_RE = re.compile(r"(\d{4}-\d{2}-\d{2})\s+(.+)", re.S)
TECH_ID_RE = re.compile(r"(?:AML\.)?T\d{4}(?:\.\d{3})?")
# libyaml when present: the same safe loader, much faster on the rule files
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _load_yaml(text: str):
    return yaml.load(text, Loader=_LOADER)  # noqa: S506 -- a safe loader, C or pure Python


def technique_url(framework: str, tid: str) -> str:
    """Plain link target for a technique id (a link, never a load)."""
    if framework == "atlas":
        return f"https://atlas.mitre.org/techniques/{tid}"
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def decorative_expectations(text: str, errors: list[str]) -> None:
    """The end-to-end column lists DECLARED steps; they are firing only while this count is 0."""
    for line in text.splitlines():
        if line.startswith(DECORATIVE_ROW):
            cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
            if len(cells) < 2 or not cells[1].isdigit():
                errors.append(f"{SCORECARD}: decorative_expectations value {cells[1:2]} is not a count")
            elif int(cells[1]) > 0:
                errors.append(f"{SCORECARD}: decorative_expectations is {cells[1]}: a storyline step declares a "
                              "rule that did not fire there, so the end-to-end column (built from declared "
                              "expected_rules) no longer means fired; fix the storyline or its rule before "
                              "this page can show FIRED END-TO-END")
            return
    errors.append(f"{SCORECARD}: row '{DECORATIVE_ROW}' not found; without it the end-to-end column cannot be "
                  "shown as measured firing (renamed? update tools/site_attack.py)")


def scorecard_rows(root: Path, errors: list[str]) -> dict[tuple[str, str], dict]:
    text = (root / SCORECARD).read_text(encoding="utf-8")
    decorative_expectations(text, errors)
    start = text.find(TECH_HEAD)
    if start < 0:
        errors.append(f"{SCORECARD}: section '{TECH_HEAD}' not found (renamed? update tools/site_attack.py)")
        return {}
    rows: dict[tuple[str, str], dict] = {}
    for line in text[start:].splitlines()[1:]:
        if line.startswith("## "):
            break
        if not line.startswith("| ") or line.startswith("| technique") or line.startswith("|---"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
        if len(cells) != 9:
            errors.append(f"{SCORECARD}: per-technique row has {len(cells)} cells, expected 9: {line[:80]!r}")
            continue
        tid, fw, tactic, n_rules, verified, _lost, e2e, _blind, _control = cells
        m = re.match(r"(\d+)", n_rules)
        if e2e.startswith("yes: "):
            steps = [s.strip() for s in e2e[5:].split(",") if s.strip()]
            fired = True
        elif e2e == NOT_EXERCISED:
            steps, fired = [], False
        else:
            errors.append(f"{SCORECARD}: {tid}: end-to-end cell is neither 'yes: ...' nor {NOT_EXERCISED}")
            continue
        rows[(fw, tid)] = {"tactic": tactic, "n_rules": int(m.group(1)) if m else -1,
                           "verified": verified, "fired": fired, "steps": steps}
    if not rows:
        errors.append(f"{SCORECARD}: no per-technique rows found")
    return rows


def waivers(root: Path, rule_stems: set[str], errors: list[str]) -> tuple[dict, dict]:
    doc = _load_yaml((root / WAIVERS).read_text(encoding="utf-8")) or {}
    unex: dict[str, dict] = {}
    for stem, text in sorted((doc.get("unexercised") or {}).items()):
        m = WAIVER_RE.fullmatch(" ".join(str(text).split()))
        if stem not in rule_stems:
            errors.append(f"{WAIVERS}: unexercised waiver for '{stem}', which is not a rule in {RULES}")
        if not m:
            errors.append(f"{WAIVERS}: unexercised waiver for '{stem}' is not 'YYYY-MM-DD reason'")
            continue
        unex[stem] = {"date": m.group(1), "reason": m.group(2)}
    notech: dict[str, dict] = {}
    for stem, text in sorted((doc.get("no_technique") or {}).items()):
        m = WAIVER_RE.fullmatch(" ".join(str(text).split()))
        if stem not in rule_stems:
            errors.append(f"{WAIVERS}: no_technique entry for '{stem}', which is not a rule in {RULES}")
        if not m:
            errors.append(f"{WAIVERS}: no_technique entry for '{stem}' is not 'YYYY-MM-DD reason'")
            continue
        notech[stem] = {"date": m.group(1), "reason": m.group(2)}
    return unex, notech


_EVENTS: dict[str, list[dict]] | None = None


def _producer_events() -> dict[str, list[dict]]:
    """display parser name -> flattened, enriched events of its producer fixture (same pipeline as the
    anti-dormancy gate, tools/check_rule_producers.py). The fixtures and parsers are code, not files of the
    tree being built, so one parse per process is enough."""
    global _EVENTS
    if _EVENTS is None:
        _EVENTS = _load_producer_events()
    return _EVENTS


def _load_producer_events() -> dict[str, list[dict]]:
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    # The parsers' import-time notices (e.g. the GeoIP sample-map warning) are about running a pipeline,
    # not about the site; keep them out of the generator's output.
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        import check_rule_producers as crp  # imports the ws2 parsers and the ws4 condition grammar

        return _parse_fixtures(crp)


def _parse_fixtures(crp) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for source_type, raws in crp.FIXTURES.items():
        parser = crp._REGISTRY.get(source_type)
        if parser is None:
            continue
        name = type(parser).__name__
        name = name[:-len("Parser")] if name.endswith("Parser") else name
        evs = out.setdefault(name, [])
        for raw in raws:
            ev = parser.parse({"source_type": source_type, **raw})
            if ev is not None:
                evs.append(crp.flatten(crp.enrich(ev)))
    return out


def feeds(rule_doc: dict, events: dict[str, list[dict]]) -> list[str]:
    import check_rule_producers as crp

    alts = crp.rule_alternatives(rule_doc)
    hit = set()
    for name, evs in events.items():
        for eq, paths in alts:
            if any(crp._event_matches(e, eq) and all(p in e for p in paths) for e in evs):
                hit.add(name)
                break
    return sorted(hit, key=str.lower)


def model(root: Path, errors: list[str]) -> dict:
    files = sorted((root / RULES).glob("*.yml"))
    docs = {f.stem: (_load_yaml(f.read_text(encoding="utf-8")) or {}) for f in files}
    rows = scorecard_rows(root, errors)
    unex, notech = waivers(root, set(docs), errors)
    events = _producer_events()

    techs: dict[tuple[str, str], dict] = {}
    untagged = []
    for stem, doc in docs.items():
        m = doc.get("mitre")
        if isinstance(m, list):
            if len(m) > 1:
                errors.append(f"contracts/rules/{stem}.yml: mitre is a list of {len(m)} entries; this page shows "
                              "one technique per rule (split the rule, or extend tools/site_attack.py)")
            m = m[0] if m else None
        if m and not isinstance(m, dict):
            errors.append(f"contracts/rules/{stem}.yml: mitre block is not a mapping")
            continue
        if m and m.get("technique") and stem in notech:
            errors.append(f"{WAIVERS}: no_technique entry for '{stem}' is stale: the rule now has a mitre block")
        if not m or not m.get("technique"):
            if stem not in notech:
                errors.append(f"contracts/rules/{stem}.yml: no mitre block and no no_technique reason in {WAIVERS}")
            untagged.append({"file": stem + ".yml", "title": str(doc.get("title", stem)),
                             **notech.get(stem, {"date": "", "reason": ""})})
            continue
        fw = str(m.get("framework") or "attack")
        tid = str(m["technique"])
        if fw not in FRAMEWORKS:
            errors.append(f"contracts/rules/{stem}.yml: mitre.framework '{fw}' is not one of {FRAMEWORKS}")
            continue
        if not TECH_ID_RE.fullmatch(tid):
            errors.append(f"contracts/rules/{stem}.yml: technique '{tid}' is not a technique id")
            continue
        t = techs.setdefault((fw, tid), {"framework": fw, "id": tid, "tactics": set(), "rules": []})
        t["tactics"].add(str(m.get("tactic") or ""))
        t["rules"].append({
            "file": stem + ".yml", "title": str(doc.get("title", stem)),
            "level": str(doc.get("level", "")).lower(), "experimental": doc.get("status") == "experimental",
            "companion": bool((doc.get("siem") or {}).get("companion_of")),
            "waiver": unex.get(stem), "feeds": feeds(doc, events),
        })

    for key in sorted(set(techs) - set(rows)):
        errors.append(f"{SCORECARD}: no per-technique row for {key[1]} ({key[0]}), which a rule claims "
                      "(scorecard stale against contracts/rules)")
    for key in sorted(set(rows) - set(techs)):
        errors.append(f"{SCORECARD}: per-technique row {key[1]} ({key[0]}) is claimed by no rule in contracts/rules")

    out = []
    for key in sorted(techs, key=lambda k: (FRAMEWORKS.index(k[0]), _sort_id(k[1]))):
        t, row = techs[key], rows.get(key)
        if row is None:
            continue
        if row["n_rules"] != len(t["rules"]):
            errors.append(f"{SCORECARD}: {key[1]} lists {row['n_rules']} rule(s), contracts/rules has "
                          f"{len(t['rules'])} (scorecard stale)")
        if set(row["tactic"].split("/")) != t["tactics"]:
            errors.append(f"{SCORECARD}: {key[1]} tactic '{row['tactic']}', the rules' mitre blocks say "
                          f"'{'/'.join(sorted(t['tactics']))}' (scorecard stale)")
        t["rules"].sort(key=lambda r: r["file"])
        if row["fired"]:
            status = "fired"
        elif all(r["waiver"] for r in t["rules"]):
            status = "waived"
        else:
            status = "notex"
        out.append({**t, "tactic": row["tactic"], "verified": row["verified"], "steps": row["steps"],
                    "status": status, "url": technique_url(key[0], key[1]),
                    "feeds": sorted({p for r in t["rules"] for p in r["feeds"]}, key=str.lower),
                    "tactics": sorted(t["tactics"])})
    counts = {
        "at_total": len(out),
        "at_enterprise": sum(t["framework"] == "attack" for t in out),
        "at_ics": sum(t["framework"] == "attack-ics" for t in out),
        "at_atlas": sum(t["framework"] == "atlas" for t in out),
        "at_fired": sum(t["status"] == "fired" for t in out),
        "at_notex": sum(t["status"] == "notex" for t in out),
        "at_waived": sum(t["status"] == "waived" for t in out),
        "at_untagged": len(untagged),
    }
    return {"techniques": out, "untagged": untagged, "counts": counts}


def _sort_id(tid: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", tid))
