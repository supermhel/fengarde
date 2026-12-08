"""S7: every OpenSearch index WS-3 writes has a retention decision.

An index that no ISM policy matches grows without bound (docs/guides/sizing.md). This
derives the index names WS-3 can write (router.route() for every document shape,
the default tenant and a named tenant, plus the report index) and requires each
to be either

  * matched by an `ism_template.index_patterns` entry of a policy file in
    contracts/opensearch-mappings/ism-*.json, and that policy installed by
    infra/provision.sh, or
  * listed in EXEMPT below with a reason.

`incident-graphs*` and `entities*` were exempt while they were flat indices (an
age-based delete removes a WHOLE index). Since S7b they are day-bucketed and have
policies; the older flat indices must stay OUT of every policy pattern, which is
checked below. A stale exemption (the index is now covered, or no longer written)
fails the test, so the list cannot silently outlive its reason.

Zero-infra; no OpenSearch needed.  Run: python tools/test_ism_coverage.py
"""
from __future__ import annotations

import fnmatch
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "services" / "ws3-indexer"))
sys.path.insert(0, str(ROOT / "services"))

import canonical  # noqa: E402
import reporting  # noqa: E402
from router import route, template_for  # noqa: E402

MAPPINGS = ROOT / "contracts" / "opensearch-mappings"

# index-name glob -> why it has no ISM policy. Globs, matched like ism_template.
EXEMPT: dict[str, str] = {}

# Flat indices written before S7b. They hold live records, so no policy may ever match them.
LEGACY_FLAT = ("incident-graphs", "incident-graphs-acme", "incident-graphs-acme-corp", "entities", "entities-acme",
               "entities-acme-corp")

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def written_indices() -> set[str]:
    """Index names WS-3 writes, from the real router for each document shape."""
    names: set[str] = set()
    t = 1_700_000_000_000
    for tenant in (None, "acme"):
        tid = {"tenant_id": tenant} if tenant else {}
        sib = {"tenant": tenant} if tenant else {}
        for sector in ("bank", "datacenter", "common"):
            names.add(route({"time": t, "siem": {"sector": sector, "ingest_id": "e1", **sib}})[0])
        names.add(route({"alert_id": "a1", "time": t, **tid})[0])
        names.add(route({"incident_id": "i1", "first_seen": t, "member_alert_ids": ["a1"], **tid})[0])
        names.add(route({"incident_id": "i1", "nodes": [], "edges": [], **tid})[0])
        names.add(route({"entity_id": "u1", "entity_type": "user", **tid})[0])
    names.add(reporting._report_index())
    return names


def policy_patterns() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in sorted(MAPPINGS.glob("ism-*.json")):
        body = json.loads(f.read_text(encoding="utf-8"))["policy"]
        pats = [p for tpl in body.get("ism_template", []) for p in tpl.get("index_patterns", [])]
        out[f.stem[len("ism-"):]] = pats
    return out


def installed_by_provision() -> set[str]:
    sh = (ROOT / "infra" / "provision.sh").read_text(encoding="utf-8")
    m = re.search(r"for pol in ([^;]+?); do", sh)
    return set(m.group(1).split()) if m else set()


def main() -> int:
    names = written_indices()
    policies = policy_patterns()
    check(len(names) >= 10, f"expected at least 10 distinct written index names, got {sorted(names)}")

    # every policy file is installed, and every installed name has a file
    inst = installed_by_provision()
    check(inst == set(policies), f"infra/provision.sh installs {sorted(inst)} but policy files are {sorted(policies)}")

    covered_by: dict[str, str] = {}
    for n in sorted(names):
        hit = [p for p, pats in policies.items() if any(fnmatch.fnmatchcase(n, g) for g in pats)]
        ex = [g for g in EXEMPT if fnmatch.fnmatchcase(n, g)]
        if hit and ex:
            check(False, f"{n}: has policy {hit} AND an exemption {ex}; remove the stale exemption")
        elif not hit and not ex:
            check(False, f"{n}: WS-3 writes this index and no ISM policy matches it; add a policy or a reasoned exemption")
        elif len(hit) > 1:
            check(False, f"{n}: matched by several policies {hit} (ambiguous retention)")
        covered_by[n] = hit[0] if hit else "EXEMPT"

    for n in LEGACY_FLAT:
        hit = [p for p, pats in policies.items() if any(fnmatch.fnmatchcase(n, g) for g in pats)]
        check(not hit, f"{n}: a flat pre-S7b index with live records is matched by {hit}")

    # exemptions must still describe something WS-3 writes, and carry a reason
    for g, why in EXEMPT.items():
        check(any(fnmatch.fnmatchcase(n, g) for n in names), f"exemption {g!r} matches no index WS-3 writes; remove it")
        check(len(why.strip()) > 20, f"exemption {g!r} needs a real reason")

    # a new family added to router.template_for must be reachable from the samples above
    src = (ROOT / "services" / "ws3-indexer" / "router.py").read_text(encoding="utf-8")
    body = src.split("def template_for", 1)[1]
    for prefix in re.findall(r'startswith\("([^"]+)"\)', body):
        check(any(n.startswith(prefix) for n in names),
              f"router.template_for knows prefix {prefix!r} but no sample document routes there; "
              f"extend written_indices() so the new family is checked")
    check(all(template_for(n) != "unknown" for n in names if not n.startswith("reports-")),
          "a routed index has no template_for entry")

    # the policies keep their documented lifetimes (a typo here silently changes retention)
    expect_days = {"alerts-365d": 365, "incidents-365d": 365, "reports-365d": 365,
                   "events-common-90d": 90, "events-90d": 90, "events-400d-pci": 400,
                   "incident-graphs-365d": 365, "entities-365d": 365}
    for name, days in expect_days.items():
        pf = MAPPINGS / f"ism-{name}.json"
        if not pf.exists():
            check(False, f"policy file ism-{name}.json is missing")
            continue
        pol = json.loads(pf.read_text(encoding="utf-8"))["policy"]
        ages = [tr["conditions"]["min_index_age"] for s in pol["states"] for tr in s.get("transitions", [])
                if tr.get("state_name") == "delete"]
        check(ages == [f"{days}d"], f"{name}: delete transition {ages}, expected ['{days}d']")

    for name in ("entities-365d", "incident-graphs-365d"):
        check(canonical.REHOME_AFTER_DAYS < expect_days[name],
              f"{name}: canonical.REHOME_AFTER_DAYS ({canonical.REHOME_AFTER_DAYS}) must stay below the delete age")

    if FAILS:
        print(f"[FAIL] ism coverage: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print(f"[OK] ism coverage: {len(names)} written index names, "
          f"{sum(1 for v in covered_by.values() if v != 'EXEMPT')} covered by policy, "
          f"{sum(1 for v in covered_by.values() if v == 'EXEMPT')} exempt with reason; "
          f"{len(inst)} policies installed by provision.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
