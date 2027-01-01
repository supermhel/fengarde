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

The two retention tables an operator reads (docs/guides/sizing.md and docs/guides/homelab.md, register rows
ops-ism-policies and homelab-retention) must say what the policy files do: which index patterns belong to which
policy, its warm step and its delete age. So patterns swapped between two policy files fail here.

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

import md_tables  # noqa: E402  (this folder)
import canonical  # noqa: E402
import reporting  # noqa: E402
import seal  # noqa: E402
from router import route, template_for  # noqa: E402

MAPPINGS = ROOT / "contracts" / "opensearch-mappings"

# index-name glob -> why it has no ISM policy. Globs, matched like ism_template.
EXEMPT: dict[str, str] = {}

# Flat indices written before S7b. They hold live records, so no policy may ever match them.
LEGACY_FLAT = ("incident-graphs", "incident-graphs-acme", "incident-graphs-acme-corp", "entities", "entities-acme",
               "entities-acme-corp")

# The hardened fengarde_indexer role's index_patterns (infra/opensearch/hardened-entrypoint.sh), pinned.
# "seal-*" (ADR-013 WP-3): WS-3 writes seal-checkpoints-* and seal-receipts-*.
ROLE_PATTERNS = ["events*", "alerts*", "incidents*", "incident-members-*", "incident-graphs*", "reports*",
                 "entities*", "assets*", "seal-*"]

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
        names.add(route({"incident_id": "i1", "alert_id": "a1", "incident_day": t, **tid})[0])
        names.add(route({"entity_id": "u1", "entity_type": "user", **tid})[0])
        # ADR-013 WP-3: the sealer's checkpoints and receipts, named by seal.py
        cp: dict[str, object] = {
            "v": 1, "tenant_id": tenant or "default", "kind": "regular", "store": "local", "tree_size": 1,
            "prev_tree_size": 0, "time_ms": t, "root_hash": "0" * 64, "key_id": "0" * 16,
            "signature": "0" * 128, "consistency_proof": []}
        names.add(seal.checkpoint_doc(cp)[0])
        rc: dict[str, object] = {
            "v": 1, "tenant_id": tenant or "default", "tree_size": 1,
            "leaves": [{"leaf_kind": "doc", "doc_type": "event", "id": "e1", "sha256": "0" * 64, "leaf_index": 0}]}
        names.add(seal.receipt_docs(rc, t)[0][0])
    names.add(reporting._report_index())
    return names


def policy_patterns() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in sorted(MAPPINGS.glob("ism-*.json")):
        body = json.loads(f.read_text(encoding="utf-8"))["policy"]
        pats = [p for tpl in body.get("ism_template", []) for p in tpl.get("index_patterns", [])]
        out[f.stem[len("ism-"):]] = pats
    return out


def lifecycle(policy: dict) -> str:
    """A policy file in the words of the sizing.md table, `hot 7d → warm (...) → **delete at 90d**`."""
    states = {s["name"]: s for s in policy["states"]}
    parts: list[str] = []
    name = policy["default_state"]
    for _ in states:
        did = [f"`force_merge` {a['force_merge']['max_num_segments']} segment" if "force_merge" in a
               else " + ".join(f"`{k}`" for k in a) for a in states[name].get("actions", [])]
        nxt = states[name].get("transitions", [])
        if not nxt:
            return " → ".join(parts) if did == ["`delete`"] else f"ends in state {name!r} with {did}"
        age, to = nxt[0]["conditions"]["min_index_age"], nxt[0]["state_name"]
        parts.append(name + (f" {age}" if to != "delete" else "") + (f" ({' + '.join(did)})" if did else ""))
        if to == "delete":
            parts.append(f"**delete at {age}**")
        name = to
    return "never deletes"


def doc_rows(page: str, *header: str) -> list[list[str]]:
    found = [t.rows for t in md_tables.tables((ROOT / page).read_text(encoding="utf-8")) if t.header == list(header)]
    check(len(found) == 1, f"{page}: expected one table {' | '.join(header)!r}, found {len(found)}")
    return found[0] if found else []


def code(cell: str) -> list[str]:
    """The names in a cell; `alerts-<tenant>-*` only explains the pattern next to it."""
    return [c for c in re.findall(r"`([^`]+)`", cell) if "<" not in c]


def check_retention_tables(policies: dict[str, list[str]]) -> None:
    bodies = {name: json.loads((MAPPINGS / f"ism-{name}.json").read_text(encoding="utf-8"))["policy"] for name in policies}
    page = "docs/guides/sizing.md"
    said: dict[str, list[str]] = {}
    for pats, files, life in doc_rows(page, "Index pattern", "Policy file", "Lifecycle"):
        name = files.strip("`").removeprefix("ism-").removesuffix(".json")
        said[name] = sorted(said.get(name, []) + code(pats))
        want = lifecycle(bodies[name]) if name in bodies else "no such policy file"
        check(life.startswith(want), f"{page}: {files} is said to do {life[:80]!r}, the file does {want!r}")
    check(said == {k: sorted(v) for k, v in policies.items()},
          f"{page}: patterns per policy {said} differ from the policy files {policies}")
    page = "docs/guides/homelab.md"
    listed: list[str] = []
    for pats, names, after in doc_rows(page, "Index pattern", "Policy", "Deleted after"):
        for pat in code(pats):
            listed.append(pat)
            hit = [k for k, v in policies.items() if pat in v]
            check(len(hit) == 1 and fnmatch.fnmatchcase(hit[0], names.strip("`")),
                  f"{page}: {pat} is said to have policy {names}, the policy files say {hit}")
            for k in hit:
                want = lifecycle(bodies[k]).rsplit(" ", 1)[-1].rstrip("d*")
                check(after.split()[:2] == [want, "days"], f"{page}: {pat} is said to go after {after!r}, {k} says {want} days")
    every = sorted(p for v in policies.values() for p in v)
    check(sorted(listed) == every, f"{page}: the retention table lists {sorted(listed)}, the policy files have {every}")


def hardened_indexer_patterns() -> list[str]:
    """index_patterns of the fengarde_indexer role that hardened-entrypoint.sh writes into roles.yml."""
    sh = (ROOT / "infra" / "opensearch" / "hardened-entrypoint.sh").read_text(encoding="utf-8")
    block = sh.split("\nfengarde_indexer:\n  reserved: false\n  description:", 1)
    m = re.search(r"index_patterns:\s*\[([^\]]*)\]", block[1]) if len(block) == 2 else None
    return re.findall(r'"([^"]+)"', m.group(1)) if m else []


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

    # S7b follow-up F5: every written index also gets exactly one index template (mapping +
    # shard count), the one router.template_for names, and provision.sh installs every template file.
    templates = {f.stem: json.loads(f.read_text(encoding="utf-8")) for f in sorted(MAPPINGS.glob("*.json"))
                 if not f.stem.startswith("ism-")}
    for n in sorted(names):
        hit = [t for t, tb in templates.items()
               if any(fnmatch.fnmatchcase(n, g) for g in tb.get("index_patterns", []))]
        check(len(hit) == 1, f"{n}: matched by index templates {hit}, expected exactly one")
        if len(hit) == 1:
            if not n.startswith("reports-"):
                check(hit[0] == template_for(n), f"{n}: template {hit[0]} but router.template_for says {template_for(n)}")
            settings = templates[hit[0]].get("template", {}).get("settings", {})
            check(settings.get("number_of_shards") == 1, f"{hit[0]}: number_of_shards must be 1, got {settings}")
    # A template applies only at creation, but a flat tenant index re-created later (rollback, restore) must
    # not take a day-bucket template: the patterns are the ISM two-dot ones (review of #293, finding 4).
    for n in LEGACY_FLAT:
        hit = [t for t, tb in templates.items() if any(fnmatch.fnmatchcase(n, g) for g in tb.get("index_patterns", []))]
        check(not hit, f"{n}: a flat pre-S7b index matched by index template {hit}")
    for fam in ("entities", "incident-graphs"):
        check(templates.get(fam, {}).get("index_patterns") == policies.get(f"{fam}-365d"),
              f"{fam}: index template patterns {templates.get(fam, {}).get('index_patterns')} differ from the ISM "
              f"patterns {policies.get(f'{fam}-365d')}")
    tm = re.search(r"for tmpl in ([^;]+?); do", (ROOT / "infra" / "provision.sh").read_text(encoding="utf-8"))
    tmpl_inst = set(tm.group(1).split()) if tm else set()
    check(tmpl_inst == set(templates),
          f"infra/provision.sh installs templates {sorted(tmpl_inst)} but template files are {sorted(templates)}")

    # S7b follow-up F4: under the hardened profile WS-3 is fengarde_indexer, so every index it
    # writes (and the flat pre-S7b ones it still reads and updates) must match a role pattern.
    role_patterns = hardened_indexer_patterns()
    check(bool(role_patterns), "no fengarde_indexer index_patterns found in infra/opensearch/hardened-entrypoint.sh")
    for n in sorted(names) + list(LEGACY_FLAT):
        check(any(fnmatch.fnmatchcase(n, g) for g in role_patterns),
              f"{n}: WS-3 writes this index but the hardened fengarde_indexer role patterns {role_patterns} miss it")
    # ...and the role is pinned, so it cannot be widened silently (review of #293, finding 1): the exact list,
    # no catch-all, no system index (.opendistro_security, .plugins-*), and every pattern names something WS-3
    # writes or reads, or an index a contract template creates (`assets`, provisioned from assets.json).
    check(role_patterns == ROLE_PATTERNS,
          f"fengarde_indexer index_patterns changed: {role_patterns}, pinned {ROLE_PATTERNS}; "
          f"update ROLE_PATTERNS only with a reason")
    template_names = {g for tb in templates.values() for g in tb.get("index_patterns", []) if "*" not in g}
    for g in role_patterns:
        check(g.strip("*") != "" and not g.startswith("."),
              f"fengarde_indexer pattern {g!r} is a catch-all or a system index")
        check(any(fnmatch.fnmatchcase(n, g) for n in sorted(names) + list(LEGACY_FLAT) + sorted(template_names)),
              f"fengarde_indexer pattern {g!r} matches no index WS-3 writes or reads, nor a template's index")

    # the policies keep their documented lifetimes (a typo here silently changes retention)
    expect_days = {"alerts-365d": 365, "incidents-365d": 365, "incident-members-365d": 365, "reports-365d": 365,
                   "events-common-90d": 90, "events-90d": 90, "events-400d-pci": 400,
                   "incident-graphs-365d": 365, "entities-365d": 365, "seal-400d": 400}
    for name, days in expect_days.items():
        pf = MAPPINGS / f"ism-{name}.json"
        if not pf.exists():
            check(False, f"policy file ism-{name}.json is missing")
            continue
        pol = json.loads(pf.read_text(encoding="utf-8"))["policy"]
        ages = [tr["conditions"]["min_index_age"] for s in pol["states"] for tr in s.get("transitions", [])
                if tr.get("state_name") == "delete"]
        check(ages == [f"{days}d"], f"{name}: delete transition {ages}, expected ['{days}d']")

    for name in ("entities-365d", "incident-graphs-365d", "incidents-365d"):
        check(canonical.REHOME_AFTER_DAYS < expect_days[name],
              f"{name}: canonical.REHOME_AFTER_DAYS ({canonical.REHOME_AFTER_DAYS}) must stay below the delete age")

    check_retention_tables(policies)

    if FAILS:
        print(f"[FAIL] ism coverage: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        return 1
    print(f"[OK] ism coverage: {len(names)} written index names, "
          f"{sum(1 for v in covered_by.values() if v != 'EXEMPT')} covered by policy, "
          f"{sum(1 for v in covered_by.values() if v == 'EXEMPT')} exempt with reason; "
          f"{len(inst)} policies and {len(tmpl_inst)} index templates installed by provision.sh; "
          f"hardened fengarde_indexer role pinned and covers every written and flat index; "
          f"record-family templates use the ISM two-dot patterns; "
          f"the retention tables in sizing.md and homelab.md say what the policy files do")
    return 0


if __name__ == "__main__":
    sys.exit(main())
