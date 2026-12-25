"""tools/build_keyed_fixtures.py: the demo's key-linked scenario comes from the real pipeline and is not stale.

Zero infra. Builds the fixture in-process and asserts (a) what the console's link panel relies on: incidents with
ADR-012 process_tree and same_process links, every link naming its hashed keys and member alerts (WS-3's graph route), every key and
link at the shipped-default scope trust ``asserted`` (so the console can never show one as causal), no "causal"
wording anywhere in a link; and (b) that the committed fixtures-keyed.json equals a fresh build apart from wall-clock
stamps, so a parser, rule, ws8 or twin change without regenerating fails here.

Run: python tools/test_build_keyed_fixtures.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import build_keyed_fixtures as b  # noqa: E402
from test_build_ai_ot_fixtures import strip  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def main() -> int:
    fx = b.build()
    check(fx["meta"]["scenario"] == "keyed" and fx["meta"]["aiBackend"] == "stub", f"meta {fx['meta']}")
    linked = {iid: g for iid, g in fx["graph"].items() if g and g.get("links")}
    counts = [(i, len(g.get("links") or [])) for i, g in fx["graph"].items()]
    check(len(linked) >= 1, f"at least one incident must carry links, got {counts}")
    n_links = 0
    bases: set = set()
    for iid, g in linked.items():
        check(g.get("links_truncated") is False, f"{iid}: links_truncated must be false")
        for lk in g["links"]:
            n_links += 1
            bases.add(lk["basis"])
            check(lk["basis"] in ("process_tree", "same_process"), f"{iid}: unexpected basis {lk['basis']}")
            check(lk["trust"] == "asserted", f"{iid}: shipped default must be asserted, got {lk['trust']}")
            check(lk["order"] in ("forward", "concurrent", "conflict", "unordered"), f"{iid}: order {lk['order']}")
            check(lk.get("keys"), f"{iid}: WS-3 must name the key behind {lk['from_event_id']} -> {lk['to_event_id']}")
            check(lk.get("from_alert_ids") and lk.get("to_alert_ids"), f"{iid}: alert ids missing on {lk}")
            for k in lk.get("keys") or []:
                check(re.fullmatch(r"[0-9a-f]{16}", k["h"] or "") is not None, f"{iid}: key is not a 16-hex digest: {k}")
                to_role = "self" if lk["basis"] == "same_process" else "parent"
                check(k["ns"] == "proc" and k["from_role"] == "self" and k["to_role"] == to_role, f"{iid}: roles {k}")
                check(k["from_trust"] == "asserted" and k["to_trust"] == "asserted", f"{iid}: key trust {k}")
            check("causal" not in json.dumps(lk), f"{iid}: a link must carry no causal wording: {lk}")
    check(bases == {"process_tree", "same_process"}, f"the demo must show both process bases, got {sorted(bases)}")
    alerts = [h["_source"] for h in fx["alerts"]["hits"]["hits"]]
    keyed = [a for a in alerts if a.get("causal_keys")]
    check(keyed and all(k["scope_trust"] == "asserted" for a in keyed for k in a["causal_keys"]),
          "every key on the alerts must be asserted (FENGARDE_WS1_DIRECT unset)")

    # roadmap S10: the incident drafts name each link's ADR-012 kind and never say causal for an asserted link
    for iid, g in linked.items():
        for lg in ("en", "de"):
            body = (fx["incidentReport"].get(f"{iid}|{lg}") or {}).get("body") or ""
            check(body.count("— key-linked (") == len(g["links"]),
                  f"{iid} {lg}: the incident draft must name every link key-linked ({len(g['links'])})")
            check(not re.search(r"causal|kausal", body, re.IGNORECASE), f"{iid} {lg}: the incident draft says causal")

    committed = json.loads(b.OUT.read_text(encoding="utf-8"))
    check(strip(committed) == strip(fx), f"{b.OUT.name} is stale: rerun python tools/build_keyed_fixtures.py")

    if FAILS:
        print("[FAIL] build_keyed_fixtures:", *FAILS, sep="\n  - ")
        return 1
    print(f"[OK] build_keyed_fixtures: {len(linked)} incidents with {n_links} process_tree and same_process links, "
          f"every link keyed and asserted (never causal), fixture current")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
