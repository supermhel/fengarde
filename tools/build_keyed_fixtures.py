"""Builds the demo console's THIRD scenario (key-linked process tree, generated, not recorded) from REAL pipeline code.

    python tools/build_keyed_fixtures.py            # writes services/ws7-dashboard/app/src/demo/fixtures-keyed.json

Why it exists: the console's edge/link evidence panel (ADR-012 WP 9) needs an incident whose member alerts share an
ADR-012 key, and neither the recorded lab scenario nor the AI-to-OT chain has one. This scenario shows such links.

What is real and what is generated (docs/guides/console-demo.md says the same, in prose):

  * INPUT is synthetic and builder-authored: the evaluation twin's keyed storyline ``endpoint_macro_c2``
    (eval/twin/storyline_endpoint_macro_c2.py, seed 7: Sysmon-shaped process records whose ProcessGuid /
    ParentProcessGuid the builder wrote). No real Sysmon capture exists in this repository (ADR-012).
  * EVERYTHING AFTER THE INPUT is the production code, run exactly as tools/build_ai_ot_fixtures.py runs it
    (WS-2 -> WS-4 -> WS-5 stub -> WS-8 -> WS-9 -> WS-3, answers fetched from the real WS-3 HTTP handler). The links
    and the hashed keys the panel shows come from WS-8's incident.graph and WS-3's graph route.
  * Scope trust is the SHIPPED DEFAULT: no record carries a per-sender credential (``siem.sender.auth``,
    ADR-012 S2), so every key and link is ``asserted`` and the console must say "key-linked, not causal". This
    script does not configure an ``observed`` run; that needs real per-sender credentials no demo can honestly show.
  * Per-alert reports and NIS2 drafts are not built (``alert_reports=False``); the incident report and evidence
    package are. Inventory, users, audit and service health come from the recorded lab scenario, unchanged.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
os.environ.pop("FENGARDE_WS1_DIRECT", None)  # the shipped default: scope asserted (set before ws4 is imported/run)

import build_ai_ot_fixtures as base  # noqa: E402

STORYLINE = "endpoint_macro_c2"
SEED = 7
OUT = base.ROOT / "services" / "ws7-dashboard" / "app" / "src" / "demo" / "fixtures-keyed.json"
META = {
    "scenario": "keyed", "attacker": "wks-leg-12",
    "timeScale": 12,
    "note": ("Synthetic key-linked process tree: the evaluation twin's keyed storyline endpoint_macro_c2 (seed 7, "
             "builder-authored Sysmon-shaped records) run through the real WS-2/4/5/8/9/3 code in-process. Scope trust "
             "is the shipped default (asserted), so no link is causal. Not recorded from a live stack, not a real attack."),
}


def raw_payloads() -> list[dict]:
    import scenario_registry  # eval/twin (on sys.path via build_ai_ot_fixtures)
    payloads, _sensors, _notes, _baseline = scenario_registry.get(STORYLINE).build(SEED)
    out = []
    for _spec, p in payloads:
        p = json.loads(json.dumps(p))
        p["meta"]["tenant_id"] = base.TENANT
        out.append(p)
    return out


def build() -> dict:
    return base.build(payloads=raw_payloads(), meta=dict(META), alert_reports=False)


def main() -> None:
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else OUT
    fx = build()
    out.write_text(json.dumps(fx), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size // 1024} KB)")
    for iid, g in fx["graph"].items():
        links = (g or {}).get("links") or []
        trusts = sorted({lk.get("trust") for lk in links})
        print(f"  incident {iid}: {len(g['nodes'])} nodes, {len(g['edges'])} edges, {len(links)} links, trust {trusts}")


if __name__ == "__main__":
    main()
