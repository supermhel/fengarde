---
date: 2026-12-01
area: [console, causal-keys]
prs: [222, 220]
migrated: true
---
# Console edge/link evidence panel (roadmap B5 = ADR-012 WP 9, 2026-12-01, branch wp/b5-console-edge-view, merged as PR #222, the replacement of PR #220)

Moved verbatim from `SSOT.md` section 1 (old line 27) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Console edge/link evidence panel (roadmap B5 = ADR-012 WP 9, 2026-12-01, branch `wp/b5-console-edge-view`, merged as PR #222, the replacement of PR #220)** | The incident view's graph is titled "Typed entity graph with event-time evidence" (DE "Typisierter Entitätsgraph mit Ereigniszeit-Belegen"; was "Causal graph" / "Kausalgraph"). Every edge is clickable and keyboard-reachable; a new list under the graph shows the ADR-012 `links`. The panel shows kind in ADR-012's vocabulary (derived in `services/ws7-dashboard/app/src/lib/evidence.ts`: causal only for an accepted key basis, order forward (or a tie on process_tree), scope trust `observed`; `asserted` caps at key-linked; agent sessions always "declared by the agent"; entity edges always entity-linked; a path through an entity edge is at best time-ordered), basis, hashed keys (8 of 16 hex), the ADR-011 interval, scope trust, order and a "not causal because ..." list, DE and EN. WS-3's `GET /incidents/{id}/graph` adds `keys` and `from/to_alert_ids` to each link in the RESPONSE only (`graph_links.py`); no bus or stored-doc change. New demo scenario `keyed` (`tools/build_keyed_fixtures.py`: twin storyline `endpoint_macro_c2`, real pipeline, scope asserted by default, so 16 links show as key-linked, none causal). **Proven (zero infra):** `evidence.test.ts` (16 cases incl. asserted scope, entity-edge path, conflict order, declared agent key), `test_graph_links.py` (6, real HTTP), `test_build_keyed_fixtures.py`, `test_build_ai_ot_fixtures.py` unchanged-green, `tools/console_e2e/demo.mjs` 59/59 on the rebuilt `docs/demo`. **Not proven:** `check.mjs`'s new read-only panel checks need the live stack and were not run; no live incident with links exists unless keyed Sysmon/Zeek/Suricata data is ingested. The project page `docs/index.html` still says "causal graph" (not edited here). |
