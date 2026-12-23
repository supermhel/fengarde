"""End-to-end integration smoke test over a single shared (memory) bus.

Pipes WS-1 -> WS-2 -> WS-4 -> WS-3 (and, ADR-013 WP-3, WS-3 -> WS-10 -> WS-3 sealing) to prove the frozen contracts compose:
collectors emit raw -> normalization emits valid OCSF -> detection scores &
alerts -> indexer routes to the right indices. Zero infrastructure.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
os.environ["BUS_BACKEND"] = "memory"
# The tenant allow-list is enforced for the whole run: the deployment's tenant is
# `acme` and `default` is not listed, so anything of acme that lost its tenant on
# the way would be refused and fail the run.
os.environ["TENANT_ID"] = "acme"
os.environ["FENGARDE_TENANTS"] = "acme"

# shared lib
sys.path.insert(0, str(SERVICES))
from shared.bus import Bus  # noqa: E402

bus = Bus()

# Survival floor for SUPPORTED seeds (see SURVIVAL_FLOOR below): a pipeline
# regression that kills 1 in 5 of the events it is supposed to handle must
# fail the gate loudly, not report a green "at least one event made it".
SURVIVAL_FLOOR = 0.8


def _import(ws_dir, mod="main"):
    p = str(SERVICES / ws_dir)
    if p not in sys.path:
        sys.path.insert(0, p)
    import importlib
    # ensure the right service dir wins for ambiguous module names
    sys.path.remove(p)
    sys.path.insert(0, p)
    return importlib.import_module(mod)


def main():
    fails = []

    # WS-1: produce raw.events from mocks. Spy on produce() so we know the
    # EXACT seed set (the mock corpus deliberately includes sources WS-2 has
    # no parser for -- snmp/netflow_ipfix -- and RFC 5424 syslog lines that
    # the RFC 3164-only generic_syslog catch-all dead-letters; those seeds
    # are legitimately unsupported by the current pipeline and must not be
    # counted against it, but they MUST be reported, not hidden in a pass).
    produced_raw: list[dict] = []
    _orig_produce = bus.produce

    produced: dict[str, int] = {}

    def _spy_produce(topic, key=None, payload=None):
        produced[topic] = produced.get(topic, 0) + 1
        if topic == "raw.events":
            produced_raw.append(payload)
        return _orig_produce(topic, key=key, payload=payload)

    bus.produce = _spy_produce

    ws1 = _import("ws1-collectors")
    c1 = ws1.run_once(bus)
    assert c1["raw.events"] > 0
    # A burst of failed SSH logins on top of the mocks, so that there are alerts,
    # AI requests, incidents and entities for WS-3's tenant gate to be tried on.
    for i in range(12):
        bus.produce("raw.events", key="203.0.113.45", payload={
            "source_type": "linux_ssh",
            "raw": (f"Jun 10 13:55:{i:02d} db01 sshd[2154]: "
                    "Failed password for invalid user admin from 203.0.113.45 port 51000 ssh2"),
            "meta": {"received_at": 1750000000 + i, "ingest_id": f"ssh-burst-{i}"}})

    # WS-2: raw.events -> normalized.events (fresh import w/ correct sys.path)
    for m in ("main", "parsers"):
        sys.modules.pop(m, None)
    ws2 = _import("ws2-normalization")

    # Classify every seed WS-1 produced through the EXACT code path the
    # pipeline runs (normalize_one = resolve -> parse -> sanitize -> validate).
    # A seed is "supported" when WS-2 says it would have normalized it; the
    # must-survive set is that supported subset, never the whole mock corpus.
    # Dropped seeds are logged individually so a growing silence is visible
    # instead of being absorbed into a pass.
    supported = 0
    for seed in produced_raw:
        event, errors = ws2.normalize_one(seed)
        if event is not None and not errors:
            supported += 1
            continue
        st = seed.get("source_type")
        detail = errors[0] if errors else "parser returned None"
        print(f"[e2e] seed dropped (not in must-survive set): source_type={st!r} "
              f"raw={str(seed.get('raw'))[:80]!r} -> {detail}")

    c2 = ws2.run(bus)

    # WS-4: normalized.events -> scored.events + alerts + ai.requests
    for m in ("main", "engine", "scoring"):
        sys.modules.pop(m, None)
    ws4 = _import("ws4-detection")
    det = ws4.Detector()
    from shared.tenant_gate import TenantGate
    gate = TenantGate("e2e")
    c4 = ws4.run(bus, det, gate)

    # WS-5, WS-8, WS-9: their real output goes through WS-3's gate below.
    for m in ("main",):
        sys.modules.pop(m, None)
    ws5 = _import("ws5-ai")
    ws5.run(bus, ws5.AiWorker())
    for m in ("main",):
        sys.modules.pop(m, None)
    ws8 = _import("ws8-correlation")
    correlate = ws8.make_handler(bus, ws8.make_correlator())
    for m in ("main",):
        sys.modules.pop(m, None)
    ws9 = _import("ws9-resolver")
    resolve = ws9.make_handler(bus, ws9.make_resolver())
    alerts = [msg.payload for msg in bus.consume("alerts", group="cg-e2e")]
    # a second tactic on the same entities, so that WS-8 promotes incidents
    second = [dict(a, alert_id=f"{a['alert_id']}-2", mitre={"tactic": "TA0040", "technique": "T1485"})
              for a in alerts if a.get("mitre")]
    for alert in alerts + second:
        correlate(alert)
        resolve(alert)

    # WS-3: index scored.events + alerts
    for m in ("main", "router"):
        sys.modules.pop(m, None)
    ws3 = _import("ws3-indexer")
    store = ws3.make_store()
    c3 = ws3.run(bus, store, gate=gate)  # also publishes seal.leaves (WS3_SEAL_LEAVES, default on)

    # ADR-013 WP-3: WS-3 published one seal.leaves message per event/alert it
    # stored. WS-10 (its real service, an Ed25519 key, a temp store) seals them
    # and cuts a checkpoint; WS-3 then indexes the receipts and the checkpoint.
    import tempfile
    import time
    seal = _import("ws3-indexer", "seal")
    ws10 = _import("ws10-sealer", "service")
    from ed25519_signer import Ed25519Signer, TrustedKeys
    from sealer import KeyMap, Sealer
    from shared.runner import run_once
    from router import route_with_tenant
    signer = Ed25519Signer.generate()
    sealer = Sealer(Path(tempfile.mkdtemp(prefix="e2e-seal-")),
                    KeyMap(signer, TrustedKeys([signer.public_key]).verify))
    clock = [int(time.time() * 1000)]
    sealer_svc = ws10.SealerService(sealer, bus, clock=lambda: clock[0])
    c10 = run_once(bus, {ws10.TOPIC_IN: (ws10.GROUP, sealer_svc)})[ws10.TOPIC_IN]
    clock[0] += 61_000
    c10_tick = sealer_svc.tick()
    c3_seal = ws3.run(bus, store)

    print(f"WS-1 raw={c1['raw.events']} assets={c1['assets.updates']}")
    print(f"WS-2 normalized={c2['normalized']} dropped={c2['dropped']}")
    print(f"WS-4 scored={c4['scored']} alerts={c4['alerts']} ai={c4['ai_enqueued']}")
    print(f"WS-3 indexed={c3['indexed']} dup={c3['duplicates']} unroutable={c3['unroutable']}")
    print(f"support: {c2['normalized']}/{supported} supported seeds survived "
          f"WS-2 ({c2['normalized'] / supported:.0%})" if supported else
          "support: 0 supported seeds in the mock corpus")

    print("allow-list: " + " ".join(f"{t}={produced.get(t, 0)}" for t in ws3.TOPICS)
          + f" refused={gate.deadlettered + gate.dropped + gate.dropped_oversize}")
    if not gate.enforcing or gate.deadlettered or gate.dropped or gate.dropped_oversize:
        fails.append(f"a message of the listed tenant was refused: {gate.metrics()}")
    for topic in ("scored.events", "alerts", "ai.results", "incidents", "entity.updates", "incident.graph"):
        if not produced.get(topic):
            fails.append(f"nothing on {topic}: the allow-list was not tried against a real message of it")

    if supported == 0:
        fails.append("WS-1's seed corpus contains no event supported by WS-2's "
                     "registered parsers -- the pipeline has nothing to prove here")
    elif c2["normalized"] < SURVIVAL_FLOOR * supported:
        fails.append(f"only {c2['normalized']}/{supported} supported events survived "
                     f"WS-2 (floor {SURVIVAL_FLOOR:.0%}) -- supported seeds must not "
                     f"be dead-lettered en masse")
    if c4["scored"] != c2["normalized"]:
        fails.append("detection did not score every normalized event")
    if c3["indexed"] < c4["scored"]:
        fails.append("indexer did not store all scored events")
    indices = store.indices() if hasattr(store, "indices") else []
    if not any(i.startswith("events-") for i in indices):
        fails.append(f"no events-* index populated: {indices}")
    print("indices:", indices)

    # ADR-013 WP-3: every stored event and alert has a receipt naming the hash
    # of the stored document (without the unsealed fields), under a checkpoint
    # that covers its leaf index.
    sealed_docs = [d for i in indices if seal.doc_type_for(i) for d in store.all_docs(i)]
    receipts = [d for i in indices if i.startswith("seal-receipts-") for d in store.all_docs(i)]
    checkpoints = [d for i in indices if i.startswith("seal-checkpoints-") for d in store.all_docs(i)]
    receipted = {(r["tenant_id"], r["doc_type"], r["doc_id"], r["sha256"]): r["leaf_index"] for r in receipts}
    unproven = 0
    for d in sealed_docs:
        index, doc_id, tenant = route_with_tenant(d)
        key = (tenant, seal.doc_type_for(index), doc_id, seal.sealed_sha256(d))
        leaf_index = receipted.get(key)
        if leaf_index is None or not any(c["tenant_id"] == tenant and c["tree_size"] > leaf_index
                                         for c in checkpoints):
            unproven += 1
    print(f"WS-10 leaves acked={c10['acked']} failed={c10['failed']} checkpoints={c10_tick['published']}; "
          f"WS-3 seal docs={c3_seal['seal_docs']} invalid={c3_seal['seal_invalid']}; "
          f"sealed docs={len(sealed_docs)} with receipt+checkpoint={len(sealed_docs) - unproven}")
    if not sealed_docs:
        fails.append("no event or alert was stored, so nothing was sealed")
    if c10["failed"] or c10["deadlettered"] or c3_seal["seal_invalid"]:
        fails.append(f"sealing path rejected messages: ws10={c10} ws3 invalid={c3_seal['seal_invalid']}")
    if unproven:
        fails.append(f"{unproven}/{len(sealed_docs)} stored events/alerts have no receipt+checkpoint (ADR-013 WP-3)")

    if fails:
        print("[FAIL] e2e:", *fails, sep="\n  - ")
        sys.exit(1)
    print("[OK] end-to-end pipeline composes across WS-1->2->4->3, and WS-3 -> WS-10 -> WS-3 seals every "
          "stored event and alert (receipt + signed checkpoint)")


if __name__ == "__main__":
    main()
