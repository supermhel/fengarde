"""ADR-012 S13 / WP-R4: ``process_reconstructed`` links from the alert ``lineage`` field.

Covers: the nearest alerted ancestor (only the nearer of two alerted ancestors is linked; "via N unalerted"
hops), order independence, the path rule (a reconstructed hop caps any path at ``reconstructed``, never causal at
any trust or order), the tier-leak mutation (a ws8 that files the basis as ``process_tree`` turns this red), an
``rproc`` entry smuggled into ``causal_keys`` is dropped, cross-incident hits (no link, counted), malformed lineage
(fail closed, weakest grade), redelivery / fresh-instance byte identity and cache invalidation on a changed chain.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from test_contract import _new_correlator  # noqa: E402
from test_incident_graph_v2 import _alert  # noqa: E402
import correlator as C  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def H(n: int) -> str:
    return f"{n:016x}"


def lin(me, anc=(), trust="asserted", grades=None):
    return {"family": "win_security", "self": H(me), "trust": trust,
            "ancestors": [{"h": H(a), "hops": i + 1, "grade": (grades or {}).get(i + 1, "lifetime_tracked")}
                          for i, a in enumerate(anc)]}


def A(aid, tactic, t, lineage=None, actor="amy", host="WKS-1", keys=None):
    a = _alert(aid, tactic=tactic, actor=actor, hostname=host, time_ms=t, event_ids=[f"ev-{aid}"])
    if lineage is not None:
        a["lineage"] = lineage
    if keys is not None:
        a["causal_keys"] = keys
    return a


def graph_of(c, alerts, actor="amy"):
    last = None
    for a in alerts:
        for inc in c.ingest_alert(json.loads(json.dumps(a))):
            if inc["entity_type"] == "actor" and inc["entity_value"] == actor:
                last = inc["incident_id"]
    return c.incident_graph(last) if last else None


def rlinks(g):
    return [lk for lk in (g or {}).get("links") or [] if lk["basis"] == C.RECONSTRUCTED_BASIS]


def enc(g):
    return json.dumps(g, sort_keys=True, separators=(",", ":"))


def main() -> int:
    # winword (1) -> cmd (2, not alerted) -> powershell (3); alerts on winword and powershell only
    W = A("w", "TA0001", 1000, lin(1, [50]))
    P = A("p", "TA0002", 3000, lin(3, [2, 1, 50], grades={2: "lifetime_untracked"}))
    g = graph_of(_new_correlator(), [W, P])
    rl = rlinks(g)
    check(len(rl) == 1 and rl[0]["from_event_id"] == "ev-w" and rl[0]["to_event_id"] == "ev-p",
          f"nearest alerted ancestor W -> P: {rl}")
    if rl:
        check(rl[0]["hops"] == 2 and rl[0]["grade"] == "lifetime_untracked" and rl[0]["order"] == "forward"
              and rl[0]["trust"] == "asserted", f"hops 2 (via 1 unalerted), weakest grade, forward, asserted: {rl[0]}")
    # order independence: the child alert first
    g2 = graph_of(_new_correlator(), [P, W])
    check(enc(rlinks(g2)) == enc(rl), "link appears whichever alert came first")
    # cmd alerted too: W -> Cm and Cm -> P, never W -> P
    Cm = A("c", "TA0003", 2000, lin(2, [1, 50]))
    g3 = graph_of(_new_correlator(), [W, Cm, P])
    pairs = sorted((lk["from_event_id"], lk["to_event_id"], lk["hops"]) for lk in rlinks(g3))
    check(pairs == [("ev-c", "ev-p", 1), ("ev-w", "ev-c", 1)], f"only the NEAREST alerted ancestor is linked: {pairs}")
    check(all(lk["basis"] == "process_reconstructed" for lk in rlinks(g3)), "basis is process_reconstructed")

    # --- never causal: path rule ------------------------------------------------------------------------------------
    Wo = A("w", "TA0001", 1000, lin(1, [50], trust="observed"))
    Po = A("p", "TA0002", 3000, lin(3, [1], trust="observed"))
    go = graph_of(_new_correlator(), [Wo, Po])
    check([lk["trust"] for lk in rlinks(go)] == ["observed"], "observed lineage on both sides: link trust observed")
    lab = C.causal_path_label(go, ["ev-w", "ev-p"])
    check(lab["label"] == "reconstructed", f"observed + forward reconstructed link is NOT causal: {lab}")
    # mixed path: a causal process_tree hop then a reconstructed hop
    mixed = {"links": [
        {"from_event_id": "a", "to_event_id": "b", "basis": "process_tree", "order": "forward", "trust": "observed",
         "from_ts_ms": 1, "to_ts_ms": 2},
        {"from_event_id": "b", "to_event_id": "c", "basis": "process_reconstructed", "order": "forward",
         "trust": "observed", "from_ts_ms": 2, "to_ts_ms": 3, "hops": 1, "grade": "lifetime_tracked"}]}
    check(C.causal_path_label(mixed, ["a", "b"])["label"] == "causal", "control: the producer-key hop alone is causal")
    check(C.causal_path_label(mixed, ["a", "b", "c"])["label"] == "reconstructed",
          "a path with any reconstructed hop is at most reconstructed")
    check(C.causal_path_label(mixed, ["a", "c"])["label"] == "entity-linked", "no link on the hop: entity-linked")
    check(C.causal_path_label(mixed, ["c", "b"])["label"] == "entity-linked", "a reconstructed link is directed")
    both = {"links": mixed["links"] + [dict(mixed["links"][1], basis="process_tree")]}
    check(C.causal_path_label(both, ["b", "c"])["label"] == "causal",
          "a producer-key link on the same hop beats the reconstructed one (key-linked > reconstructed)")
    check(not C._hop_trust_ok("process_reconstructed", "observed"), "reconstructed hop is never trust-eligible")

    # --- tier leak (mutation) ---------------------------------------------------------------------------------------
    check("rproc" not in C._KEY_BASIS and "rproc" not in C._KEY_NS, "rproc is not a causal key namespace in ws8")
    smuggled = A("x", "TA0001", 1000, keys=[{"ns": "rproc", "role": "self", "h": H(9), "scope_trust": "observed"}])
    check(C._causal_keys_signal(smuggled) == [], "an rproc entry smuggled into causal_keys is dropped")
    saved = C._reconstructed_link_candidates

    def leaky(side, foreign=frozenset()):   # mutant: files reconstructed links as process_tree
        out, n = saved(side, foreign)
        return [dict(lk, basis="process_tree") for lk in out], n
    try:
        C._reconstructed_link_candidates = leaky
        gm = graph_of(_new_correlator(), [Wo, Po])
        mutant_label = C.causal_path_label(gm, ["ev-w", "ev-p"])["label"]
    finally:
        C._reconstructed_link_candidates = saved
    check(mutant_label == "causal", f"tier_leak mutant must turn a reconstructed link causal (proves the check bites): "
                                    f"{mutant_label}")

    # --- cross-incident: the nearest alerted ancestor lives in another incident --------------------------------------
    c = _new_correlator()
    graph_of(c, [A("o1", "TA0001", 1000, lin(1, [50]), actor="bob", host=None),
                 A("o2", "TA0003", 1100, None, actor="bob", host=None)], actor="bob")
    gx = graph_of(c, [A("k1", "TA0002", 2000, lin(3, [1, 50]), actor="amy", host=None),
                      A("k2", "TA0004", 2100, lin(4, [1]), actor="amy", host=None)])
    check(rlinks(gx) == [], f"ancestor alerted only in another incident: no link: {rlinks(gx)}")
    check(c.reconstructed_cross_incident_total >= 1 and
          c.metrics()["ws8_reconstructed_links_cross_incident_suppressed_total"] >= 1,
          "cross-incident hit counted")

    # --- malformed lineage fails closed ------------------------------------------------------------------------------
    sig = C._lineage_signal
    check(sig({"lineage": {"self": "XYZ", "ancestors": []}}) is None, "bad self: no lineage")
    check(sig({"lineage": "nope"}) is None, "non-dict lineage: none")
    skip = {"self": H(1), "ancestors": [{"h": H(2), "hops": 1, "grade": "lifetime_tracked"},
                                        {"h": H(3), "hops": 3, "grade": "lifetime_tracked"}]}
    check(sig({"lineage": skip})[1] == [[H(2), 1, "lifetime_tracked"]], "a skipped hop ends the chain")
    long = {"self": H(1), "ancestors": [{"h": H(10 + i), "hops": i + 1, "grade": "lifetime_tracked"} for i in range(12)]}
    check(len(sig({"lineage": long})[1]) == 8, "at most 8 ancestors kept")
    weak = {"self": H(1), "trust": "root", "ancestors": [
        {"h": H(2), "hops": 1, "grade": "bogus"}, {"h": H(3), "hops": 2, "grade": "lifetime_tracked"}]}
    got = sig({"lineage": weak})
    check(got[1] == [[H(2), 1, "lifetime_untracked"], [H(3), 2, "lifetime_untracked"]] and got[2] == "asserted",
          f"unknown grade -> untracked and it propagates; unknown trust -> asserted: {got}")
    check(sig({"lineage": {"self": H(1), "ancestors": [{"h": H(2), "hops": True}]}})[1] == [], "hops True rejected")

    # --- determinism, redelivery, cache invalidation -----------------------------------------------------------------
    now = time.time()               # one time for both: an incident from old alerts names the time its track began
    c1, c2 = _new_correlator(now_fn=lambda: now), _new_correlator(now_fn=lambda: now)
    g_a = graph_of(c1, [W, Cm, P])
    g_c = graph_of(c2, [W, Cm, P])
    check(enc(g_a) == enc(g_c), "fresh instance: byte-identical graph")
    redo = graph_of(c1, [P, W])    # redelivery into the same instance
    check(enc(redo) == enc(g_a), "redelivery: byte-identical graph")
    P3 = A("p", "TA0002", 3000, lin(3, [99]))   # same alert id, changed chain: P's parent is nobody alerted
    g_e = graph_of(c2, [P3])
    check(("ev-c", "ev-p") not in [(lk["from_event_id"], lk["to_event_id"]) for lk in rlinks(g_e)],
          "a changed chain drops the old link (cache invalidated)")

    if FAILS:
        for f in FAILS:
            print("FAIL:", f)
        print(f"{len(FAILS)} failure(s)")
        return 1
    print("[OK] ADR-012 S13 reconstructed links: nearest alerted ancestor, path rule (never causal), tier-leak "
          "mutation, cross-incident, malformed lineage, determinism")
    return 0


if __name__ == "__main__":
    sys.exit(main())
