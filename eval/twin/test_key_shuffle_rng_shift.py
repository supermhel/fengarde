"""Reproduction (twin logon fix, 2026-12-03): the key_shuffle negative control moved 0.125 -> 0.1333 at the gate
seed ONLY because the new logon key groups draw from the shared seeded RNG before the process groups.

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Zero infra. Run:

    python eval/twin/test_key_shuffle_rng_shift.py

``key_controls.key_shuffle`` walks ``sorted(groups)`` keyed by (namespace, scope) with ONE ``random.Random(seed)``;
``"logon"`` sorts before ``"proc"``, so every logon group that is re-drawn consumes random numbers the process
groups used to get. This test re-runs the asserted-scope key_shuffle at the gate seed on every graded storyline
twice: as shipped, and with the logon keys held out of the draw (left in place, untouched, no random numbers).

  (a) as shipped, pooled precision is the recorded 0.1333 and the control still collapses (<= 0.25 x baseline).
  (b) with logon held out of the draw, pooled precision is 0.125 again: the value main recorded before the twin
      carried any logon key. Nothing else about the control changed.
  (c) the only storyline whose shuffled grade differs is pdf_exploit_lateral (1/8 held out vs 1/5 as shipped).
  (d) holding logon out of the draw gives exactly the grade of alerts that carry no logon key at all, so (b)
      measures "the RNG stream before the logon keys existed", not a different control.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for _p in (HERE, ROOT / "services"):
    sys.path.insert(0, str(_p))

import causal_links  # noqa: E402
import key_controls  # noqa: E402
import report  # noqa: E402
import scenario_registry as reg  # noqa: E402

SEED = report.CAUSAL_SHUFFLE_SEED
_FAILURES: list = []


def _check(name: str, ok: bool, detail: str = "") -> None:
    print(f"[{'OK' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok:
        _FAILURES.append(name)


_REAL_SHUFFLE = key_controls.key_shuffle


def shuffle_logon_held_out(alerts: list, seed: int = 7, scope_fn=None) -> tuple:
    """``key_shuffle`` over every key EXCEPT logon keys, which stay in their slots untouched and draw nothing."""
    held: dict = {}
    stripped = copy.deepcopy(alerts)
    for ai, a in enumerate(stripped):
        ks = a.get("causal_keys")
        if isinstance(ks, list):
            held[ai] = [(ki, k) for ki, k in enumerate(ks) if isinstance(k, dict) and k.get("ns") == "logon"]
            a["causal_keys"] = [k for k in ks if not (isinstance(k, dict) and k.get("ns") == "logon")]
    out, info = _REAL_SHUFFLE(stripped, seed, scope_fn)
    for ai, pairs in held.items():
        for ki, k in pairs:
            out[ai]["causal_keys"].insert(ki, copy.deepcopy(k))
    return out, info


def _strip_logon(result):
    """The chain result with every parsed event's logon session id removed (no logon key can be minted)."""
    r2 = copy.deepcopy(result)
    for e in r2.events:
        if e.parsed and isinstance(e.event, dict):
            sess = (e.event.get("actor") or {}).get("session")
            if isinstance(sess, dict):
                sess.pop("uid", None)
    return r2


def grade_all(shuffle_fn, strip_logon: bool = False) -> dict:
    """{storyline: key_shuffle grade} at asserted scope, gate seed, for every storyline with causal_links."""
    key_controls.key_shuffle = shuffle_fn
    try:
        out = {}
        for sdef in reg.ALL:
            oracle = reg.load_oracle(sdef)
            if not oracle.get("causal_links"):
                continue
            res = reg.run(sdef, 7)
            if strip_logon:
                res = _strip_logon(res)
            g = report.grade_causal_links(sdef.name, res, oracle, seed=SEED, sweep=(), scope="asserted")
            if g.get("status") == "graded":
                out[sdef.name] = g
        return out
    finally:
        key_controls.key_shuffle = _REAL_SHUFFLE


def pooled_precision(graded: dict) -> tuple:
    gate = causal_links.gate([v["baseline"] for v in graded.values()], [v["key_shuffle"] for v in graded.values()])
    ks = gate["key_shuffle"]
    return ks["metrics"]["precision"]["shuffled"], ks["ok"]


def main() -> int:
    shipped = grade_all(_REAL_SHUFFLE)
    held = grade_all(shuffle_logon_held_out)
    p_ship, ok_ship = pooled_precision(shipped)
    p_held, ok_held = pooled_precision(held)
    _check(f"(a) as shipped: pooled key_shuffle precision at seed {SEED} is 0.1333 and the control collapses",
           p_ship == 0.1333 and ok_ship, f"{p_ship} collapsed={ok_ship}")
    _check("(b) logon held out of the draw: pooled precision is 0.125 again (main's value before logon keys)",
           p_held == 0.125 and ok_held, f"{p_held} collapsed={ok_held}")

    def mp(g: dict) -> str:
        return f"{g['key_shuffle']['matched']}/{g['key_shuffle']['n_predicted']}"

    diff = {n: (mp(held[n]), mp(shipped[n])) for n in shipped if mp(held[n]) != mp(shipped[n])}
    _check("(c) only pdf_exploit_lateral's shuffled grade differs (1/8 held out -> 1/5 as shipped)",
           diff == {"pdf_exploit_lateral": ("1/8", "1/5")}, str(diff))

    no_logon = grade_all(_REAL_SHUFFLE, strip_logon=True)
    same = {n: mp(no_logon[n]) == mp(held[n]) for n in held}
    _check("(d) holding logon out of the draw == alerts with no logon key at all, on every graded storyline",
           set(no_logon) == set(held) and all(same.values()),
           str({n: (mp(no_logon[n]), mp(held[n])) for n, s in same.items() if not s}))
    print()
    if _FAILURES:
        print(f"FAILED: {len(_FAILURES)} check(s)")
        return 1
    print("all key_shuffle RNG-shift checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
