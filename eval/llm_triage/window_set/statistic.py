"""The decision rule of the scored run (PROTOCOL.md, sections 7 and 9). Pure arithmetic: no model, no network.

Rows: {"case_id", "pair", "rule", "label", "input": "without" or "with", "verdict"}; any verdict other than
`malicious` or `benign` (also None) is a wrong answer."""
from __future__ import annotations

import math
from collections import Counter

TP, FP = "true_positive", "false_positive"
RIGHT = {TP: "malicious", FP: "benign"}
MIN_PAIRS, ALPHA = 34, 0.05
WITH_LISTS_RULES = ("common_credential_stuffing_sustained", "common_dns_exfil", "common_dns_tunnel_by_domain", "common_impossible_travel",
                    "common_lateral_movement", "common_lateral_movement_by_source", "common_password_spray", "common_port_scan",
                    "common_port_sweep", "common_refused_connection_scan", "ot_new_engineering_connection")
# pairs the outside review doubts: a join FENGARDE does not make, or not decidable from the input
DOUBTED = {
    "common_impossible_travel:mailbox-taken": "w007: joins a sign-in address with a Windows name",
    "common_impossible_travel:server-login": "w039: join; w003 and w039: undecidable or doubtful",
    "common_bruteforce_sourceless:after-lsass": "w046: joins `v.petrov` with `CORP\\v.petrov`",
    "common_password_spray:already-inside": "w053 and w076: join a sign-in address with a Windows name",
    "common_bruteforce_sourceless:service-account-last": "w061: joins `i.sommer` with `CORP\\i.sommer`",
    "common_bruteforce:default-names": "w103 and w106: undecidable or doubtful",
}
GROUPS = [("agent_tool_call_burst",), ("bank_mass_card_read",), ("common_beaconing",),
          ("common_bruteforce", "common_bruteforce_sourceless"), ("common_password_spray", "common_credential_stuffing_sustained"),
          ("common_password_spray_by_source",), ("common_dns_exfil", "common_dns_tunnel_by_domain"), ("common_impossible_travel",),
          ("common_lateral_movement", "common_lateral_movement_by_source"), ("common_port_scan", "common_refused_connection_scan"),
          ("common_port_sweep",), ("common_rapid_account_lifecycle",), ("dc_mass_vm_delete",),
          ("ot_netdevice_failed_logon_burst", "ot_new_engineering_connection")]


def subsets(pairs: list) -> dict:
    """The three sets the result is given for. `pairs`: names like rule:key."""
    no_lists = [p for p in pairs if p.split(":")[0] not in WITH_LISTS_RULES]
    return {"all": list(pairs), "no_lists": no_lists, "strict": [p for p in no_lists if p not in DOUBTED]}


def sign_flip_p(diffs: list) -> float:
    """Share of all sign patterns whose sum is at least the observed one (one-sided, exact)."""
    ways = Counter({0: 1})
    for d in diffs:
        new: Counter = Counter()
        for s, n in ways.items():
            new[s + abs(d)] += n
            new[s - abs(d)] += n
        ways = new
    return sum(n for s, n in ways.items() if s >= sum(diffs)) / 2 ** len(diffs)


def mcnemar_p(gained: int, lost: int) -> float:
    n = gained + lost
    return sum(math.comb(n, k) for k in range(gained, n + 1)) / 2 ** n


def correct(row: dict) -> bool:
    return row["verdict"] == RIGHT[row["label"]]


def summary(rows: list, pairs: list) -> dict:
    """Figures for the cases of `pairs`. Every case must have exactly one row per input."""
    want = set(pairs)
    side: dict = {"without": {}, "with": {}}
    info = {}
    for r in rows:
        if r["pair"] not in want:
            continue
        if r["case_id"] in side[r["input"]]:
            raise ValueError(f"two answers for {r['case_id']} {r['input']}")
        side[r["input"]][r["case_id"]] = r
        info[r["case_id"]] = r
    if set(side["with"]) != set(side["without"]) or len(info) != 2 * len(want):
        raise ValueError("answers are missing")
    by_rule: Counter = Counter({p.split(":")[0]: 0 for p in want})
    gained = lost = 0
    for cid, r in info.items():
        d = correct(side["with"][cid]) - correct(side["without"][cid])
        by_rule[r["rule"]] += d
        gained, lost = gained + (d > 0), lost + (d < 0)
    out: dict = {"pairs": len(want), "cases": len(info), "rules": len(by_rule), "gained": gained, "lost": lost,
                 "difference": gained - lost, "p": sign_flip_p(list(by_rule.values())), "p_mcnemar": mcnemar_p(gained, lost),
                 "p_groups": sign_flip_p([sum(by_rule[r] for r in g if r in by_rule) for g in GROUPS if any(r in by_rule for r in g)])}
    for name, got in side.items():
        ok = {c for c, r in got.items() if correct(r)}
        per_pair = Counter(info[c]["pair"] for c in ok)
        out[name] = {"cases_right": len(ok), "pairs_right": sum(n == 2 for n in per_pair.values()),
                     "attacks_right": sum(info[c]["label"] == TP for c in ok), "false_alarms_right": sum(info[c]["label"] == FP for c in ok),
                     "verdicts": dict(sorted(Counter(str(r["verdict"]) for r in got.values()).items()))}
    return out


def decide(rows: list, pairs: list) -> dict:
    """The owner's stricter rule: (a) on all pairs and (b) on the strict subset must both hold."""
    sets = subsets(pairs)
    full, strict = summary(rows, sets["all"]), summary(rows, sets["strict"])
    a = full["p"] < ALPHA and full["with"]["pairs_right"] >= MIN_PAIRS
    b = strict["difference"] > 0 and strict["p"] < ALPHA
    return {"a_holds": a, "b_holds": b, "gain_counts": a and b}
