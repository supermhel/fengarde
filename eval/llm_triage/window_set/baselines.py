"""How far rules without AI get on the window set (limits: PROTOCOL.md, section 6). Runs before any model.

    python eval/llm_triage/window_set/baselines.py           # print the report
    python eval/llm_triage/window_set/baselines.py --write   # and write BASELINES.md

Only `unseen/checks.py` is used from the frozen unseen set, never its cases."""
from __future__ import annotations

import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "unseen"))
import checks as ck  # noqa: E402

TP, FP = ck.TP, ck.FP
OUT = HERE / "BASELINES.md"
LIMIT_CONTEXT, LIMIT_ANY, LIMIT_PAIRS, LIMIT_RIGHT = 0.60, 0.65, 34, 84
LIMIT_ARGUABLE, LIMIT_IN_CONTEXT = 15, 40
EXACT = ("score", "severity", "tier", "log source", "rules fired", "sector", "history")
CUTS = ("hour of day", "earlier alerts of the account", "earlier alerts of the address", "earlier alerts, higher of the two",
        "earlier rules")
CATEGORIES = ("outside Mon-Fri 08-18", "weekday", "country", "private or public source address", "status")


def load(which: str) -> list:
    return json.loads((HERE / f"{which}.json").read_text(encoding="utf-8"))["cases"]


# ------------------------------------------------------------------ fields
def _earlier(case: dict, who: str):
    rows = case["context"]["earlier_alerts_24h"][who]
    return None if rows is None else sum(r.get("alerts", 0) for r in rows)


def named(case: dict) -> dict:
    out = dict(ck.named_fields(case))
    a, b = _earlier(case, "account"), _earlier(case, "address")
    rows = case["context"]["earlier_alerts_24h"]
    out.update({"history": case["history"], "earlier alerts of the account": a, "earlier alerts of the address": b,
                "earlier alerts, higher of the two": max(a or 0, b or 0),
                "earlier rules": len({r["rule"] for w in rows.values() for r in w or [] if "rule" in r})})
    return out


def field_table(cases: list) -> dict:
    labels, rows = [c["label"] for c in cases], [named(c) for c in cases]
    out = {}
    for f in EXACT + CATEGORIES:
        out[f] = ck.best_values([r[f] for r in rows], labels)
    for f in CUTS:
        out[f] = max(ck.best_cut([r[f] for r in rows], labels)[0], 0.5)
    return out


def shown(case: dict, with_context: bool) -> dict:
    """The case in the form checks.py reads, with `context` put beside the event when it counts."""
    ev = case["request"]["event"]
    return {**case, "request": {**case["request"], "event": {**ev, "context": case["context"]} if with_context else ev}}


# ------------------------------------------------------------------ word counting
def _words(case: dict, digits: bool) -> set:
    return {w for _p, v in ck.leaves(case["request"]["event"]) if isinstance(v, str) or (digits and not isinstance(v, bool))
            for w in ck.plain(str(v)).split() if digits or not w.isdigit()}


def bayes(train: list, test: list, digits: bool) -> list:
    """Bernoulli naive Bayes over the words that are there, equal priors, add-one smoothing. True where right."""
    n, seen = Counter(c["label"] for c in train), {TP: Counter(), FP: Counter()}
    for c in train:
        seen[c["label"]].update(_words(c, digits))
    out = []
    for c in test:
        s = sum(math.log((seen[TP][w] + 1) / (n[TP] + 2)) - math.log((seen[FP][w] + 1) / (n[FP] + 2)) for w in _words(c, digits))
        out.append((TP if s > 0 else FP) == c["label"])
    return out


# ------------------------------------------------------------------ a tree with two questions
def questions(rows: list) -> list:
    qs = []
    for f in EXACT + CATEGORIES:
        qs += [(f, "=", v) for v in sorted({str(r[f]) for r in rows})]
    for f in CUTS:
        qs += [(f, ">=", v) for v in sorted({r[f] for r in rows if r[f] is not None})[1:]]
    return qs


def yes(q: tuple, row: dict) -> bool:
    f, op, v = q
    return str(row[f]) == v if op == "=" else row[f] is not None and row[f] >= v


def tree(train: list, test: list) -> tuple:
    """The best tree (a question, then one more on each side) on `train`; (True where right on `test`, its text)."""
    rows, ys = [named(c) for c in train], [c["label"] == TP for c in train]
    qs = questions(rows)
    masks = [sum(1 << i for i, r in enumerate(rows) if yes(q, r)) for q in qs]
    pos, full = sum(1 << i for i, y in enumerate(ys) if y), (1 << len(rows)) - 1

    def hits(mask):
        p = (mask & pos).bit_count()
        return max(p, mask.bit_count() - p), p * 2 >= mask.bit_count()

    best = (-1, None)
    for q, m in zip(qs, masks):
        total, plan = 0, []
        for side in (m, full & ~m):
            top = max(((hits(side & m2)[0] + hits(side & ~m2)[0], j) for j, m2 in enumerate(masks)), key=lambda x: (x[0], -x[1]))
            total += top[0]
            m2 = masks[top[1]]
            plan.append((qs[top[1]], hits(side & m2)[1], hits(side & ~m2)[1]))
        if total > best[0]:
            best = (total, (q, plan))
    q, plan = best[1]
    out = []
    for c in test:
        r = named(c)
        q2, if_yes, if_no = plan[0] if yes(q, r) else plan[1]
        out.append((if_yes if yes(q2, r) else if_no) == (c["label"] == TP))
    return out, f"{q} then {plan[0][0]} / {plan[1][0]}"


def left_out(cases: list, by: str, model) -> dict:
    """case id -> right, each group judged by a model that never saw it."""
    out = {}
    for key in sorted({c[by] for c in cases}):
        test = [c for c in cases if c[by] == key]
        out.update(zip([c["case_id"] for c in test], model([c for c in cases if c[by] != key], test)))
    return out


def score(cases: list, right: dict) -> tuple:
    """(cases right, pairs with both right)"""
    pairs: dict = {}
    for c in cases:
        pairs.setdefault(c["pair"], []).append(right[c["case_id"]])
    return sum(right.values()), sum(all(v) for v in pairs.values())


# ------------------------------------------------------------------ the known giveaway
def evenly_numbered(case: dict) -> bool:
    """Are the shown values the same text but for one number that goes up or down in equal steps? (the oldest and the
    newest are looked at apart when values between them are left out)"""
    rule = case["context"]["rules"][0]
    values, half = rule["values"], len(rule["values"]) // 2
    if len({re.sub(r"\d+", "#", v) for v in values}) > 1:
        return False
    numbers = [[int(x) for x in re.findall(r"\d+", v)] for v in values]
    for part in ([numbers[:half], numbers[half:]] if rule["values_not_shown"] else [numbers]):
        steps = [[y - x for x, y in zip(p, q)] for p, q in zip(part, part[1:])]
        if any(sum(map(bool, s)) != 1 or s != steps[0] for s in steps):
            return False
    return True


def giveaway(cases: list) -> dict:
    """The rule 'evenly numbered list means false alarm, any other list means attack'."""
    some = [c for c in cases if "values" in c["context"]["rules"][0]]
    right = {c["case_id"]: evenly_numbered(c) == (c["label"] == FP) for c in some}
    r, p = score(some, right)
    ids: dict = {}
    for c in sorted(some, key=lambda c: c["case_id"]):
        ids.setdefault(c["pair"], []).append(c["case_id"])
    return {"cases": len(some), "right": r, "pairs_right": p, "pairs": ids,
            "solved": {k for k, v in ids.items() if all(right[i] for i in v)}}


# ------------------------------------------------------------------ all of it
def analyse(cases: list, dev: list) -> dict:
    a: dict = {"slips": [], "too_easy": [], "single": {}, "learned": []}
    a["fields"] = field_table(cases)
    for f, acc in a["fields"].items():
        if f in EXACT and acc != 0.5:
            a["slips"].append(f"{f} alone reaches {acc:.1%}")
        elif f not in EXACT and acc > LIMIT_CONTEXT:
            a["slips"].append(f"{f} alone reaches {acc:.1%}")
    for name, flag in (("event alone", False), ("event and context", True)):
        some, some_dev = [shown(c, flag) for c in cases], [shown(c, flag) for c in dev]
        rules = ck.single_rules(some)
        a["single"][name] = rules
        a["slips"] += [f"{name}: single rule reaches {acc:.1%}: {d}" for acc, d in rules if acc > LIMIT_ANY]
        for digits in (False, True):
            kind = "words and numbers" if digits else "words"
            say = lambda tr, te, d=digits: bayes(tr, te, d)  # noqa: E731
            for how, right in (("pair left out", left_out(some, "pair", say)), ("rule left out", left_out(some, "rule", say)),
                               ("trained on the development pairs", dict(zip([c["case_id"] for c in some], say(some_dev, some))))):
                a["learned"].append((f"counting {kind}, {name}, {how}", *score(cases, right)))
    a["learned"].append(("two-question tree over the named fields, rule left out",
                         *score(cases, left_out(cases, "rule", lambda tr, te: tree(tr, te)[0]))))
    fitted, text = tree(cases, cases)
    a["fitted_tree"] = (*score(cases, dict(zip([c["case_id"] for c in cases], fitted))), text)
    a["too_easy"] = [f"{n}: {r} right, {p} pairs" for n, r, p in a["learned"] if p >= LIMIT_PAIRS or r >= LIMIT_RIGHT]
    pairs = {c["pair"] for c in cases}
    a["arguable"] = len({c["pair"] for c in cases if c["arguable"]})
    a["in_context"] = len({c["pair"] for c in cases if any(e.startswith("context.") for e in c["evidence"])})
    if a["arguable"] > LIMIT_ARGUABLE or a["in_context"] < LIMIT_IN_CONTEXT:
        a["slips"].append(f"arguable {a['arguable']}, with evidence in context {a['in_context']}")
    a["cases"], a["pairs"] = len(cases), len(pairs)
    a["giveaway"] = giveaway(cases)
    a["histories"] = Counter((c["label"], c["history"]) for c in cases)
    return a


def problems_between(cases: list, dev: list) -> list:
    """Development and scored pairs share no person, host name or list of counted values."""
    def names(cs):
        out = set()
        for c in cs:
            ev = c["request"]["event"]
            out |= {str(v).lower() for p, v in ck.leaves(ev) if p.endswith(("user.name", "hostname", "device", "server_id"))}
            out |= {json.dumps(r["values"]) for r in c["context"]["rules"] if r.get("values")}
        return out
    return sorted(names(cases) & names(dev))


def render(a: dict, dev: dict, common: list) -> str:
    pct = lambda x: f"{100 * x:.1f} %"  # noqa: E731
    out = ["# Baselines without AI on the window set", "",
           "Computed by `eval/llm_triage/window_set/baselines.py`; do not edit by hand. Limits: [`PROTOCOL.md`](PROTOCOL.md),",
           f"section 6. {a['cases']} cases, {a['pairs']} pairs. A coin gets 50 % of the cases and a quarter of the pairs.", "",
           f"**Limits broken: {len(a['slips']) + len(a['too_easy']) + len(common)}.**", ""]
    out += [f"- {p}" for p in a["slips"] + [f"TOO EASY: {x}" for x in a["too_easy"]] + [f"in both sets: {x}" for x in common]]
    out += ["", "## One field alone", "", "| Looking only at | Best accuracy | Limit |", "|---|---|---|"]
    out += [f"| {f} | {pct(acc)} | {'exactly 50 %' if f in EXACT else pct(LIMIT_CONTEXT)} |" for f, acc in a["fields"].items()]
    out += ["", "\"Best\" means fitted with the answers in hand, so these are upper limits.", "",
            "## One value, word, number or length", "", "| Input | Rules tried | Best | Limit | Best rule |", "|---|---|---|---|---|"]
    out += [f"| {n} | {len(r)} | {pct(r[0][0])} | {pct(LIMIT_ANY)} | {r[0][1].replace('|', '/')} |" for n, r in a["single"].items()]
    out += ["", "## Rules that learn", "", f"Too easy from {LIMIT_RIGHT} cases or {LIMIT_PAIRS} pairs on.", "",
            "| Rule | Cases right | Pairs with both right |", "|---|---|---|"]
    out += [f"| {n} | {r} of {a['cases']} | {p} of {a['pairs']} |" for n, r, p in a["learned"]]
    f = a["fitted_tree"]
    out += ["", f"The same tree fitted on all cases with the answers in hand gets {f[0]} cases and {f[1]} pairs.", "",
            "## History", "", "| History | Attacks | False alarms |", "|---|---|---|"]
    out += [f"| {k} | {a['histories'][(TP, k)]} | {a['histories'][(FP, k)]} |" for k in ("none", "same", "other")]
    g = a["giveaway"]
    out += ["", "## Known giveaway, found by the outside review", "",
            "Harmless lists of counted values are often evenly numbered (ports 31001, 31002, ...). The rule \"evenly numbered list =",
            f"false alarm, any other list = attack\" gets **{g['right']} of {g['cases']} cases and {g['pairs_right']} of {len(g['pairs'])} pairs** with "
            "lists right. (The reviewer's version",
            "of the rule got 53 and 20.) The owner accepted the set with this fault and a stricter decision rule instead",
            "(protocol, section 9). The pairs with lists; `x` marks those the rule solves:", "",
            "| Pair | Cases | |", "|---|---|---|"]
    out += [f"| {k} | {' '.join(v)} | {'x' if k in g['solved'] else ''} |" for k, v in sorted(g["pairs"].items())]
    out += ["", f"{a['arguable']} pairs hold an arguable case (at most {LIMIT_ARGUABLE}). In {a['in_context']} pairs part of the reason is in",
            f"`context` (at least {LIMIT_IN_CONTEXT}).", "", "## The 20 development pairs, for comparison", "",
            f"Highest single field: {pct(max(dev['fields'].values()))}. History: "
            + ", ".join(f"{k} {dev['histories'][(TP, k)]} and {dev['histories'][(FP, k)]}" for k in ("none", "same", "other"))
            + " (attacks and false alarms).", ""]
    return "\n".join(out)


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    cases, dev = load("scored"), load("dev")
    a, common = analyse(cases, dev), problems_between(cases, dev)
    words = sorted({(c["case_id"], w) for c in cases + dev for w in ck.label_words_in(json.loads(json.dumps(c["request"]["event"])))})
    text = render(a, analyse(dev, cases), common)
    print(text)
    if "--write" in args:
        OUT.write_text(text, encoding="utf-8", newline="\n")
    else:
        print("label words in the built events:", words)
    return 1 if a["slips"] or a["too_easy"] or common else 0


if __name__ == "__main__":
    sys.exit(main())
