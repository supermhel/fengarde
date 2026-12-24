"""Leak, simple-rule and distance checks over the unseen set (rules and limits: PROTOCOL.md).

    python eval/llm_triage/unseen/checks.py           # print the report
    python eval/llm_triage/unseen/checks.py --write   # and write CHECKS.md

No model is involved. Every number in CHECKS.md is computed here; the gate test fails if the file differs.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import math
import random
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = HERE / "unseen_cases.json"
OLD = HERE.parent / "labelled_cases.json"
CONTEXT = HERE.parent / "context" / "context_cases.json"
OUT = HERE / "CHECKS.md"
TP, FP = "true_positive", "false_positive"

LIMIT_CONTEXT_FIELD = 0.60
LIMIT_ANY_RULE = 0.65
LIMIT_SIMILAR = 0.80

LABEL_WORDS = (
    "malicious", "benign", "harmless", "attack", "attacker", "hacker", "evil", "threat", "compromised", "suspicious",
    "legit", "legitimate", "true positive", "false positive", "decoy", "incident",
    "malware", "trojan", "ransom", "phishing", "payload", "exploit", "backdoor", "beacon", "c2", "exfil", "stealer",
    "dropper", "mimikatz", "cobalt", "metasploit",
    "approved", "authorized", "unauthorized", "authorised", "allowed", "permitted", "sanctioned", "trusted", "official",
    "safe", "ticket", "maintenance", "pentest", "exercise", "drill", "false alarm", "known good",
)


# ------------------------------------------------------------------ reading an event
def leaves(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from leaves(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, list):
        for v in obj:
            yield from leaves(v, path)
    else:
        yield path, obj


def plain(text: str) -> str:
    """Lower case, camelCase split, everything but letters and digits turned into single spaces."""
    text = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text)
    return " " + re.sub(r"[^a-z0-9]+", " ", text.lower()) + " "


def label_words_in(obj) -> set:
    text = plain(" \n ".join(str(v) for _p, v in leaves(obj) if isinstance(v, str)))
    return {w for w in LABEL_WORDS if f" {w} " in text or f" {w}s " in text}


# ------------------------------------------------------------------ copies
_DROP = re.compile(r"^(metadata|siem|connection_info)(\.|$)|(^|\.)(location|reputation)(\.|$)"
                   r"|^(class_uid|category_uid|type_uid|activity_id|severity_id|status|time)$")
_NAME = re.compile(r"(^actor\.user(\.|$)|hostname$|\.ip$|\.mac$|\.port$|uid$|_id$|domain$|\.device$|target_user\.|\.server$)")


def content_words(event: dict) -> frozenset:
    """The words that are left when parser constants, ids, times, names, addresses and numbers are gone."""
    names, texts = set(), []
    for path, v in leaves(event):
        if _DROP.search(path) or not isinstance(v, str):
            continue
        if _NAME.search(path):
            names.add(v.lower())
        else:
            texts.append(v.lower())
    out: set = set()
    for t in texts:
        for n in sorted(names, key=len, reverse=True):
            if len(n) >= 3:
                t = t.replace(n, " ")
        out |= set(re.findall(r"[a-z]{2,}", t))
    return frozenset(out)


def similarity(a: frozenset, b: frozenset) -> float:
    return len(a & b) / len(a | b) if a | b else 1.0


def nearest(cases: list, others: list) -> list:
    """[(similarity, case id, id of the nearest other)], highest first."""
    pool = [(o["case_id"], content_words(o["request"]["event"])) for o in others]
    out = []
    for c in cases:
        mine = content_words(c["request"]["event"])
        s, oid = max((similarity(mine, w), oid) for oid, w in pool)
        out.append((round(s, 3), c["case_id"], oid))
    return sorted(out, reverse=True)


def nearest_same_label(cases: list) -> list:
    words = {c["case_id"]: content_words(c["request"]["event"]) for c in cases}
    out = []
    for c in cases:
        s, oid = max((similarity(words[c["case_id"]], words[o["case_id"]]), o["case_id"])
                     for o in cases if o is not c and o["label"] == c["label"])
        out.append((round(s, 3), c["case_id"], oid))
    return sorted(out, reverse=True)


# ------------------------------------------------------------------ simple rules
def _public(event) -> str:
    ip = (event.get("src_endpoint") or {}).get("ip")
    if ip is None:
        return "none"
    a = ipaddress.ip_address(ip)
    private = any(a in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    return "private" if private else "public"


def named_fields(case: dict) -> dict:
    ev, req = case["request"]["event"], case["request"]
    t = datetime.datetime.fromtimestamp(ev["time"] / 1000, datetime.timezone.utc)
    return {
        "score": ev["siem"]["score"], "severity": ev["severity_id"], "tier": req["tier"],
        "log source": ev["siem"]["source_type"], "rules fired": " + ".join(req["reason"]), "sector": ev["siem"]["sector"],
        "hour of day": t.hour, "outside Mon-Fri 08-18": t.weekday() > 4 or not 8 <= t.hour < 18, "weekday": t.weekday(),
        "country": ((ev.get("src_endpoint") or {}).get("location") or {}).get("country", "none"),
        "private or public source address": _public(ev), "status": ev.get("status", "none"),
    }


EXACT_FIELDS = ("score", "severity", "tier", "log source", "rules fired", "sector")
CONTEXT_FIELDS = ("hour of day", "outside Mon-Fri 08-18", "weekday", "country", "private or public source address", "status")


def best_split(flags: list, labels: list) -> float:
    """Accuracy of 'flag means malicious' or of its opposite, whichever is better."""
    hit = sum(f == (y == TP) for f, y in zip(flags, labels)) / len(labels)
    return max(hit, 1 - hit)


def best_cut(values: list, labels: list) -> tuple:
    """Best 'value >= cut' rule; a case without the value counts as below."""
    best = (0.0, None)
    for cut in sorted({v for v in values if v is not None}):
        best = max(best, (best_split([v is not None and v >= cut for v in values], labels), cut), key=lambda x: x[0])
    return best


def best_values(values: list, labels: list) -> float:
    """Best rule over a whole category: every value gets its majority label. Generous for fields with many values."""
    by: dict = {}
    for v, y in zip(values, labels):
        by.setdefault(v, Counter())[y] += 1
    return sum(max(c.values()) for c in by.values()) / len(labels)


def single_rules(cases: list) -> list:
    """[(accuracy, description)] over every field value, word, number and text length, best first."""
    labels = [c["label"] for c in cases]
    rows, words = [], []
    for c in cases:
        fields, seen, numbers = set(), set(), {}
        for path, v in leaves(c["request"]["event"]):
            fields.add((path, "present"))
            if isinstance(v, bool) or v is None or isinstance(v, str):
                fields.add((path, str(v).lower()))
            if isinstance(v, str):
                seen |= set(plain(v).split())
                numbers[f"length of {path}"] = max(len(v), numbers.get(f"length of {path}", 0))
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                numbers[path] = v
        numbers["length of the event"] = len(json.dumps(c["request"]["event"], ensure_ascii=False))
        rows.append((fields, numbers))
        words.append(seen)
    out = []
    for f in sorted(set().union(*(r[0] for r in rows))):
        out.append((best_split([f in r[0] for r in rows], labels), f"{f[0]} = {f[1]}" if f[1] != "present" else f"{f[0]} is there"))
    for w in sorted(set().union(*words)):
        out.append((best_split([w in s for s in words], labels), f"word `{w}`"))
    for n in sorted(set().union(*(set(r[1]) for r in rows))):
        acc, cut = best_cut([r[1].get(n) for r in rows], labels)
        out.append((acc, f"{n} >= {cut}"))
    return sorted(out, key=lambda x: (-x[0], x[1]))


def _nb_words(case: dict) -> set:
    return {w for _p, v in leaves(case["request"]["event"]) if isinstance(v, str) for w in plain(v).split()
            if not w.isdigit()}


def _nb_train(cases: list) -> dict:
    n = Counter(c["label"] for c in cases)
    seen = {TP: Counter(), FP: Counter()}
    for c in cases:
        seen[c["label"]].update(_nb_words(c))
    return {"n": n, "seen": seen}


def _nb_says(model: dict, case: dict) -> str:
    """Bernoulli naive Bayes over the words that are there, equal priors, add-one smoothing."""
    s = 0.0
    for w in _nb_words(case):
        s += math.log((model["seen"][TP][w] + 1) / (model["n"][TP] + 2)) \
            - math.log((model["seen"][FP][w] + 1) / (model["n"][FP] + 2))
    return TP if s > 0 else FP


def word_counting(cases: list, old: list) -> dict:
    left_out = both = 0
    for key in {c["pair"] for c in cases}:
        model = _nb_train([c for c in cases if c["pair"] != key])
        right = [_nb_says(model, c) == c["label"] for c in cases if c["pair"] == key]
        left_out, both = left_out + sum(right), both + all(right)
    model = _nb_train(old)
    said = [_nb_says(model, c) for c in cases]
    return {"new_left_out": left_out, "new_pairs": both, "pairs": len({c["pair"] for c in cases}),
            "old_to_new": sum(s == c["label"] for s, c in zip(said, cases)), "old_says_malicious": said.count(TP)}


def hour_by_hour(cases: list) -> tuple:
    """A separate answer for each of the 24 hours: (accuracy, mean accuracy when the labels are dealt out at random)."""
    hours, labels = [named_fields(c)["hour of day"] for c in cases], [c["label"] for c in cases]
    rng, total, rounds = random.Random(0), 0.0, 2000
    for _ in range(rounds):
        rng.shuffle(mixed := list(labels))
        total += best_values(hours, mixed)
    return best_values(hours, labels), total / rounds


# ------------------------------------------------------------------ all of it
def analyse(doc: dict, old: list, context: list) -> dict:
    cases = doc["cases"]
    labels = [c["label"] for c in cases]
    named = [named_fields(c) for c in cases]
    fields = {}
    for f in EXACT_FIELDS + CONTEXT_FIELDS:
        values = [n[f] for n in named]
        acc = best_values(values, labels)
        if f == "hour of day":  # 24 values on this many cases fit by chance, so the rule is a cut-off
            acc = best_cut(values, labels)[0]
        fields[f] = acc
    problems = []
    for c in cases:
        for w in sorted(label_words_in(c["input"])):
            problems.append(f"{c['case_id']}: label word `{w}` in the raw input")
    by_pair: dict = {}
    for c in cases:
        by_pair.setdefault(c["pair"], []).append(c)
    added = set()
    for key, partners in by_pair.items():
        found = [label_words_in(c["request"]) for c in partners]
        added |= set().union(*found)
        if len(partners) != 2 or found[0] != found[1]:
            problems.append(f"{key}: label words {found} differ between partners")
    for f in EXACT_FIELDS:
        if fields[f] != 0.5:
            problems.append(f"{f} alone reaches {fields[f]:.1%}")
    for f in CONTEXT_FIELDS:
        if fields[f] > LIMIT_CONTEXT_FIELD:
            problems.append(f"{f} alone reaches {fields[f]:.1%}")
    rules = single_rules(cases)
    if rules[0][0] > LIMIT_ANY_RULE:
        problems += [f"single rule reaches {a:.1%}: {d}" for a, d in rules if a > LIMIT_ANY_RULE]
    near_old, near_context, near_self = nearest(cases, old), nearest(cases, context), nearest_same_label(cases)
    for name, near in (("old set", near_old), ("context set", near_context), ("same label", near_self)):
        problems += [f"{cid}: {s} to {oid} ({name})" for s, cid, oid in near if s >= LIMIT_SIMILAR]
    return {"fields": fields, "rules": rules, "problems": problems,
            "near_old": near_old, "near_context": near_context, "near_self": near_self,
            "words": word_counting(cases, old), "hours": hour_by_hour(cases),
            "parser_label_words": sorted(added)}


def load() -> tuple:
    return tuple(json.loads(p.read_text(encoding="utf-8")) for p in (CASES, OLD, CONTEXT))


def render(doc: dict, a: dict) -> str:
    n = len(doc["cases"])
    pct = lambda x: f"{100 * x:.1f} %"  # noqa: E731
    buckets = Counter(min(int(s * 10), 9) for s, _c, _o in a["near_old"])
    out = ["# Checks on the unseen set", "",
           "Computed by `eval/llm_triage/unseen/checks.py`; do not edit by hand. Limits and reasons are in",
           "[`PROTOCOL.md`](PROTOCOL.md). No model was used.", "",
           f"**Result: {'no limit is broken' if not a['problems'] else str(len(a['problems'])) + ' limits are broken'}.**", ""]
    out += [f"- {p}" for p in a["problems"]]
    out += ["## Words", "",
            f"None of the {len(LABEL_WORDS)} listed label words, giveaway names and excuses appears in the raw input of any case. "
            if not any("label word" in p for p in a["problems"]) else "See the broken limits above. ",
            "Text that parsers and rules add contains " + ", ".join(f"`{w}`" for w in a["parser_label_words"])
            + "; each time in both partners of a pair, so it separates nothing.", "",
            "## How far simple rules get", "",
            f"A coin and \"always malicious\" both reach 50 % on these {n} cases.", "",
            "| Looking only at | Best accuracy | Limit |", "|---|---|---|"]
    for f, acc in a["fields"].items():
        out.append(f"| {f} | {pct(acc)} | {'exactly 50 %' if f in EXACT_FIELDS else pct(LIMIT_CONTEXT_FIELD)} |")
    out += [f"| the best of {len(a['rules'])} rules on one field value, word, number or length | {pct(a['rules'][0][0])} "
            f"| {pct(LIMIT_ANY_RULE)} |", "",
            "Each figure is the best the rule can do with the answers in hand, so it is an upper limit for the rule. The",
            "ten best single rules:", "", "| Rule | Accuracy |", "|---|---|"]
    out += [f"| {d.replace('|', '/')} | {pct(acc)} |" for acc, d in a["rules"][:10]]
    w = a["words"]
    out += ["",
            f"\"Hour of day\" is one cut-off. A separate answer for each of the 24 hours reaches {pct(a['hours'][0])}, but the same",
            f"rule reaches {pct(a['hours'][1])} on average when the labels are dealt out at random, so that figure is chance.",
            "", "Counting words without understanding them (naive Bayes over all words of the event):", "",
            f"- trained on this set, tested on the pair that was left out: {w['new_left_out']} of {n} right "
            f"({pct(w['new_left_out'] / n)}),",
            f"  both partners right in {w['new_pairs']} of {w['pairs']} pairs;",
            f"- trained on the 54 old cases, tested on this set: {w['old_to_new']} of {n} right ({pct(w['old_to_new'] / n)});",
            f"  it calls {w['old_says_malicious']} of the {n} cases malicious.", "",
            "So part of this set can be had from words alone, without understanding what happened. A model whose result is",
            "not clearly above the first of these figures has not shown more than that.", "",
            "## Distance to the old cases", "",
            "Share of common content words (0 = nothing in common, 1 = same alert with other names); names, addresses,",
            f"numbers, ids and times are removed first. Limit: below {LIMIT_SIMILAR:.2f}.", "",
            "| Compared with | Highest | Median | Cases |", "|---|---|---|---|"]
    for name, near in (("the 54 old cases", a["near_old"]), ("the 53 cases of the context experiment", a["near_context"]),
                       ("the other new cases with the same label", a["near_self"])):
        out.append(f"| {name} | {near[0][0]:.2f} (`{near[0][1]}` and `{near[0][2]}`) | {near[len(near) // 2][0]:.2f} | {len(near)} |")
    out += ["", "Nearest old case, by similarity:", "", "| Similarity | Cases |", "|---|---|"]
    out += [f"| {b / 10:.1f} to {(b + 1) / 10:.1f} | {buckets.get(b, 0)} |" for b in range(max(buckets) + 1)]
    out += ["", "What the measure does not see: a new case may tell the same story as an old one in other words. It catches",
            "copies, not relatives.", ""]
    return "\n".join(line.rstrip() for line in out)


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    doc, old, context = load()
    a = analyse(doc, old["cases"], context["cases"])
    text = render(doc, a)
    print(text)
    if "--write" in args:
        OUT.write_text(text, encoding="utf-8", newline="\n")
    return 1 if a["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
