"""The proposed `context` of an `ai.requests` message, read from the real detector (form: PROTOCOL.md, section 5).

Evaluation code. WS-4 does not send this; nothing in services/ imports it."""
from __future__ import annotations

import json
import re
from collections import Counter

MAX_CHARS = 1000
MAX_VALUE = 64
DAY_MS = 86_400_000
# (values shown, titles shown), used in this order until the JSON fits
STEPS = ((10, 4), (6, 4), (4, 4), (4, 2))
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def clean(value) -> str:
    return _CONTROL.sub("", str(value))[:MAX_VALUE]


def account_of(event: dict):
    user = (event.get("actor") or {}).get("user")
    name = user.get("name") if isinstance(user, dict) else None
    return name.strip().casefold() if isinstance(name, str) and name.strip() else None


def address_of(event: dict):
    return (event.get("src_endpoint") or {}).get("ip")


class Earlier:
    """The alerts seen so far, by the account and the address of the event that raised them."""

    def __init__(self) -> None:
        self.rows: list = []  # (time, account, address, title, alert id)

    def note(self, event: dict, alerts: list) -> None:
        self.rows += [(event["time"], account_of(event), address_of(event), a["rule_title"], a["alert_id"]) for a in alerts]

    def before(self, event: dict) -> dict:
        """{'account': Counter or None, 'address': Counter or None}: different alert ids per title, last 24 hours."""
        now, out = event["time"], {}
        for i, (name, mine) in enumerate((("account", account_of(event)), ("address", address_of(event))), 1):
            if mine is None:
                out[name] = None
                continue
            ids = {(r[3], r[4]) for r in self.rows if r[i] == mine and now - DAY_MS <= r[0] <= now}
            out[name] = Counter(title for title, _ in ids)
        return out


def _window(rule, event: dict) -> tuple:
    """(count, distinct values or None, oldest first) of the rule's own window right now."""
    import engine  # ws4's module, loaded by the caller

    key = f"{rule.id}:{rule._namespaced_group(engine._event_tenant(event), rule._group_of(event))}"
    if rule.distinct_field:
        values = list(rule._counter.distinct_members(key))
        return len(values), values
    return len(rule._counter.members(key)), None


def _shown(values: list, limit: int) -> list:
    if len(values) <= limit:
        return values
    half = limit // 2
    return values[:half] + values[-half:]


def _titles(counts, limit: int):
    if counts is None:
        return None
    ranked = sorted(counts.items(), key=lambda x: (-x[1], x[0]))
    out = [{"rule": t, "alerts": n} for t, n in ranked[:limit]]
    if len(ranked) > limit:
        out.append({"other_rules": len(ranked) - limit})
    return out


def context(rules: list, event: dict, earlier: dict) -> dict:
    """`rules`: the matched rule objects. `earlier`: Earlier.before(event)."""
    facts = [(r, *_window(r, event)) if r.stateful else (r, 1, None) for r in rules]
    for n_values, n_titles in STEPS:
        entries = []
        for rule, count, values in facts:
            if not rule.stateful:
                entries.append({"rule": rule.title, "counted": "nothing, this one event matched"})
                continue
            entry = {"rule": rule.title,
                     "counted": f"distinct {rule.distinct_field}" if rule.distinct_field else "events",
                     "per": rule.group_by, "threshold": rule.threshold, "window_seconds": rule.window_seconds, "count": count}
            if values is not None and rule.distinct_field != "actor.user.name":  # accounts: only the number
                shown = _shown(values, n_values)
                entry["values"] = [clean(v) for v in shown]
                entry["values_not_shown"] = len(values) - len(shown)
            entries.append(entry)
        out = {"rules": entries, "earlier_alerts_24h": {k: _titles(v, n_titles) for k, v in earlier.items()}}
        if len(json.dumps(out)) <= MAX_CHARS:
            return out
    raise ValueError(f"context has {len(json.dumps(out))} characters")


def kind(rules: list, earlier: dict) -> str:
    """none, same or other (PROTOCOL.md, section 4)."""
    titles = set().union(*(c for c in earlier.values() if c))
    if not titles:
        return "none"
    return "same" if titles <= {r.title for r in rules} else "other"
