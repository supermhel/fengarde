"""WS-8: the work for one alert does not depend on how many alerts its track has seen.

A track keeps `member_cap` members. The window list behind it holds the same members, so a
long-lived track costs the same per alert as one that just reached the cap. Counted here in
entries and round trips, never in seconds. The same file pins what the bound must not change:
redelivery of an evicted alert, late alerts, two replicas interleaved at every single Redis
call, tactics, first_seen, the incident id, the truncated flag, and ids in a list that no
member stands behind.

Zero-infra: Redis is the stand-in from test_shared_state.py. The real commands run in
services/ws4-detection/test_window_redis_live.py (CI redis-integration and redis-legacy).

Run: python services/ws8-correlation/test_track_bounds.py
"""
from __future__ import annotations

import copy
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared.window import DequeWindowCounter, RedisWindowCounter  # noqa: E402
from test_shared_state import NOW, T0, FakeRedis, _alert, _replica  # noqa: E402

FAILS: list[str] = []
CAP = 20
KEY = "acme:actor:mallory"
WINDOW_KEY = f"ws8:corr:{KEY}"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class Counting:
    """Hands every command to the stand-in and counts round trips and entries returned.

    ``before`` (if set) runs ahead of each round trip with its number: the interleaving
    tests use it to let another replica work in between."""

    def __init__(self, store, before=None):
        self.store, self.before = store, before
        self.trips = self.entries = 0

    def _start(self):
        if self.before is not None:
            self.before(self.trips)
        self.trips += 1

    def _note(self, results):
        self.entries += sum(len(r) for r in results if isinstance(r, (list, dict, set)))

    def __getattr__(self, name):
        fn = getattr(self.store, name)       # AttributeError for what the stand-in lacks
        if name == "pipeline":
            return lambda *a, **kw: _CountingPipe(self, fn(*a, **kw))

        def call(*a, **kw):
            self._start()
            out = fn(*a, **kw)
            self._note([out])
            return out
        return call


class _CountingPipe:
    def __init__(self, owner, pipe):
        self.owner, self.pipe = owner, pipe

    def __getattr__(self, name):
        return getattr(self.pipe, name)

    def execute(self):
        self.owner._start()
        out = self.pipe.execute()
        self.owner._note(out)
        return out


def _actor(incidents):
    return next((i for i in incidents if i["entity_type"] == "actor"), None)


def _backends(cap=CAP):
    """(name, correlator) for the in-process and the shared backend."""
    return [("memory", _replica(None, shared=False, wc=DequeWindowCounter(), member_cap=cap)),
            ("redis", _replica(FakeRedis(), member_cap=cap))]


def _stream(n, start=0):
    """One recon alert, then ``n - 1`` of a second tactic, one second apart."""
    return [_alert(f"m{i:05d}", "TA0043" if i == 0 else "TA0006", t=T0 + i * 1000)
            for i in range(start, start + n)]


def test_entries_and_calls_per_alert_stop_growing_at_the_cap():
    store = FakeRedis()
    client = Counting(store)
    c = _replica(client, member_cap=CAP)
    cost = []
    for al in _stream(30 * CAP):
        client.trips = client.entries = 0
        c.ingest_alert(al)
        cost.append((client.entries, client.trips))
    early, late = cost[2 * CAP], cost[-1]
    print(f"   redis, cap {CAP}: alert {2 * CAP + 1} -> {early[0]} entries / {early[1]} round trips, "
          f"alert {len(cost)} -> {late[0]} / {late[1]}; list behind the track: {len(store.d[WINDOW_KEY])}")
    check(late == early, f"cost per alert grew past the cap: (entries, trips) {early} -> {late}")
    check(late[0] <= 3 * (CAP + 1) + 10, f"entries read per alert must stay near the cap, got {late[0]}")
    for name, c in _backends():
        for al in _stream(30 * CAP):
            c.ingest_alert(al)
        held = len(c.window_counter.members(KEY))
        check(held <= CAP, f"{name}: the list behind the track holds {held} ids at cap {CAP}")


def test_result_is_the_newest_members_and_the_whole_history():
    """Members are the newest `cap`; tactics, first_seen, id and truncated cover everything seen."""
    for order in ("in order", "shuffled", "newest first"):
        for name, c in _backends():
            alerts = _stream(6 * CAP)
            if order == "shuffled":
                random.Random(8).shuffle(alerts)
            elif order == "newest first":
                alerts.reverse()
            incs = [i for i in (_actor(c.ingest_alert(al)) for al in alerts) if i]
            inc, who = incs[-1], f"{name}, {order}"
            check(inc["member_alert_ids"] == [f"m{i:05d}" for i in range(5 * CAP, 6 * CAP)],
                  f"{who}: members must be the newest {CAP}: {inc['member_alert_ids']}")
            check(inc["tactics"] == ["TA0006", "TA0043"], f"{who}: tactics {inc['tactics']}")
            check(inc["first_seen"] == T0, f"{who}: first_seen moved to {inc['first_seen']}")
            check(inc["truncated"] is True, f"{who}: truncated must be reported")
            check(len({i["incident_id"] for i in incs}) == 1, f"{who}: more than one incident id")


def test_redelivery_of_an_evicted_alert_changes_nothing():
    """At-least-once delivery: an alert that already left the member list comes back, on
    distinct times and on equal ones (a burst within one clock tick)."""
    for step in (1000, 0):
        for name, c in _backends():
            alerts = [dict(al, time=T0 + i * step) for i, al in enumerate(_stream(4 * CAP))]
            for al in alerts:
                last = _actor(c.ingest_alert(al))
            graph = c.incident_graph(last["incident_id"])
            for al in alerts[:CAP] + alerts[-3:] + alerts[:1]:
                again = _actor(c.ingest_alert(al))
                if again != last:
                    check(False, f"{name}, step {step}: redelivery of {al['alert_id']} changed {last} to {again}")
                    break
            check(c.incident_graph(last["incident_id"]) == graph, f"{name}, step {step}: redelivery changed the graph")
            check(len(c.window_counter.members(KEY)) <= CAP, f"{name}, step {step}: redelivery grew the list")
            check(c.metrics()["ws8_promotions_total"] == 1, f"{name}, step {step}: a second promotion was counted")


def _settled(store, alerts):
    """What one replica reports for the track after a last, newer alert."""
    return _actor(_replica(store, member_cap=CAP).ingest_alert(alerts))


def test_two_replicas_interleaved_at_every_call():
    """Replica A handles a whole alert before the k-th Redis call of replica B, for every k.
    Whatever k is, the track must end up as if the alerts had been handled one by one."""
    late = _alert("late", "TA0006", t=T0 - 5000)                        # older than every member
    last = _alert("z-last", "TA0006", t=T0 + 900_000)
    new_b = _alert("b-new", "TA0008", t=T0 + 500_000)
    for size in (CAP - 1, CAP, 3 * CAP):                                # just below, at and past the cap
        base = _stream(size)
        for what, al_a in (("new alert", _alert("a-new", "TA0006", t=T0 + 500_500)),
                           ("evicted or old alert again", base[0]),
                           ("a current member again", base[-1]),
                           ("late alert", late),
                           ("the same alert", new_b)):
            start = FakeRedis()
            warm = _replica(start, member_cap=CAP)
            for al in base:
                warm.ingest_alert(al)
            one_by_one = copy.deepcopy(start)
            for al in (al_a, new_b):
                _replica(one_by_one, member_cap=CAP).ingest_alert(al)
            want = _settled(one_by_one, last)
            k, calls = 0, 1
            while k < calls:
                store = copy.deepcopy(start)
                a = _replica(store, member_cap=CAP)
                got_a = []
                client = Counting(store, before=lambda n, k=k: got_a.extend(a.ingest_alert(al_a)) if n == k else None)
                got_b = _replica(client, member_cap=CAP).ingest_alert(new_b)
                calls = client.trips
                who = f"track of {size}, {what} before call {k} of {calls}"
                for replica, incs, own in (("A", got_a, al_a), ("B", got_b, new_b)):
                    inc = _actor(incs)
                    if inc is not None and not inc["truncated"]:
                        missing = {al["alert_id"] for al in base + [own]} - set(inc["member_alert_ids"])
                        check(not missing, f"{who}: {replica} misses members without truncated: {sorted(missing)[:3]}")
                got = _settled(store, last)
                check(got == want, f"{who}: settled on {got}, one by one gives {want}")
                held = len(store.d[WINDOW_KEY])
                check(held <= CAP + 1, f"{who}: {held} ids left in the list")
                k += 1
            check(calls >= 6, f"only {calls} calls interleaved, the test lost its subject")


def test_ids_without_a_member_are_not_read_and_age_out():
    now = NOW[0]
    try:
        store = FakeRedis()
        warm = _replica(store, member_cap=CAP)
        for al in _stream(CAP):
            warm.ingest_alert(al)
        horizon = warm.horizon_ms
        for i in range(50 * CAP):                    # ids that belong to no member
            store.d[WINDOW_KEY][f"old{i}"] = now - horizon // 2 + i
        client = Counting(store)
        c = _replica(client, member_cap=CAP)
        inc = _actor(c.ingest_alert(_alert("n1", "TA0006", t=T0 + 800_000)))
        check(client.entries <= 3 * (CAP + 1) + 10, f"ids without a member were read: {client.entries} entries")
        check(inc["member_count"] == CAP and not any(m.startswith("old") for m in inc["member_alert_ids"]),
              f"old ids must not reach the incident: {inc['member_alert_ids']}")
        check(store.ttl[WINDOW_KEY] == horizon // 1000 + 1, f"the list must keep its expiry: {store.ttl[WINDOW_KEY]}")
        NOW[0] = now + horizon // 2 + 60_000         # the busy track goes on; the old ids pass the horizon
        c.ingest_alert(_alert("n2", "TA0006", t=T0 + 900_000))
        check(len(store.d[WINDOW_KEY]) <= CAP, f"ids without a member did not age out: {len(store.d[WINDOW_KEY])}")
    finally:
        NOW[0] = now


def test_members_still_leave_with_the_horizon():
    """Members that age out are dropped as before, without a truncated flag."""
    now = NOW[0]
    try:
        for name, c in _backends():
            NOW[0] = now
            for al in _stream(5):
                c.ingest_alert(al)
            NOW[0] = now + c.horizon_ms - 1000
            c.ingest_alert(_alert("stay", "TA0008", t=T0 + 50_000))
            NOW[0] = now + c.horizon_ms + 1000
            inc = _actor(c.ingest_alert(_alert("new", "TA0006", t=T0 + 60_000)))
            check(inc["member_alert_ids"] == ["new", "stay"] and inc["truncated"] is False,
                  f"{name}: after the horizon {inc['member_alert_ids']} truncated={inc['truncated']}")
    finally:
        NOW[0] = now


def test_window_backends_agree_on_absent_and_dropped_members():
    class Old(FakeRedis):                            # before 6.2: no ZMSCORE
        zmscore = None

        def info(self, section=None):
            return {"redis_version": "6.0.0"}

    rng = random.Random(62)
    counters = [DequeWindowCounter(), RedisWindowCounter(FakeRedis()), RedisWindowCounter(Old())]
    ids = [f"m{i}" for i in range(30)]
    for step in range(300):
        t, m, gone = T0 + rng.randrange(120_000), rng.choice(ids), rng.sample(ids, 3)
        for c in counters:
            c.hit("k", t, 60_000, member=m)
            if step % 3 == 0:
                c.drop_members("k", gone)
        absent = [c.absent_members("k", ids) for c in counters]
        held = [sorted(c.members("k")) for c in counters]
        check(absent[0] == absent[1] == absent[2] and held[0] == held[1] == held[2],
              f"step {step}: backends disagree: {absent} {held}")
        check(sorted(set(ids) - set(absent[0])) == held[0], f"step {step}: absent is not the complement of held")
    for c in counters:
        check(c.absent_members("never seen", ["a"]) == ["a"] and c.absent_members("k", []) == [], "empty cases")
        c.drop_members("never seen", ["a"])
        c.drop_members("k", [])


def test_shared_key_lookup_stops_at_the_first_foreign_incident():
    """A key held by many incidents: whether it is foreign is known after the first one."""
    class Holders(dict):
        seen = 0

        def items(self):
            for kv in super().items():
                type(self).seen += 1
                yield kv

    c = _replica(None, shared=False, wc=DequeWindowCounter())
    side = {"x1": {"causal_keys": [["flow", "self", "h1", "observed"]],
                   "lineage": None}}
    k = ("acme", "flow", "h1")
    c._key_holders[k] = Holders({f"inc{i}": frozenset({f"other{i}"}) for i in range(500)})
    foreign = c._register_causal_keys("acme", "mine", side)
    check(foreign == frozenset({("flow", "h1")}), f"the key is held elsewhere: {foreign}")
    check(Holders.seen <= 2, f"{Holders.seen} holders looked at, one is enough")


def test_shared_key_lookup_passes_over_holders_of_our_own_alerts():
    """An incident that holds only alerts of ours (the same alerts on another track) does not make a
    key foreign, and must not end the lookup either: the foreign holder comes after it. Both lookups
    are checked: a key of our own member, and the ancestor of one."""
    me, ancestor = "a" * 16, "b" * 16
    side = {"x1": {"causal_keys": [["flow", "self", "h1", "observed"]],
                   "lineage": [me, [[ancestor, "observed"]], "observed"]}}
    ours, other = frozenset({"x1"}), frozenset({"y1"})
    for what, k in (("own key", ("acme", "flow", "h1")), ("ancestor", ("acme", "rproc", ancestor))):
        for holders, want in (({"twin": ours, "foreign": other}, frozenset({k[1:]})),
                              ({"twin": ours}, frozenset())):
            c = _replica(None, shared=False, wc=DequeWindowCounter())
            c._key_holders[k] = dict(holders)
            got = c._register_causal_keys("acme", "mine", side)
            check(got == want, f"{what}, held by {list(holders)}: foreign keys {set(got)}, expected {set(want)}")


def main():
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    if FAILS:
        print(f"[FAIL] ws8 track bounds: {len(FAILS)} problem(s)")
        for f in FAILS[:25]:
            print("   -", f)
        sys.exit(1)
    print("[OK] ws8 track bounds (cost per alert flat past the cap, redelivery, late alerts, two replicas "
          "interleaved at every call, ids without a member age out) PASS")


if __name__ == "__main__":
    main()
