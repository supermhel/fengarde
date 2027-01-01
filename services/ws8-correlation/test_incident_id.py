"""No two incidents share an id (roadmap E35).

A track expires after a horizon without an alert. When alerts of the same entity with times of the same day come
later (a log uploaded once a day, a device clock that stands still), a new track begins. It used to get the id of the
old one, and WS-3 then replaced the old incident, its graph and its report.
Zero-infra; live: tools/ws8_returning_attack_live.py.

Run: python services/ws8-correlation/test_incident_id.py
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared.window import DequeWindowCounter  # noqa: E402
from test_shared_state import NOW, T0, FakeRedis, _alert, _replica  # noqa: E402
from test_track_bounds import CAP, KEY, Counting, _actor, _stream  # noqa: E402

FAILS: list[str] = []
MINUTE, HOUR, DAY = 60_000, 3_600_000, 86_400_000
MIDNIGHT = T0 // DAY * DAY
META, CID = f"ws8:state:meta:{KEY}", f"ws8:state:cid:{KEY}"


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _recording(c):
    c.on_leave = lambda _record: None
    return c


def _pair(name, **kw):
    """(correlator, its Redis or None) for one backend."""
    if name == "redis":
        store = FakeRedis()
        return _recording(_replica(store, **kw)), store
    return _recording(_replica(None, shared=False, wc=DequeWindowCounter(), **kw)), None


def _expire(c, store):
    """More than a horizon without an alert: what EXPIRE does on Redis, and the sweep in memory."""
    if store is not None:
        store.d.clear()
        c._last_incident.clear()
    else:
        c._sweep_dead_tracks(NOW[0])


def _attack(c, name, at):
    """Two alerts of two tactics with event times from ``at`` on -> the incident."""
    for i, tactic in enumerate(("TA0043", "TA0006")):
        inc = _actor(c.ingest_alert(_alert(f"{name}{i}", tactic, t=at + i)))
    return inc


def _plain(at):
    return f"{KEY}:{at // DAY}"


def test_an_attack_that_returns_gets_its_own_id():
    for name in ("memory", "redis"):
        for case, first_at, second_at in (("two uploads of one day's log", HOUR, 2 * HOUR),
                                          ("a device clock that stands still", HOUR, HOUR)):
            NOW[0] = MIDNIGHT + 23 * HOUR
            c, store = _pair(name)
            incs = [_attack(c, "a", MIDNIGHT + first_at)]
            for again in ("b", "c"):
                NOW[0] += DAY + HOUR // 2
                _expire(c, store)
                incs.append(_attack(c, again, MIDNIGHT + second_at))
            ids = [i["incident_id"] for i in incs]
            check(len(set(ids)) == 3, f"{name}, {case}: three incidents, ids {ids}")
            check(ids[0] == _plain(MIDNIGHT), f"{name}, {case}: an incident of its own day keeps the short id: {ids[0]}")
            check([i["members_recorded"] for i in incs] == [True] * 3, f"{name}, {case}: members_recorded {incs}")


def test_ids_never_repeat_around_midnight():
    """Every pair of tracks around midnight, event times up to the five minutes ahead that ws8 accepts."""
    for name in ("memory", "redis"):
        pairs = plain = 0
        for created in (-1435, -725, -20, -11, -6, -4, -1, 0, 1, 4, 6, 11, 700):
            for idle in (1440, 1441, 1446, 1500, 2880):
                for age_1 in (-5, -4, 0, 1, 5, 30, 1440, 3000):
                    for age_2 in (-5, -4, 0, 1, 5, 30, 1440, 3000):
                        c, store = _pair(name)
                        ids = []
                        for n, (at, age) in enumerate(((created, age_1), (created + idle, age_2))):
                            NOW[0] = MIDNIGHT + at * MINUTE + n * 1001      # EXPIRE is the horizon and a second
                            if n:
                                _expire(c, store)
                            ids.append(_attack(c, str(n), NOW[0] - age * MINUTE)["incident_id"])
                        pairs += 1
                        plain += ids[1] == _plain(NOW[0] - age_2 * MINUTE)
                        check(ids[0] != ids[1], f"{name}: created {created} min, idle {idle} min, events "
                                                f"{age_1}/{age_2} min old: {ids[0]} twice")
        check(pairs > 4000 and plain > 1000, f"{name}: {pairs} pairs, {plain} short ids: the test lost its subject")


def test_the_margin_covers_clocks_five_minutes_apart():
    """The two halves of the 10 minutes: an event time up to 5 minutes ahead of the clock that reads it, and two
    replicas whose clocks are 5 minutes apart. Here both are used up, and the second track began the earliest it can."""
    c, store = _pair("redis")
    NOW[0] = MIDNIGHT - 5 * MINUTE + 1              # replica one (+ 1: the attack's second event is 1 ms later)
    first = _attack(c, "a", MIDNIGHT)["incident_id"]
    check(first == _plain(MIDNIGHT), f"an event 5 minutes ahead is taken as it is: {first}")
    _expire(c, store)
    NOW[0] += DAY + 1001 - 5 * MINUTE               # replica two, 5 minutes behind, right after the first track expired
    second = _attack(c, "b", MIDNIGHT + HOUR)["incident_id"]
    check(second != first, f"two attacks, one id: {first}")


def test_the_margin_to_the_millisecond():
    """A track that begins 10 minutes before its bucket ends, or later, gets an id of its own; one that begins a
    millisecond earlier the short one."""
    for name in ("memory", "redis"):
        for before_end, short in ((10 * MINUTE + 1, True), (10 * MINUTE, False), (1, False)):
            NOW[0] = MIDNIGHT + DAY - before_end
            c, _store = _pair(name)
            got = _attack(c, "a", NOW[0] - HOUR)["incident_id"]
            check(got == (_plain(MIDNIGHT) if short else f"{KEY}:{NOW[0]}"), f"{name}: {before_end} ms before the end: {got}")
    # The other end needs a clock that is behind the one that wrote the creation time, so it is asked directly.
    c, _store = _pair("memory")
    for begins_in, free in ((0, True), (10 * MINUTE, True), (10 * MINUTE + 1, False)):
        check(c._bucket_is_free(MIDNIGHT // DAY, MIDNIGHT - begins_in) is free, f"a bucket that begins in {begins_in} ms")
    check(c._bucket_is_free(MIDNIGHT // DAY, None) is False, "a track of unknown age")


def test_every_message_names_the_day_of_the_id():
    """`incident_day` chooses the daily index. It is 00:00 UTC of the day in the id, the same in the incident, its graph
    and its records, also when a late alert moves first_seen to an earlier day."""
    for name in ("memory", "redis"):
        for case, at, late, want in (("events of today", MIDNIGHT + 23 * HOUR, 0, MIDNIGHT),
                                     ("the first minute of a day", MIDNIGHT, 0, MIDNIGHT),
                                     ("events of three days ago", MIDNIGHT + 23 * HOUR, 3 * DAY, MIDNIGHT),
                                     ("yesterday's events, after midnight", MIDNIGHT + MINUTE, DAY, MIDNIGHT),
                                     ("a track begun in the last ten minutes", MIDNIGHT + DAY - 35 * MINUTE, HOUR, MIDNIGHT)):
            NOW[0] = at
            c, _store = _pair(name, member_cap=CAP)
            records: list = []
            c.on_leave = records.append
            days, firsts = set(), set()
            alerts = [dict(a, time=at - late + i) for i, a in enumerate(_stream(2 * CAP))]
            for al in [*alerts, _alert("late", "TA0008", t=at - late - 2 * DAY), *_stream(3)]:
                NOW[0] += HOUR // 2                                         # past midnight on the way
                inc = _actor(c.ingest_alert(al))
                if inc:
                    graph = c.incident_graph(inc["incident_id"])
                    days |= {inc["incident_day"], graph["incident_day"]}
                    firsts.add(inc["first_seen"] // DAY)
            check(len(records) > CAP and len(firsts) == 2, f"{name}, {case}: {len(records)} records, the test lost its subject")
            check(days == {want} == {r["incident_day"] for r in records},
                  f"{name}, {case}: days {days}, records {({r['incident_day'] for r in records})}, want {want}")


def test_no_day_from_an_id_of_another_horizon():
    """The number of such an id times this horizon is a day that never was. WS-3 then uses first_seen."""
    NOW[0] = MIDNIGHT + 23 * HOUR
    c, _store = _pair("memory")
    c.state.cids[KEY] = f"{KEY}:{NOW[0] // HOUR}"
    inc = _attack(c, "a", NOW[0])
    check("incident_day" not in inc and "incident_day" not in c.incident_graph(inc["incident_id"]), f"{inc}")


def test_one_track_one_id():
    """Redelivery, a restart, a second replica, a late alert, midnight: the incident keeps its id, whichever it is."""
    for case, at in (("events of today", -HOUR), ("events of yesterday", -DAY)):
        for name in ("memory", "redis"):
            NOW[0] = MIDNIGHT + 23 * HOUR
            c, store = _pair(name, member_cap=CAP)
            alerts = [dict(a, time=NOW[0] + at + i) for i, a in enumerate(_stream(2 * CAP))]
            records: list = []
            seen = set()
            for i, al in enumerate(alerts + alerts + [_alert("late", "TA0008", t=NOW[0] + at - 3 * DAY)] + alerts):
                if store is not None:
                    c = _replica(store, member_cap=CAP)             # a restarted or another replica, every time
                c.on_leave = records.append
                if i == 3 * CAP:
                    NOW[0] += 2 * HOUR                              # past midnight
                inc = _actor(c.ingest_alert(al))
                seen |= {inc["incident_id"]} if inc else set()
            check(len(seen) == 1, f"{name}, {case}: one incident, ids {sorted(seen)}")
            check(records and {r["incident_id"] for r in records} == seen, f"{name}, {case}: records of another id")
            check(len({(r["alert_id"], r["incident_day"]) for r in records}) == len({r["alert_id"] for r in records}),
                  f"{name}, {case}: a repeated record names another day, so it is stored twice")


def test_the_old_id_outlives_its_track_by_a_moment():
    """The id is bound right after the track was written, so Redis expires it a moment later. An alert
    between the two moments begins a new track, which must not take the old id over."""
    NOW[0] = MIDNIGHT + 23 * HOUR
    c, store = _pair("redis")
    first = _attack(c, "a", MIDNIGHT + HOUR)["incident_id"]
    NOW[0] += DAY + 1000
    kept = store.d[CID]
    store.d.clear()
    store.d[CID] = kept
    c = _recording(_replica(store))
    second = _attack(c, "b", MIDNIGHT + HOUR)
    check(first == kept != second["incident_id"], f"the new track took over the id {first}")
    check(second["members_recorded"] is True, f"{second}")


def test_lost_state():
    """All of a track's state is gone within its horizon (Redis data lost), and the attack goes on. ws8 cannot know that
    there was an incident: a short id comes back, so the new incident replaces the document; with a creation time in the
    id, before or after the loss, one attack becomes two incidents."""
    for case, at, late, again, same in (("events of now", 10 * HOUR, 0, 12 * HOUR, True),
                                        ("events of yesterday", 10 * HOUR, DAY, 12 * HOUR, False),
                                        ("the loss is in the last 10 minutes of the day", 10 * HOUR, 0, 24 * HOUR - 1, False)):
        NOW[0] = MIDNIGHT + at
        first = _attack(_pair("redis")[0], "a", NOW[0] - late)
        NOW[0] = MIDNIGHT + again
        second = _attack(_pair("redis")[0], "b", NOW[0] - late)
        check((first["incident_id"] == second["incident_id"]) is same, f"{case}: {first['incident_id']}, {second['incident_id']}")
        check(second["member_count"] == 2 and not second["members_left"], f"{case}: {second}")


class Crash(Exception):
    pass


def test_a_crash_at_any_call_keeps_the_id():
    """ws8 dies before its k-th call to Redis, for every k; the alert is delivered again a minute later."""
    NOW[0] = MIDNIGHT + 23 * HOUR
    start = FakeRedis()
    warm = _recording(_replica(start))
    first, second = (_alert(f"x{i}", t, t=NOW[0] - DAY + i) for i, t in enumerate(("TA0043", "TA0006")))
    check(not warm.ingest_alert(first), "one tactic is no incident")
    k, calls = 0, 1
    ids = set()
    while k < calls:
        NOW[0] = MIDNIGHT + 23 * HOUR + 1000
        store, count = copy.deepcopy(start), [0]

        def step(_n=0, k=k, count=count):
            count[0] += 1
            if count[0] > k:                    # dead stays dead
                raise Crash

        try:
            _recording(_replica(Counting(store, before=step))).ingest_alert(second)
            check(False, f"call {k}: no crash")
        except Crash:
            pass
        bound = store.d.get(CID)
        NOW[0] += MINUTE
        inc = _actor(_recording(_replica(store)).ingest_alert(second))
        check(bound in (None, inc["incident_id"]), f"crash before call {k}: {bound} became {inc['incident_id']}")
        ids.add(inc["incident_id"])
        if k == 0:
            total = [0]
            whole = copy.deepcopy(start)
            _recording(_replica(Counting(whole, before=lambda _n=0: total.__setitem__(0, total[0] + 1)))
                       ).ingest_alert(second)
            calls = total[0]
        k += 1
    check(calls > 3, f"{calls} calls, the test lost its subject")
    check(len(ids) == 1, f"the id depends on when the crash was: {sorted(ids)}")


def test_tracks_of_an_older_ws8():
    """An incident that is open during the upgrade keeps its id. A track without one yet gets an id of its own:
    nobody knows when it began, so an earlier incident may have had the short one."""
    for bound in (True, False):
        NOW[0] = MIDNIGHT + 12 * HOUR
        c, store = _pair("redis")
        first = _actor(c.ingest_alert(_alert("a0", "TA0043", t=NOW[0])))
        if bound:
            first = _actor(c.ingest_alert(_alert("a1", "TA0006", t=NOW[0])))
        store.d[META].pop("recorded")                                       # the mark of the newer version
        got = [_actor(_recording(_replica(store)).ingest_alert(_alert(f"b{i}", "TA0008", t=NOW[0] + i)))
               for i in range(3)]
        ids = {i["incident_id"] for i in got}
        check(len(ids) == 1 and (ids == {_plain(NOW[0])}) is bound, f"bound={bound}: {ids}, before {first}")
        check(not any(i["members_recorded"] for i in got), f"bound={bound}: an old track claims to be recorded")


def test_the_number_at_the_end():
    """The end of an id stays a number (a ws8 from before this change reads it), and a hostile name cannot make
    an id that belongs to another entity, or one that is too long for OpenSearch (512 bytes, report id included)."""
    ids = set()
    names = ("mallory", f"mallory:{T0 // DAY}", "mallory:" + str(MIDNIGHT + 23 * HOUR), "x" * 5000, "x" * 5000 + "y",
             "é" * 300, "")
    for tenant in ("acme", "t" * 63):
        for late in (0, DAY):
            NOW[0] = MIDNIGHT + 23 * HOUR
            c, _store = _pair("redis")
            for actor in names:
                for i, tactic in enumerate(("TA0043", "TA0006")):
                    got = _actor(c.ingest_alert(dict(_alert(f"n{i}", tactic, actor=actor, t=NOW[0] - late),
                                                     tenant_id=tenant)))
                if got is None:
                    check(actor == "", f"no incident for {actor[:20]!r}")
                    continue
                iid = got["incident_id"]
                check(iid.rsplit(":", 1)[1].isdigit(), f"{iid[:40]}...{iid[-20:]}")
                check(len(f"{iid}:incident-report".encode()) <= 512, f"{len(iid.encode())} bytes: {iid[:30]}...")
                check(iid not in ids, f"two tracks, one id: {iid[:60]}")
                ids.add(iid)
    check(len(ids) == 24, f"{len(ids)} ids, the test lost its subject")


def main():
    now = NOW[0]
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            NOW[0] = now
    if FAILS:
        print(f"[FAIL] ws8 incident ids: {len(FAILS)} problem(s)")
        for f in FAILS[:25]:
            print("   -", f[:400])
        sys.exit(1)
    print("[OK] ws8 incident ids: an attack that returns after its track expired gets an id of its own; redelivery, "
          "crash, replicas and midnight keep the id; the 10 minute margin; one incident_day in every message; tracks of an older ws8")


if __name__ == "__main__":
    main()
