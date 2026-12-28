"""WS-8: every alert that leaves an incident's member list has a record.

All members of an incident = its `member_alert_ids` plus the `incident.members` records with
its id. Checked here on both state backends: the losses the design measured
(docs/design/proposals/2026-12-incident-members.md), a late alert, a full replay, a crash
before every single call, two replicas interleaved at every call, open tracks of an older
ws8, two tenants, and the cost per alert.

Zero-infra: Redis is the stand-in from test_shared_state.py. The real Lua step runs in
test_track_state_redis_live.py (CI redis-integration and redis-legacy).

Run: python services/ws8-correlation/test_member_records.py
"""
from __future__ import annotations

import copy
import json
import random
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared.bus import Bus  # noqa: E402
from shared.window import DequeWindowCounter  # noqa: E402
from main import make_handler  # noqa: E402
from test_shared_state import NOW, T0, FakeRedis, _alert, _replica  # noqa: E402
from test_track_bounds import CAP, KEY, WINDOW_KEY, Counting, _actor, _stream  # noqa: E402

FAILS: list[str] = []
META, SIDE = f"ws8:state:meta:{KEY}", f"ws8:state:side:{KEY}"
HOUR = 3_600_000


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def _with_records(c, sink):
    c.on_leave = lambda record: sink.append(copy.deepcopy(record))
    return c


def _backends(sink, cap=CAP):
    yield "memory", _with_records(_replica(None, shared=False, wc=DequeWindowCounter(), member_cap=cap), sink)
    yield "redis", _with_records(_replica(FakeRedis(), member_cap=cap), sink)


def _missing(alerts, live, records):
    return sorted({a["alert_id"] for a in alerts} - set(live) - {r["alert_id"] for r in records})


def _key(record):
    return record["tenant_id"], record["incident_id"], record["alert_id"]


def test_no_member_is_lost():
    n = 5 * CAP
    second_last = [_alert(f"m{i:05d}", "TA0008" if i == n - 1 else "TA0006", t=T0 + i * 1000) for i in range(n)]
    late = _stream(n)[1:] + [_alert("late", "TA0043", t=T0 - 5000)]
    now = NOW[0]
    for case, alerts, step in (("recon first", _stream(n), 0), ("incident forms at the end", second_last, 0),
                               ("late alert", late, 0), ("one an hour, 72 h", _stream(72), HOUR)):
        records: list = []
        for name, c in _backends(records, cap=200 if step else CAP):
            who = f"{name}, {case}"
            records.clear()
            NOW[0], inc = now, None
            for al in alerts:
                if step:
                    NOW[0] += step
                    al = dict(al, time=NOW[0])
                before = len(records)
                inc = _actor(c.ingest_alert(al)) or inc
                check(len(records) - before <= 1, f"{who}: {len(records) - before} records for one alert")
            NOW[0] = now
            check(inc is not None and records, f"{who}: no incident or no member left, the test lost its subject")
            gone = _missing(alerts, inc["member_alert_ids"], records)
            check(not gone, f"{who}: {len(gone)} of {len(alerts)} alerts cannot be found again: {gone[:3]}")
            check({r["incident_id"] for r in records} == {inc["incident_id"]},
                  f"{who}: records name {({r['incident_id'] for r in records})}, the incident is {inc['incident_id']}")
            check(inc["members_left"] is True and inc["members_recorded"] is True, f"{who}: fields {inc}")
            check(inc["truncated"] is (step == 0), f"{who}: truncated means the cap only: {inc['truncated']}")
            check(c.metrics()["ws8_members_left_total"] == len(records), f"{who}: the metric counts what left")


def test_nothing_left_nothing_said():
    records: list = []
    for name, c in _backends(records):
        inc = [_actor(c.ingest_alert(al)) for al in _stream(CAP)][-1]
        check(not records and inc["members_left"] is False and inc["members_recorded"] is True,
              f"{name}: {len(records)} records, {inc}")
        c.on_leave = None
        inc = _actor(c.ingest_alert(_alert("one-more", "TA0006", t=T0 + 900_000)))
        check(inc["members_left"] is True and inc["members_recorded"] is False,
              f"{name}: nobody keeps the records, so the incident must not say so: {inc}")


def test_replay_gives_the_same_records():
    alerts = _stream(4 * CAP)
    records: list = []
    for name, c in _backends(records):
        records.clear()
        for al in alerts:
            c.ingest_alert(al)
        first = {_key(r): r for r in records}
        NOW[0] += 60_000
        for al in alerts + alerts[:3]:
            c.ingest_alert(al)
        NOW[0] -= 60_000
        again = {_key(r): r for r in records}
        check(len(records) > len(first), f"{name}: the replay sent nothing again, the test lost its subject")
        check(again == first, f"{name}: the replay changed or added records: {len(first)} -> {len(again)}")


class Crash(Exception):
    pass


def test_crash_before_every_call():
    """ws8 dies before its k-th call (Redis or the bus), for every k; the alert comes again."""
    for what, base, al in (("cap", _stream(CAP), _alert("new", "TA0008", t=T0 + 500_000)),
                           ("cap, late alert", _stream(CAP), _alert("late", "TA0008", t=T0 - 5000)),
                           ("horizon", _stream(5), _alert("new", "TA0008", t=T0 + 500_000))):
        now, sent = NOW[0], []
        start = FakeRedis()
        warm = _with_records(_replica(start, member_cap=CAP), sent)
        for a in base:
            warm.ingest_alert(a)
        check(not sent, f"{what}: a member left too early")
        if what == "horizon":
            NOW[0] += warm.horizon_ms + 1000
            aged = {"m00000", "m00001"}         # the others stay in the window
            for m in start.d[WINDOW_KEY]:
                if m not in aged:
                    start.d[WINDOW_KEY][m] = NOW[0]
        k, calls = 0, 1
        while k < calls:
            store, got, seen = copy.deepcopy(start), [], [0]

            def step(_n=0, k=k, seen=seen):
                seen[0] += 1
                if seen[0] == k + 1:
                    raise Crash

            c = _replica(Counting(store, before=step), member_cap=CAP)

            def on_leave(record, step=step, got=got):
                step()
                got.append(record)

            c.on_leave = on_leave
            try:
                c.ingest_alert(al)
            except Crash:
                pass
            calls = max(calls, seen[0] + 1)
            live = set(store.d.get(SIDE, {}))
            gone = _missing(base, live, got)
            check(not gone, f"{what}: crash before call {k}: {gone} left without a record")
            inc = _actor(_with_records(_replica(store, member_cap=CAP), got).ingest_alert(al))
            gone = _missing(base + [al], inc["member_alert_ids"], got)
            check(not gone, f"{what}: crash before call {k}, then again: {gone} are lost")
            check(inc["members_left"] is True, f"{what}: crash before call {k}: members_left is not set")
            k += 1
        check(calls >= 8, f"{what}: only {calls} calls, the test lost its subject")
        NOW[0] = now


def test_failed_publish_keeps_the_member():
    def refuse(_record):
        raise ConnectionError("bus down")

    for name, c in _backends([]):
        for al in _stream(CAP):
            c.ingest_alert(al)
        c.on_leave = refuse
        try:
            c.ingest_alert(_alert("new", "TA0006", t=T0 + 500_000))
            check(False, f"{name}: a failed publish must fail the alert")
        except ConnectionError:
            pass
        side, meta = c.state.snapshot(KEY)
        check("m00000" in side and "m00000" in c.window_counter.members(KEY),
              f"{name}: the member left although its record was not sent")
        check(not meta["truncated"] and not meta["left"], f"{name}: the track says a member left: {meta}")


def test_two_replicas_interleaved_at_every_call():
    """Replica A handles a whole alert before the k-th call of replica B, for every k."""
    late = _alert("late", "TA0006", t=T0 - 5000)
    new_b = _alert("b-new", "TA0008", t=T0 + 500_000)
    last = _alert("z-last", "TA0006", t=T0 + 900_000)
    for size in (CAP - 1, CAP, 3 * CAP):
        base = _stream(size)
        for what, al_a in (("new alert", _alert("a-new", "TA0006", t=T0 + 500_500)), ("evicted again", base[0]),
                           ("current member again", base[-1]), ("late alert", late), ("same alert", new_b)):
            start, before = FakeRedis(), []
            warm = _with_records(_replica(start, member_cap=CAP), before)
            for al in base:
                warm.ingest_alert(al)
            k, calls = 0, 1
            while k < calls:
                store, records, n = copy.deepcopy(start), list(before), [0]
                a = _with_records(_replica(store, member_cap=CAP), records)

                def turn(_n=0, k=k, n=n, a=a, al_a=al_a):
                    n[0] += 1
                    if n[0] == k + 1:
                        a.ingest_alert(al_a)

                b = _replica(Counting(store, before=turn), member_cap=CAP)

                def on_leave(record, turn=turn, records=records):
                    turn()
                    records.append(record)

                b.on_leave = on_leave
                b.ingest_alert(new_b)
                calls = n[0]
                inc = _actor(_with_records(_replica(store, member_cap=CAP), records).ingest_alert(last))
                who = f"track of {size}, {what} before call {k} of {calls}"
                gone = _missing(base + [al_a, new_b, last], inc["member_alert_ids"], records)
                check(not gone, f"{who}: lost {gone[:3]}")
                check({r["incident_id"] for r in records} == {inc["incident_id"]}, f"{who}: more than one incident id")
                by_key: dict = {}
                for r in records:
                    check(by_key.setdefault(_key(r), r) == r, f"{who}: two different records under one key: {r}")
                k += 1
            check(calls >= 6, f"only {calls} calls interleaved, the test lost its subject")


class _Turns:
    """Runs replicas in threads of which only one moves at a time: ``pick(ready)`` says which one
    makes its next call (Redis or bus). Every order of calls can be played that way."""

    def __init__(self, jobs, pick):
        self.go = [threading.Semaphore(0) for _ in jobs]
        self.back = threading.Semaphore(0)
        self.done = [False] * len(jobs)
        self.failed: list = []
        threads = [threading.Thread(target=self._run, args=(i, job), daemon=True) for i, job in enumerate(jobs)]
        for t in threads:
            t.start()
        while not all(self.done):
            i = pick([i for i, d in enumerate(self.done) if not d])
            self.go[i].release()
            self.back.acquire()
        if self.failed:
            raise self.failed[0]

    def _run(self, i, job):
        self.go[i].acquire()
        try:
            job(lambda *_a: self.step(i))
        except Exception as exc:  # noqa: BLE001 - raised again by the test itself
            self.failed.append(exc)
        self.done[i] = True
        self.back.release()

    def step(self, i):
        self.back.release()
        self.go[i].acquire()


def _play(base, per_replica, pick):
    """The production handler on every replica, one shared store and bus. -> (messages, final graph)"""
    store, out = FakeRedis(), []

    class _Out:
        def __init__(self, step=lambda: None):
            self.step = step

        def produce(self, topic, key, payload):
            self.step()
            out.append((topic, copy.deepcopy(payload)))

    warm = make_handler(_Out(), _replica(store, member_cap=4))
    for al in base:
        warm(al)

    def job(alerts):
        def run(step):
            handle = make_handler(_Out(step), _replica(Counting(store, before=step), member_cap=4))
            for al in alerts:
                out.append(("start", al["alert_id"]))
                handle(al)
        return run

    _Turns([job(alerts) for alerts in per_replica], pick)
    fresh = _replica(copy.deepcopy(store), member_cap=4)
    fresh.on_leave = lambda _r: None
    inc = _actor(fresh.ingest_alert((base + [al for alerts in per_replica for al in alerts])[-1]))
    return out, fresh.incident_graph(inc["incident_id"])


def _check_last_message(who, alerts, out, graph):
    incs = [p for t, p in out if t == "incidents"]
    records = [p for t, p in out if t == "incident.members"]
    gone = _missing(alerts, incs[-1]["member_alert_ids"], records)
    check(not gone and incs[-1]["members_recorded"] is True,
          f"{who}: the last incident message lacks {gone} without a record, members_recorded "
          f"{incs[-1]['members_recorded']}")
    check([p for t, p in out if t == "incident.graph"][-1] == graph, f"{who}: the last graph is an older one")


def test_last_message_is_the_newest_state():
    """WS-3 keeps the last incident message. Two replicas on one track must not leave an older state there."""
    a, b = _alert("a-new", "TA0008", t=T0 + 500_000), _alert("b-new", "TA0006", t=T0 + 500_001)
    for size in (2, 4):                                        # below the cap of 4, and at it
        base = _stream(size)
        for i in range(24):
            for j in range(1, 24):                             # A makes i calls, B j calls, then A ends, then B
                left = [i, j]

                def pick(ready, left=left):
                    for n in (0, 1):
                        if left[n] > 0 and n in ready:
                            left[n] -= 1
                            return n
                    return ready[0]

                out, graph = _play(base, [[a], [b]], pick)
                _check_last_message(f"track of {size}, A {i} calls, B {j} calls", base + [a, b], out, graph)
    for replicas, seeds in ((2, 100), (3, 200), (5, 100)):      # three alerts each, any order
        for seed in range(seeds):
            rnd = random.Random(seed)
            base, each = _stream(3), _load(replicas, 3, rnd)
            out, graph = _play(base, each, rnd.choice)
            _check_last_message(f"{replicas} replicas, seed {seed}", base + sum(each, []), out, graph)


def _load(replicas, n, rnd):
    return [[_alert(f"r{r}-{i}", "TA0006", t=T0 + 500_000 + rnd.randrange(50)) for i in range(n)]
            for r in range(replicas)]


def _a_sends_while_b_works(sending, rebuilt):
    """Replica A handles one alert. While its n-th incident message is on the way, B handles all of ``sending[n]``;
    right after A has built the incident again, before it asks once more, B handles the next of ``rebuilt``.
    -> (alerts, messages, how many incident messages A sent, final graph)"""
    store, out, sent, rebuilt = FakeRedis(), [], [0], list(rebuilt)

    class _Out:
        def __init__(self, before=lambda _topic: None):
            self.before = before

        def produce(self, topic, key, payload):
            self.before(topic)                                  # whoever works now is on the bus first
            out.append((topic, copy.deepcopy(payload)))

    base, new_a = _stream(3), _alert("a-new", "TA0008", t=T0 + 500_000)
    b = make_handler(_Out(), _replica(store, member_cap=4))
    for al in base:
        b(al)

    def before(topic):
        if topic == "incidents":
            sent[0] += 1
            for al in sending.get(sent[0], ()):
                b(al)

    replica_a = _replica(store, member_cap=4)
    rebuild = replica_a.rebuild

    def rebuild_then_b(incident_id):
        again = rebuild(incident_id)
        if rebuilt:
            b(rebuilt.pop(0))
        return again

    replica_a.rebuild = rebuild_then_b
    make_handler(_Out(before), replica_a)(new_a)
    alerts = base + [new_a] + sum(sending.values(), [])
    fresh = _with_records(_replica(copy.deepcopy(store), member_cap=4), [])
    inc = _actor(fresh.ingest_alert(alerts[-1]))
    return alerts, out, sent[0], fresh.incident_graph(inc["incident_id"])


def _b_alerts(n, first=0):
    return [_alert(f"b{i}", "TA0006", t=T0 + 500_001 + i) for i in range(first, first + n)]


def test_repeats_until_no_newer_alert_came_in_between():
    """One change while a message is on the way costs one repeat, never more. A change during that repeat
    needs another one: a sender that stops after its first repeat leaves an older state behind."""
    for changes in range(5):
        sending = {n + 1: _b_alerts(1, n) for n in range(changes)}
        alerts, out, sent, graph = _a_sends_while_b_works(sending, [])
        check(sent == changes + 1, f"{changes} changes while sending: {sent} messages, not {changes + 1}")
        _check_last_message(f"{changes} changes while sending", alerts, out, graph)
    alerts, out, sent, graph = _a_sends_while_b_works({1: _b_alerts(3)}, [])
    check(sent == 2, f"three alerts during one message: one repeat covers them all, {sent} messages were sent")
    _check_last_message("three alerts during one message", alerts, out, graph)


def test_no_repeat_when_a_newer_alert_sends_later_anyway():
    """The track changed while A sent, and again while A built the incident anew: that last alert sends its own
    message, so A's repeat would be out of date before it is sent. A asks before it repeats, and stops."""
    first, second = _b_alerts(2)
    alerts, out, sent, graph = _a_sends_while_b_works({1: [first]}, [second])
    check(sent == 1, f"A sent {sent} messages, the repeat was out of date already")
    check([p["member_count"] for t, p in out if t == "incidents"][-1] == 4, "the test lost its subject")
    _check_last_message("a newer alert after the rebuild", alerts + [second], out, graph)


def test_steady_alerts_do_not_hold_incidents_back():
    """Replicas that are busy on one track without a pause: whoever makes alerts all the time must not
    be able to delay the incident. Between two incident messages every replica begins one alert at most."""
    for replicas in (2, 3, 5):
        turn = [0]

        def in_turn(ready, turn=turn):
            turn[0] += 1
            return ready[turn[0] % len(ready)]

        for who, pick in (("in turn", in_turn), *((f"seed {s}", random.Random(s).choice) for s in range(5))):
            base, each = _stream(3), _load(replicas, 30, random.Random(1))
            out, graph = _play(base, each, pick)
            who = f"{replicas} replicas, {who}"
            gap = longest = 0
            for topic, _payload in out:
                gap = 0 if topic == "incidents" else gap + (topic == "start")
                longest = max(longest, gap)
            sent = sum(topic == "incidents" for topic, _payload in out)
            check(longest <= replicas and sent >= 30 * replicas,
                  f"{who}: {sent} messages for {30 * replicas} alerts, {longest} alerts begun without one")
            _check_last_message(who, base + sum(each, []), out, graph)


def test_one_message_per_alert_without_a_second_replica():
    alerts = _stream(9)
    out, _graph = _play(alerts, [], lambda ready: ready[0])
    check([t for t, _p in out if t != "incident.members"] == ["incidents", "incident.graph"] * 8,
          f"one incident and one graph per alert once two tactics are seen: {[t for t, _p in out]}")


def test_open_track_of_an_older_ws8():
    """Redis holds tracks without the mark: members may have left them unrecorded."""
    for truncated in (False, True):
        store, records = FakeRedis(), []
        old = _with_records(_replica(store, member_cap=CAP), [])
        for al in _stream(CAP + (5 if truncated else 0)):
            old.ingest_alert(al)
        for field in ("recorded", "left"):
            store.d[META].pop(field, None)                       # what the older version leaves behind
        c = _with_records(_replica(store, member_cap=CAP), records)
        for i in range(3):
            inc = _actor(c.ingest_alert(_alert(f"n{i}", "TA0006", t=T0 + 500_000 + i)))
        check(inc["members_recorded"] is False, f"truncated={truncated}: an old track claims to be recorded")
        check(inc["members_left"] is True and len(records) == 3,
              f"truncated={truncated}: from the upgrade on members are recorded: {len(records)}, {inc}")

    store = FakeRedis()
    c = _with_records(_replica(store, member_cap=CAP), [])
    for al in _stream(5):
        c.ingest_alert(al)
    del store.d[META]                                            # lost while the members are still there
    inc = _actor(c.ingest_alert(_alert("n", "TA0008", t=T0 + 500_000)))
    check(inc is not None and inc["members_recorded"] is False,
          f"a track that lost its history claims to be recorded: {inc}")


def _expire(c, store):
    """More than a horizon without an alert: what EXPIRE does on Redis, and the sweep in memory."""
    if store is not None:
        store.d.clear()
        c._last_incident.clear()
    else:
        c._sweep_dead_tracks(NOW[0])


def test_second_track_under_the_same_id():
    """A track goes idle for a horizon and expires; alerts with older times then begin a new track that
    gets the same incident id. What the first one held has no record, so `members_recorded` must be false."""
    now, day = NOW[0], 86_400_000
    midnight = T0 // day * day
    for name in ("memory", "redis"):
        # the found case: a log uploaded at 23:00, the next one at 23:30 a day later, both of the first day
        NOW[0] = midnight + 23 * HOUR
        records: list = []
        store = FakeRedis() if name == "redis" else None
        c = _with_records(_replica(store, shared=store is not None, member_cap=CAP,
                                   wc=None if store is not None else DequeWindowCounter()), records)
        for i, tactic in enumerate(("TA0043", "TA0006")):
            first = _actor(c.ingest_alert(_alert(f"a{i}", tactic, t=midnight + HOUR + i)))
        NOW[0] += day + HOUR // 2
        _expire(c, store)
        for i, tactic in enumerate(("TA0043", "TA0006")):
            second = _actor(c.ingest_alert(_alert(f"b{i}", tactic, t=midnight + 2 * HOUR + i)))
        check(first["incident_id"] == second["incident_id"], f"{name}: other ids, the test lost its subject")
        check(first["members_recorded"] is True, f"{name}: the first track is certain: {first}")
        check(second["members_recorded"] is False,
              f"{name}: {first['member_alert_ids']} are neither listed nor recorded, the incident says complete")

        # every pair of tracks around midnight, event times up to the five minutes ahead that ws8 accepts
        same = certain = 0
        minutes = (-1435, -725, -20, -11, -6, -4, -1, 0, 1, 4, 6, 11, 700)
        ages = (-5, -4, 0, 1, 5, 30, 1440, 3000)
        for created in minutes:
            for idle in (1440, 1441, 1446, 1500, 2880):
                for age_1 in ages:
                    for age_2 in ages:
                        store = FakeRedis() if name == "redis" else None
                        c = _with_records(_replica(store, shared=store is not None, member_cap=CAP,
                                                   wc=None if store is not None else DequeWindowCounter()), [])
                        got = []
                        for n, (at, age) in enumerate(((created, age_1), (created + idle, age_2))):
                            NOW[0] = midnight + at * 60_000 + n * 1001      # EXPIRE is the horizon and a second
                            if n:
                                _expire(c, store)
                            for i, tactic in enumerate(("TA0043", "TA0006")):
                                inc = _actor(c.ingest_alert(_alert(f"{n}{i}", tactic, t=NOW[0] - age * 60_000)))
                            got.append(inc)
                        certain += got[1]["members_recorded"]
                        if got[0]["incident_id"] == got[1]["incident_id"]:
                            same += 1
                            check(got[1]["members_recorded"] is False,
                                  f"{name}: created {created} min, idle {idle}, events {age_1}/{age_2} min old: "
                                  f"the same id twice and members_recorded")
        check(same > 50 and certain > 500, f"{name}: {same} equal ids, {certain} certain: the test lost its subject")
    NOW[0] = now


def test_certain_only_for_an_id_of_its_own_time():
    """When a track reads `members_recorded: true` at all: its id is of the time it was created at."""
    now, day = NOW[0], 86_400_000
    midnight = T0 // day * day
    for name, minute, age, horizon_id, want in (
            ("midday", 720, 0, None, True), ("one minute past midnight", 1, 0, None, True),
            ("nine minutes before midnight", 1431, 0, None, False), ("events of yesterday", 30, 60, None, False),
            ("id made under a shorter horizon", 720, 0, T0 // HOUR, False),
            ("id made under a longer horizon", 720, 0, T0 // (7 * day), False)):
        for backend, c in _backends([]):
            NOW[0] = midnight + minute * 60_000
            if horizon_id is not None:
                c.state.bind_incident_id(KEY, f"{KEY}:{horizon_id}")
            for i, tactic in enumerate(("TA0043", "TA0006")):
                inc = _actor(c.ingest_alert(_alert(f"a{i}", tactic, t=NOW[0] - age * 60_000)))
            check(inc["members_recorded"] is want, f"{backend}, {name}: members_recorded {inc['members_recorded']}")
    NOW[0] = now


def test_member_table_lost_alone():
    """The member table expired or was lost, the rest of the track was not: its members are unknown."""
    store = FakeRedis()
    c = _with_records(_replica(store, member_cap=CAP), [])
    for al in _stream(5):
        inc = _actor(c.ingest_alert(al))
    check(inc["members_recorded"] is True, f"{inc}")
    del store.d[SIDE]
    for i in range(3):
        inc = _actor(c.ingest_alert(_alert(f"n{i}", "TA0008", t=T0 + 500_000 + i)))
        check(inc["members_recorded"] is False, f"five members are gone without a record: {inc}")


def test_tracks_do_not_mix():
    """Two tenants with the same alert ids, and the actor and ip track of one alert."""
    records: list = []
    for name, c in _backends(records):
        records.clear()
        for al in _stream(CAP + 3):
            al = dict(al, src_endpoint={"ip": "203.0.113.9"})
            c.ingest_alert(al)
            c.ingest_alert(dict(al, tenant_id="globex"))
        by_incident: dict = {}
        for r in records:
            check(r["incident_id"].startswith(r["tenant_id"] + ":"), f"{name}: {r}")
            by_incident.setdefault(r["incident_id"], []).append(r["alert_id"])
        check(len(by_incident) == 4 and all(sorted(v) == ["m00000", "m00001", "m00002"] for v in by_incident.values()),
              f"{name}: {by_incident}")


def test_record_payload():
    records: list = []
    for name, c in _backends(records):
        records.clear()
        for al in _stream(CAP + 1):
            c.ingest_alert(al)
        day = T0 // 86_400_000 * 86_400_000
        check(records == [{"v": 1, "incident_id": f"{KEY}:{T0 // c.horizon_ms}", "tenant_id": "acme",
                           "alert_id": "m00000", "alert_time": T0, "incident_day": day}], f"{name}: {records}")
    # an id minted under another horizon setting must not name a day in the year 3000
    c = _with_records(_replica(None, shared=False, wc=DequeWindowCounter(), member_cap=1), records)
    c.state.cids[KEY] = f"{KEY}:{T0 // HOUR}"
    records.clear()
    for al in _stream(2):
        c.ingest_alert(al)
    check(records[0]["incident_day"] == day, f"day of an id minted with another horizon: {records}")


def test_one_day_per_incident_past_midnight():
    """A record sent again after midnight must reach the same daily index, or it is stored twice."""
    now, records = NOW[0], []
    alerts = _stream(3 * CAP)
    for name, c in _backends(records):
        records.clear()
        NOW[0] = T0 // 86_400_000 * 86_400_000 + 86_400_000 - 1000
        for al in alerts:
            c.ingest_alert(al)
        first = {_key(r): r for r in records}
        NOW[0] += 2000
        for al in alerts:
            c.ingest_alert(al)
        check(len(records) > len(first) and {_key(r): r for r in records} == first,
              f"{name}: a replay after midnight changed the records")
    NOW[0] = now


def test_on_the_bus_before_it_leaves():
    """The production wiring: the record is on `incident.members`, keyed by the incident,
    while the member is still in the track."""
    bus, c = Bus(), _replica(None, shared=False, wc=DequeWindowCounter(), member_cap=CAP)
    there, produce = [], bus.produce

    def spy(topic, key, payload):
        if topic == "incident.members":
            there.append(payload["alert_id"] in c.state.sides[KEY]
                         and payload["alert_id"] in c.window_counter.members(KEY))
        return produce(topic, key=key, payload=payload)

    bus.produce = spy
    handle = make_handler(bus, c)
    alerts = _stream(3 * CAP)
    for al in alerts:
        handle(al)
    msgs = list(bus.consume("incident.members", group="t"))
    live = [m.payload for m in bus.consume("incidents", group="t")][-1]["member_alert_ids"]
    check(there == [True] * (2 * CAP), f"published after the member left: {there.count(False)} of {len(there)}")
    check(all(m.key == m.payload["incident_id"] for m in msgs), "partition key must be the incident id")
    check(not _missing(alerts, live, [m.payload for m in msgs]), "a member is missing on the bus")


def test_cost_per_alert():
    """At the cap an alert costs one more produce call and no Redis call. A track that never
    becomes an incident also binds its id, one round trip more."""
    for what, alerts, extra in (("incident", _stream(10 * CAP), 0),
                                ("one tactic", [dict(a, mitre={"tactic": "TA0006"}) for a in _stream(10 * CAP)], 1)):
        records: list = []
        client = Counting(FakeRedis())
        c = _with_records(_replica(client, member_cap=CAP), records)
        cost = []
        for al in alerts:
            client.trips = client.entries = 0
            sent = len(records)
            c.ingest_alert(al)
            cost.append((client.trips, client.entries, len(records) - sent))
        full, late = cost[CAP - 1], cost[-1]          # the last alert that evicts nothing, and the last of all
        print(f"   redis, cap {CAP}, {what}: nothing leaves {full[0]} round trips / {full[1]} entries / {full[2]} "
              f"records; one leaves {late[0]} / {late[1]} / {late[2]}; record {len(json.dumps(records[-1]))} bytes")
        # leaving itself takes two calls (window, member table), as before the records
        check(late[0] == full[0] + 2 + extra and late[2] == 1, f"{what}: cost {full} -> {late}")
        check(cost[2 * CAP:] == [late] * (8 * CAP), f"{what}: the cost per alert is not flat")


def main():
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    if FAILS:
        print(f"[FAIL] ws8 member records: {len(FAILS)} problem(s)")
        for f in FAILS[:25]:
            print("   -", f)
        sys.exit(1)
    print("[OK] ws8 member records (live list + records = every member; late alert, replay, crash and second replica "
          "at every call, open tracks of an older ws8, two tenants, one record per alert at the cap) PASS")


if __name__ == "__main__":
    main()
