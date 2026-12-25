"""An OpenSearch outage must not turn valid messages into dead letters.

Until this suite existed every failed write used up one of a message's
redeliveries (5, one a minute). An outage of more than about five minutes sent
every waiting event and alert to the dead letters although nothing was wrong
with them.

The real handlers, the real ``OpenSearchStore`` (its HTTP connection replaced by
one that answers like OpenSearch) and the real topic worker run in virtual time
on the real Redis bus code over tools/fake_redis_streams.py. Not a proof about a
real OpenSearch: the error bodies are written from its documentation.

Run: python services/ws3-indexer/test_store_outage.py
"""
from __future__ import annotations

import contextlib
import errno
import http.client
import io
import json
import os
import socket
import sys
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "tools"))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
os.environ["BUS_BACKEND"] = "memory"

try:
    import redis  # noqa: F401
except ImportError:
    print("[SKIP] test_store_outage: redis-py is not installed (it is in the gate's requirements)")
    sys.exit(0)

import seal  # noqa: E402
from fake_redis_streams import FakeRedis, Sim, redis_bus  # noqa: E402
from main import build_handlers  # noqa: E402
from router import route  # noqa: E402
from shared.runner import HealthState  # noqa: E402
from shared.tenant_gate import TenantGate  # noqa: E402
import storage.opensearch  # noqa: E402
from storage.opensearch import OpenSearchStore, PartialAnswer  # noqa: E402
from storage.outage import ItemRejected, unavailable  # noqa: E402

FAILS: list[str] = []
HOUR = 3600


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class FakeOpenSearch:
    """Answers the requests ws3's write path makes. ``down``: None, or what every
    request meets ("refused", "timeout", "reset", or an HTTP status).
    ``refuse(index, doc)``: a per-document (status, error type), or None.
    ``no_shard(index)``: the index has no shard to write to. As in OpenSearch, the
    documents for other indices are written at once, and the answer waits for the
    missing shard as long as the request's ``timeout`` says (default: a minute);
    the client leaves after its own."""

    def __init__(self):
        self.docs: dict[tuple[str, str], tuple[dict, int]] = {}
        self.down = None
        self.refuse = lambda index, doc: None
        self.no_shard = lambda index: False
        self.sleep, self.client_timeout = (lambda _s: None), 10.0
        self.waits, self.waited = False, 0.0
        self.requests = 0

    def write(self, op, index, doc_id, doc, seq_no=None) -> tuple[int, dict]:
        if self.no_shard(index):
            self.waits = True
            return 503, {"error": {"type": "unavailable_shards_exception", "reason": "r"}, "status": 503}
        why = self.refuse(index, doc)
        if why:
            return why[0], {"error": {"type": why[1], "reason": "r"}, "status": why[0]}
        have = self.docs.get((index, doc_id))
        if (op == "create" and have) or (seq_no is not None and (not have or have[1] != seq_no)):
            return 409, {"error": {"type": "version_conflict_engine_exception", "reason": "r"}, "status": 409}
        self.docs[(index, doc_id)] = (doc, have[1] + 1 if have else 0)
        return (200, {"result": "updated"}) if have else (201, {"result": "created"})

    def answer(self, method, path, body) -> tuple[int, dict]:
        self.waits = False
        got = self._answer(method, path, body)
        if self.waits:
            asked = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query).get("timeout", ["60000ms"])[0]
            seconds = int(asked.removesuffix("ms")) / 1000
            self.waited += min(self.client_timeout, seconds)
            self.sleep(min(self.client_timeout, seconds))
            if seconds >= self.client_timeout:
                raise TimeoutError("timed out: 10.0.0.5")
        return got

    def _answer(self, method, path, body) -> tuple[int, dict]:
        self.requests += 1
        if self.down == "refused":
            raise ConnectionRefusedError(111, "Connection refused by 10.0.0.5")
        if self.down == "unknown host":
            raise socket.gaierror(-2, "Name or service not known: 10.0.0.5")
        if self.down == "timeout":
            raise TimeoutError("timed out: 10.0.0.5")
        if self.down == "reset":
            raise ConnectionResetError(104, "Connection reset by peer 10.0.0.5")
        if self.down:
            return self.down, {"error": {"type": "x", "reason": "r"}, "status": self.down}
        url = urllib.parse.urlsplit(path)
        if url.path == "/_bulk":
            lines, items = body.decode().splitlines(), []
            for head, doc in zip(lines[::2], lines[1::2]):
                (op, meta), = json.loads(head).items()
                status, out = self.write(op, meta["_index"], meta["_id"], json.loads(doc), meta.get("if_seq_no"))
                items.append({op: {**out, "status": status}})
            return 200, {"items": items}
        if url.path == "/_mget":
            return 200, {"docs": [self._get(d["_index"], d["_id"]) for d in json.loads(body)["docs"]]}
        if url.path.endswith("/_search"):
            return 200, {"hits": {"total": {"value": 0}, "hits": []}}
        index, _, doc_id = url.path.strip("/").partition("/_doc/")
        if method == "GET":
            got = self._get(index, urllib.parse.unquote(doc_id))
            return (200 if got["found"] else 404), got
        query = urllib.parse.parse_qs(url.query)
        seq_no = int(query["if_seq_no"][0]) if "if_seq_no" in query else None
        return self.write(query.get("op_type", ["index"])[0], index, urllib.parse.unquote(doc_id),
                          json.loads(body), seq_no)

    def _get(self, index, doc_id) -> dict:
        have = self.docs.get((index, doc_id))
        return {"_index": index, "_id": doc_id, "found": have is not None,
                **({"_source": have[0], "_seq_no": have[1], "_primary_term": 1} if have else {})}

    def store(self) -> OpenSearchStore:
        server, store = self, OpenSearchStore("http://opensearch:9200")
        self.client_timeout = store.timeout

        class Response:
            reason = "r"

            def __init__(self, status, payload):
                self.status, self._payload = status, payload

            def read(self):
                return self._payload

        class Connection:
            def request(self, method, path, body=None, headers=None):
                self.pending = server.answer(method, path, body)

            def getresponse(self):
                status, payload = self.pending
                return Response(status, json.dumps(payload).encode())

            def close(self):
                pass
        setattr(store, "_connection", Connection)
        return store


@contextlib.contextmanager
def max_wait_hours(hours):
    os.environ["BUS_REFUSED_MAX_WAIT_HOURS"] = str(hours)
    try:
        yield
    finally:
        del os.environ["BUS_REFUSED_MAX_WAIT_HOURS"]


DAY_MS = 86_400_000
#: Noon UTC of yesterday: inside the window in which a document's own date names its index
#: (router._day_index), whatever day the suite runs on.
T0 = (int(time.time() * 1000) // DAY_MS - 1) * DAY_MS + DAY_MS // 2


def event(n: int, tenant: str = "default") -> dict:
    return {"class_uid": 3002, "time": T0 + n, "event_id": f"evt-{n}",
            "siem": {"tenant": tenant, "sector": "common", "ingest_id": f"ing-{n}", "received_ms": T0 + n}}


def alert(n: int) -> dict:
    return {"alert_id": f"al-{n}", "time": T0 + n, "score": 80, "tenant_id": "default"}


class Run:
    """One ws3 topic worker on a fake Redis and a fake OpenSearch."""

    def __init__(self, topic: str, bulk: bool = True):
        self.topic = topic
        self.server, self.search = FakeRedis(), FakeOpenSearch()
        self.bus, self.sim = redis_bus(self.server), Sim(self.server)
        self.search.sleep = self.sim.sleep
        os.environ["WS3_BULK"] = "1" if bulk else "0"
        self.handlers = build_handlers(self.search.store(), leaves=seal.LeafPublisher(self.bus),    # as main() does
                                       gate=TenantGate("ws3-indexer", {}), bus_factory=lambda: self.bus)
        self.group, self.handler = self.handlers[topic]
        self.log = ""

    def send(self, *payloads):
        for p in payloads:
            self.bus.produce(self.topic, key="k", payload=p)

    def go(self, seconds: float):
        """A second call is a restart: a new worker that remembers nothing."""
        self.state = HealthState()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sim.run(self.bus, self.topic, self.group, self.handler, seconds, state=self.state)
        self.log = out.getvalue()
        return self

    @property
    def dead(self) -> list[dict]:
        return [json.loads(f["payload"]) for _i, f in self.server.streams.get(f"{self.topic}.deadletter", [])]

    def shown(self) -> dict:
        """What `/ready` says about the topic."""
        with self.sim.clock():
            return self.state.waiting().get(self.topic, {})

    @property
    def stored(self) -> list[dict]:
        return [doc for doc, _seq in self.search.docs.values()]

    @property
    def waiting(self) -> dict:
        return self.server.counts(self.topic, self.group)


#: what a real installation meets -> (whole-request state, per-document refusal)
OUTAGES = {
    "connection refused": ("refused", None),
    "the host name is gone": ("unknown host", None),
    "no answer (timeout)": ("timeout", None),
    "connection reset": ("reset", None),
    "503 for every request": (503, None),
    "502 from a proxy": (502, None),
    "429 for every request": (429, None),
    "401, the password was changed": (401, None),
    "disk above the flood-stage mark, 429": (None, (429, "cluster_block_exception")),
    "read-only indices, 403": (None, (403, "cluster_block_exception")),
    "red cluster, no shard to write to": (None, (503, "unavailable_shards_exception")),
    "write queue full": (None, (429, "rejected_execution_exception")),
    "shard limit reached, no new index": (None, (400, "validation_exception")),
}


def incident(version: int) -> dict:
    return {"incident_id": "inc-1", "tenant_id": "default", "first_seen": T0, "v": version}


def entity(version: int) -> dict:
    return {"entity_id": "ent-1", "entity_type": "ip", "tenant_id": "default", "first_seen_ms": T0,
            "v": version}


def versioned_alert(version: int) -> dict:
    return {**alert(1), "v": version}


def test_valid_messages_survive_every_outage():
    for name, (down, refusal) in OUTAGES.items():
        for topic, make in (("normalized.events", event), ("scored.events", event), ("alerts", alert)):
            for bulk in (True, False) if topic != "scored.events" else (True,):
                run = Run(topic, bulk)
                run.send(*(make(n) for n in range(40)))
                run.search.down = down
                if refusal:
                    run.search.refuse = lambda _i, _d, why=refusal: why
                run.go(900)
                where = f"{name}, {topic}, {'bulk' if bulk else 'per document'}"
                check(not run.dead, f"{where}: {len(run.dead)} of 40 valid messages dead-lettered during the outage")
                check(max(run.waiting.values(), default=0) == 0, f"{where}: redeliveries used up: {run.waiting}")
                shown = run.shown()
                check(shown.get("others_pass") is False and shown["for"].startswith("OpenSearch: ")
                      and "10.0.0.5" not in shown["for"] + run.log, f"{where}: /ready shows {shown}")
                run.search.down, run.search.refuse = None, lambda _i, _d: None
                run.go(120)
                check(not run.dead, f"{where}: {len(run.dead)} dead letters after the recovery")
                check(len(run.search.docs) == 40, f"{where}: {len(run.search.docs)} of 40 stored after the recovery")
                check(not run.waiting and not run.shown(), f"{where}: {len(run.waiting)} still unacknowledged")


def test_the_store_fails_in_the_middle_of_operation():
    for name, (down, refusal) in OUTAGES.items():
        run = Run("normalized.events")

        def fail(run=run, down=down, refusal=refusal):
            run.search.down = down
            if refusal:
                run.search.refuse = lambda _i, _d: refusal

        def recover(run=run):
            run.search.down, run.search.refuse = None, lambda _i, _d: None
        for n in range(100):
            run.sim.at(n * 20, lambda n=n, run=run: run.send(event(n)))
        run.sim.at(305, fail)
        run.sim.at(1505, recover)
        run.go(2200)
        check(not run.dead, f"{name}: {len(run.dead)} dead letters")
        check(len(run.search.docs) == 100, f"{name}: {len(run.search.docs)} of 100 stored")


# --- one index refuses, the others do not -------------------------------------

def old_event(n: int) -> dict:
    """An event for the index of an earlier day (which may be read-only). Five days: an older
    date than WS3_INDEX_PAST_DAYS no longer reaches an index of its own."""
    e = event(n)
    return {**e, "time": e["time"] - 5 * DAY_MS, "event_id": f"old-{n}", "siem": {**e["siem"], "ingest_id": f"old-{n}"}}


OLD_INDEX = route(old_event(0))[0]


def read_only(index, _doc):
    return (403, "cluster_block_exception") if index == OLD_INDEX else None


def test_refused_messages_of_one_index_hold_up_nobody():
    """A sender can cause this: the event time comes from the log line."""
    for blocked, bulk in ((1, True), (60, True), (600, True), (60, False)):
        run = Run("normalized.events", bulk)
        run.search.refuse = read_only
        run.send(*(old_event(n) for n in range(blocked)))
        stored_after = []

        def look(n, run=run, stored_after=stored_after):
            stored_after.append(any(d["event_id"] == f"evt-{n}" for d in run.stored))
        for n in range(45):
            run.sim.at(120 + 60 * n, lambda n=n, run=run: run.send(event(n)))
            run.sim.at(120 + 60 * n + 40, lambda n=n: look(n))
        with max_wait_hours(2):
            run.go(0.8 * HOUR)
        where = f"{blocked} refused, {'bulk' if bulk else 'per document'}"
        check(all(stored_after), f"{where}: {stored_after.count(False)} of 45 others not stored within 40 s")
        check(not run.dead and len(run.waiting) == blocked, f"{where}: dead {len(run.dead)}, waiting {len(run.waiting)}")
        shown = run.shown()
        check(shown.get("for") == "OpenSearch: HTTP 403 cluster_block_exception" and shown["since_s"] > 0.7 * HOUR,
              f"{where}: /ready shows {shown}")
        run.search.refuse = lambda _i, _d: None
        run.go(200)
        check(len(run.search.docs) == 45 + blocked and not run.waiting, f"{where}: {len(run.search.docs)} stored at the end")


def test_a_flood_for_a_blocked_index_holds_up_nobody():
    """The others queue behind it in the stream: they must not wait for pauses."""
    run = Run("normalized.events")
    run.search.refuse = read_only
    run.send(*(old_event(n) for n in range(3000)))
    run.send(event(1))
    run.go(120)
    check([d["event_id"] for d in run.stored] == ["evt-1"], f"stored after two minutes: {len(run.stored)}")


def test_isolated_writes_cost_no_redelivery():
    """At the shard limit no new index can be created, but documents of existing
    indices are still updated now and then. That must not use up anything."""
    run = Run("normalized.events")
    new_index = route(event(0))[0]
    run.search.refuse = lambda index, _d: (400, "validation_exception") if index == new_index else None
    run.send(*(event(n) for n in range(50)))
    update = run.handlers["entity.updates"][1]
    for n in range(18):
        run.sim.at(300 + 600 * n, lambda n=n: update.handle_batch([entity(n)]))
        run.sim.at(500 + 600 * n, lambda n=n: run.send(old_event(n)))       # and in the same topic
    run.go(3 * HOUR)
    check(not run.dead, f"{len(run.dead)} of 50 valid events dead-lettered within three hours")
    check(set(run.waiting.values()) == {0} and len(run.waiting) == 50, f"counters {sorted(set(run.waiting.values()))}")


def test_when_a_refused_message_is_given_up():
    """Between half of BUS_REFUSED_MAX_WAIT_HOURS and all of it."""
    def blocked_run(blocked=3, others=70, every=120):
        run = Run("normalized.events")
        run.search.refuse = read_only
        run.send(*(old_event(n) for n in range(blocked)))
        for n in range(others):
            run.sim.at(every * n, lambda n=n: run.send(event(n)))
        return run
    run = blocked_run()
    run.go(0.48 * HOUR)
    check(not run.dead, f"{len(run.dead)} given up before half of the limit")
    run.go(0.48 * HOUR)
    check(not run.dead, "a restart must begin the time anew")
    run = blocked_run()
    run.go(HOUR)
    check([d["payload"]["event_id"] for d in run.dead] == ["old-0", "old-1", "old-2"] and not run.waiting,
          f"after the limit: {len(run.dead)} dead, {len(run.waiting)} waiting")
    run = blocked_run()
    run.sim.at(0.4 * HOUR, lambda: run.send(old_event(9)))
    run.go(0.85 * HOUR)
    check(len(run.dead) == 3 and len(run.waiting) == 1, "a younger message must get at least half of the time")
    run = blocked_run(others=5, every=300)      # the last one 20 minutes after the start
    run.go(3 * HOUR)
    check(not run.dead, "given up although nothing gets through any more")
    run = blocked_run(others=9, every=600)
    run.go(1.6 * HOUR)
    check(not run.dead, "given up although only nine others got through")
    run = blocked_run(others=0)
    run.go(8 * HOUR)
    check(not run.dead, "given up although nothing gets through, so nobody gains anything")
    run = blocked_run(blocked=40)
    run.go(1.2 * HOUR)
    check(not run.dead, f"{len(run.dead)} of 40 given up although fewer got through than wait")
    run = blocked_run(blocked=40)
    run.go(1.8 * HOUR)
    check(len(run.dead) == 40, f"{len(run.dead)} of 40 given up after more got through than wait")
    for hours, dead in ((0, 0), (0.5, 3), (2, 3), (4, 0)):
        run = blocked_run()
        with max_wait_hours(hours):
            run.go(1.9 * HOUR)
            check(len(run.dead) == dead, f"BUS_REFUSED_MAX_WAIT_HOURS={hours}: {len(run.dead)} dead after 1.9 hours")
    for value in ("-1", "soon", "nan", "inf"):
        with max_wait_hours(value):
            try:
                Run("normalized.events").go(1)
                FAILS.append(f"BUS_REFUSED_MAX_WAIT_HOURS={value} is accepted")
            except ValueError as exc:
                check("BUS_REFUSED_MAX_WAIT_HOURS" in str(exc), str(exc))


def test_time_in_which_nothing_got_through_does_not_count():
    """Seven hours without any write, then all indices but one work again. The
    messages for that one are old, but giving up on them gains something only now."""
    for down in ("refused", "timeout", 503):
        run = Run("normalized.events")
        run.send(event(99))
        run.sim.at(5, lambda run=run: run.send(*(old_event(n) for n in range(3))))
        run.sim.at(12, lambda run=run: run.send(*(event(n) for n in range(80, 90))))     # more than wait
        run.search.refuse = read_only
        run.sim.at(20, lambda run=run, down=down: setattr(run.search, "down", down))
        run.sim.at(7 * HOUR, lambda run=run: setattr(run.search, "down", None))
        for n in range(20):
            run.sim.at(7 * HOUR + 60 * n, lambda n=n, run=run: run.send(event(n)))
        run.go(7 * HOUR + 1200)
        check(not run.dead and len(run.waiting) == 3 and len(run.stored) == 31,
              f"{down}: {len(run.dead)} dead letters, {len(run.waiting)} waiting, {len(run.stored)} stored")


def test_which_failures_stop_the_topic():
    """The table in storage/outage.py. Names no address, whatever the text says."""
    from urllib.error import HTTPError, URLError
    nothing = [ConnectionRefusedError("10.0.0.5"), socket.gaierror(-2, "10.0.0.5"), OSError(errno.EHOSTUNREACH, "10.0.0.5"),
               OSError(errno.ENETUNREACH, "10.0.0.5"), ItemRejected(401, None)]
    refused = [TimeoutError("10.0.0.5"), ConnectionResetError("10.0.0.5"), http.client.RemoteDisconnected("10.0.0.5"),
               *(ItemRejected(status, "x_exception") for status in (403, 429, 502, 503, 504)),
               ItemRejected(400, "validation_exception")]
    own = [ItemRejected(400, "mapper_parsing_exception"), ItemRejected(400, None), ItemRejected(404, "x"),
           ItemRejected(413, "x"), ItemRejected(500, "x"), ValueError("x"), RuntimeError("x")]
    for want, cases in ((True, nothing), (False, refused), (None, own)):
        for exc in cases:
            whole = (URLError(exc) if isinstance(exc, OSError) else
                     HTTPError("http://10.0.0.5", exc.status, "10.0.0.5", None, io.BytesIO(json.dumps(
                         {"error": {"type": exc.error_type, "reason": "10.0.0.5"}}).encode()))
                     if isinstance(exc, ItemRejected) else exc)
            for one in (exc, whole):
                got = unavailable(one)
                check((got.everything if got else None) is want, f"{one!r}: {got!r}")
                check(got is None or "10.0.0" not in str(got), f"names an address: {got}")
    check("evil" not in str(unavailable(ItemRejected(403, "evil 10.0.0.5"))), "an error type is not checked before it is shown")


def test_a_missing_shard_fails_only_its_own_messages():
    """The other documents of the request were written; if the client leaves before
    the answer, they count as refused, get no seal leaf, and wait or die with it."""
    for topic, make, bulk, every in (("normalized.events", event, True, 60),
                                     ("normalized.events", event, False, 600), ("alerts", alert, True, 60)):
        run = Run(topic, bulk)
        run.search.no_shard = lambda index: "hang" in index
        for n in range(1440):
            run.sim.at(1 + 5 * n, lambda n=n, run=run, make=make: run.send(make(n)))
        for n in range(7200 // every):
            run.sim.at(600 + every * n, lambda n=n, run=run, make=make: run.send(
                event(9000 + n, "hang") if make is event else {**alert(9000 + n), "tenant_id": "hang"}))
        late = []

        def look(run=run, late=late):
            stored = {str(d.get("event_id") or d["alert_id"]).split("-")[1] for d in run.stored}
            sent = int((run.sim.now - 1001 - 45) // 5)
            late.extend(n for n in range(max(0, sent - 60), max(0, sent)) if str(n) not in stored)
        for n in range(24):
            run.sim.at(300 * n, look)
        run.go(7300)
        where = f"{topic}, bulk={bulk}, one hanging message every {every} s"
        good_dead = [d for d in run.dead if "hang" not in json.dumps(d["payload"])]
        leaves = {json.loads(f["payload"])["doc_id"] for _i, f in run.server.streams.get("seal.leaves", [])}
        check(len(run.stored) == 1440 and not good_dead, f"{where}: {len(run.stored)} of 1440 others stored, {len(good_dead)} dead")
        check(len(leaves) == 1440, f"{where}: seal leaves for {len(leaves)} of 1440")
        check(not late, f"{where}: {len(late)} others not stored within 45 s")
        check(run.search.waited < 0.3 * 7300, f"{where}: {run.search.waited:.0f} of 7300 s spent on waiting for the shard")
        check(len(run.waiting) <= 7200 // every, f"{where}: {len(run.waiting)} waiting at the end")


def test_every_write_tells_the_server_how_long_to_wait():
    """Safely less than the client waits, even if the server waits twice."""
    pause, storage.opensearch._INDEX_BACKOFF_S = storage.opensearch._INDEX_BACKOFF_S, 0
    for timeout in (10.0, 3.0):
        paths = []
        store = OpenSearchStore("http://opensearch:9200", timeout=timeout)

        class Connection:
            def request(self, method, path, body=None, headers=None):
                paths.append(path)

            def getresponse(self):
                raise ConnectionResetError("stop here")

            def close(self):
                pass
        setattr(store, "_connection", Connection)
        for write in (lambda s: s.bulk_write([("index", "i", "1", {})]), lambda s: s.bulk_index([("i", "1", {})]),
                      lambda s: s.index("i", "1", {}), lambda s: s.index_if_absent("i", "1", {}),
                      lambda s: s.index_cas("i", "1", {}, (1, 1)), lambda s: s.index_cas("i", "1", {}, None)):
            paths.clear()
            with contextlib.suppress(OSError):
                write(store)
            asked = urllib.parse.parse_qs(urllib.parse.urlsplit(paths[0]).query).get("timeout", ["60000ms"])[0]
            check(0 < int(asked.removesuffix("ms")) * 2 < timeout * 1000, f"{paths[0]}: client timeout {timeout} s")
    storage.opensearch._INDEX_BACKOFF_S = pause


def test_a_lookup_without_some_shards_makes_the_message_wait():
    """The agreement with storage/opensearch.py: an exception that is a TimeoutError
    means "OpenSearch gave no (full) answer", whatever its class is called."""
    run = Run("entity.updates")
    store, start = run.search.store(), run.sim.now

    def lookup(_family, _body):         # complete for 10 s every two minutes, and after an hour
        if (run.sim.now - start) % 120 > 10 and run.sim.now - start < HOUR:
            raise PartialAnswer("2 of 3 shards answered by 10.0.0.5")
        return run.search.answer("POST", "/x/_search", None)[1]
    store._locate_search = lookup
    run.group, run.handler = build_handlers(store)["entity.updates"]
    for n in range(180):
        run.sim.at(5 + 20 * n, lambda n=n: run.send({**entity(1), "entity_id": f"ent-{n}"}))
    run.go(HOUR + 60)
    check(len(run.stored) == 180 and not run.dead and not run.waiting,
          f"{len(run.stored)} of 180 stored, {len(run.dead)} dead, {len(run.waiting)} waiting")
    check("no answer (PartialAnswer)" in run.log and "10.0.0.5" not in run.log, "the log names no reason, or an address")


def test_a_lost_shard_through_the_real_lookup():
    """The real search over an answer without one shard, through the real worker. The alerts wait without
    using up a delivery; with a shard lost for good they are stored after two minutes, without it. With the
    old counting (the failure is not a TimeoutError) the same wait costs deliveries: the last check."""
    def lost(until, bulk=True, counted=False, before=0.0):
        """An alert every 10 s for 10 minutes; one shard is missing until ``until``. ``before``: OpenSearch
        answers nothing at all that long first."""
        run = Run("alerts", bulk)
        store, start, answer, most = run.search.store(), run.sim.now, run.search._answer, [0]
        store._clock = lambda: run.sim.now  # type: ignore[method-assign,assignment]

        def with_shards(method, path, body):
            status, got = answer(method, path, body)
            if path.endswith("/_search") and status == 200:
                got = {**got, "_shards": {"total": 90, "failed": 0,
                                          "successful": 89 if run.sim.now - start < until else 90}}
            return status, got
        run.search._answer = with_shards  # type: ignore[method-assign]
        if counted:
            search = store._locate_search

            def as_own_failure(family, body):
                try:
                    return search(family, body)
                except PartialAnswer as exc:
                    raise RuntimeError(str(exc)) from exc
            store._locate_search = as_own_failure  # type: ignore[method-assign]
        run.group, run.handler = build_handlers(store)["alerts"]
        for n in range(60):
            run.sim.at(1 + 10 * n, lambda n=n: run.send(alert(n)))
        for n in range(1, 700):
            run.sim.at(n, lambda: most.append(max(run.waiting.values(), default=0)))
        if before:
            run.search.down = 503
            run.sim.at(before, lambda: setattr(run.search, "down", None))
        first = []
        for n in range(1, 1500):
            run.sim.at(n, lambda n=n: first.append(n) if run.stored and not first else None)
        run.go(before + 900)
        return run, first[0] if first else None, max(most)

    for bulk in (True, False):
        for until, before, earliest, latest in ((1e9, 0, 120, 160), (50, 0, 50, 85), (1e9, 400, 520, 590)):
            run, first, counted = lost(until, bulk, before=before)
            where = f"shard missing for {until:.0f} s, {before} s of 503 first, bulk={bulk}"
            check(first is not None and earliest <= first <= latest, f"{where}: first alert stored after {first} s")
            check(len(run.stored) == 60 and not run.dead and not run.waiting,
                  f"{where}: {len(run.stored)} of 60 stored, {len(run.dead)} dead, {len(run.waiting)} waiting")
            check(counted == 0, f"{where}: {counted} deliveries used up")
    check(lost(1e9, counted=True)[2] > 0, "the check of the deliveries sees none even when they are counted")


# --- which version of a record stays ------------------------------------------

VERSIONED = (("incidents", incident), ("entity.updates", entity), ("alerts", versioned_alert))


def test_an_outage_leaves_the_newest_version():
    for topic, make in VERSIONED:
        for kind, seconds in ((503, 20), (503, 45), (503, 120), (503, 1800), ("refused", 45), ("timeout", 600)):
            for bulk in (True, False):
                run = Run(topic, bulk)
                run.search.down = kind
                for v in range(1, 21):
                    run.sim.at(0.4 * v, lambda v=v, run=run: run.send(make(v)))
                run.sim.at(seconds, lambda run=run: setattr(run.search, "down", None))
                run.go(seconds + 200)
                got = [d["v"] for d in run.stored]
                check(got == [20], f"{topic}, {kind} for {seconds} s, bulk={bulk}: version {got} of 20 stayed")
                check(not run.dead and not run.waiting, f"{topic}, {kind}: dead {len(run.dead)}, waiting {len(run.waiting)}")


def test_nobody_listens_then_503_then_fine():
    for gone, starting in ((20, 10), (40, 30), (400, 60)):
        run = Run("incidents")
        run.search.down = "unknown host"
        for v in range(1, 21):
            run.sim.at(0.4 * v, lambda v=v, run=run: run.send(incident(v)))
        run.sim.at(gone, lambda run=run: setattr(run.search, "down", 503))
        run.sim.at(gone + starting, lambda run=run: setattr(run.search, "down", None))
        run.go(gone + starting + 200)
        check([d["v"] for d in run.stored] == [20], f"{gone} s down, {starting} s 503: {[d['v'] for d in run.stored]}")


def test_a_version_that_arrives_after_the_outage_stays():
    """It is new, so it is written at once; the refused older ones are tried later
    and must not overwrite it. Also when the process was restarted in between."""
    for topic, make in VERSIONED:
        for restart in (False, True):
            for delay in range(0, 32, 3):
                run = Run(topic)
                run.search.down = 503
                run.send(*(make(v) for v in range(1, 6)))
                run.sim.at(900, lambda run=run: setattr(run.search, "down", None))
                run.sim.at(900 + delay, lambda run=run: run.send(make(6)))
                if restart:
                    run.go(890)
                run.go(1100)
                got = [d["v"] for d in run.stored]
                check(got == [6], f"{topic}, restart={restart}, {delay} s after the recovery: version {got} of 6 stayed")
                check(not run.waiting and not run.dead, f"{topic}: waiting {run.waiting}, dead {len(run.dead)}")


def test_a_newer_version_that_was_never_stored_does_not_count():
    run = Run("incidents", bulk=False)      # a batch gives all versions of a record one outcome
    run.search.refuse = lambda _i, d: (400, "mapper_parsing_exception") if d["v"] == 6 else (429, "x") if d["v"] < 6 else None
    run.send(*(incident(v) for v in range(1, 7)))
    run.go(900)
    check([d["payload"]["v"] for d in run.dead] == [6], f"dead letters {run.dead}")
    run.search.refuse = lambda _i, _d: None
    run.go(200)
    check([d["v"] for d in run.stored] == [5], f"stored {run.stored}, want version 5, the newest one accepted")


def test_versions_of_other_records_and_tenants_are_not_mixed_up():
    """Two tenants use the same alert id. The newer version of one must not make the
    waiting alert of the other disappear."""
    for recovery in range(400, 430, 5):         # wherever the pause between two tries stands
        run = Run("alerts")
        run.search.down = 503
        run.send(*(alert(n) for n in range(30)))
        run.send({**alert(3), "tenant_id": "acme"})
        run.sim.at(recovery, lambda run=run: (setattr(run.search, "down", None), run.send({**alert(3), "v": "new"})))
        run.go(600)
        check(len(run.stored) == 31, f"recovery at {recovery} s: {len(run.stored)} of 31 alerts stored")
        check(sorted(str(d.get("v")) for d in run.stored if d["alert_id"] == "al-3") == ["None", "new"],
              f"recovery at {recovery} s: al-3 of the two tenants")


# --- the message's own failure ------------------------------------------------

def test_a_bad_document_is_still_dead_lettered():
    for topic, make in (("normalized.events", event), ("alerts", alert)):
        run = Run(topic)
        bad = make(7)
        run.search.refuse = lambda _i, doc: (400, "mapper_parsing_exception") if doc["time"] == bad["time"] else None
        run.send(*(make(n) for n in range(50)))
        run.go(HOUR)
        check([d["payload"] for d in run.dead] == [bad], f"{topic}: dead letters {len(run.dead)}, want the bad one")
        check(run.dead and run.dead[0]["delivery_count"] == 6, f"{topic}: not after the cap: {run.dead}")
        check(len(run.search.docs) == 49, f"{topic}: the bad document stopped others: {len(run.search.docs)} stored")


def test_a_bad_document_during_an_outage():
    run = Run("normalized.events")
    run.search.refuse = lambda _i, doc: (400, "mapper_parsing_exception") if doc["event_id"] == "evt-7" else None
    run.send(*(event(n) for n in range(50)))
    run.search.down = "refused"
    run.go(HOUR)
    check(not run.dead, f"{len(run.dead)} dead letters while nothing could be judged")
    run.search.down = None
    run.go(HOUR)
    check([d["payload"]["event_id"] for d in run.dead] == ["evt-7"], f"dead letters: {run.dead}")
    check(len(run.search.docs) == 49, f"{len(run.search.docs)} of 49 stored")


def test_redis_is_full_when_the_store_comes_back():
    """After a long outage Redis may be at ``maxmemory``. The document can be
    written then, its seal leaf cannot: the messages must go on waiting (and the
    log must name Redis) until there is room."""
    run = Run("normalized.events")
    run.send(*(event(n) for n in range(100)))
    run.search.down = "refused"
    run.go(HOUR)
    run.search.down, run.server.oom = None, True
    run.go(HOUR)
    check(not run.dead and run.waiting, f"{len(run.dead)} dead letters, {len(run.waiting)} waiting while Redis is full")
    check("Redis: OutOfMemoryError" in run.log, f"the log does not name Redis: {run.log[-300:]}")
    run.server.oom = False
    run.go(120)
    leaves = {json.loads(f["payload"])["doc_id"] for _i, f in run.server.streams["seal.leaves"]}
    check(len(run.search.docs) == 100 and len(leaves) == 100 and not run.waiting,
          f"{len(run.search.docs)} stored, {len(leaves)} leaves, {len(run.waiting)} waiting")


def main():
    tests = [fn for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    for fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - one broken test must not hide the others
            FAILS.append(f"{fn.__name__}: {type(exc).__name__}: {exc}")
    if FAILS:
        print(f"[FAIL] store outage: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        sys.exit(1)
    print(f"[OK] store outage: {len(tests)} tests, {len(OUTAGES)} kinds of outage")


if __name__ == "__main__":
    main()
