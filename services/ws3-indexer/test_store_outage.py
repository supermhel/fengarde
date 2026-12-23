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
import io
import json
import os
import sys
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
from storage.opensearch import OpenSearchStore  # noqa: E402

FAILS: list[str] = []
HOUR = 3600


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class FakeOpenSearch:
    """Answers the requests ws3's write path makes. ``down``: None, or what every
    request meets ("refused", "timeout", "reset", or an HTTP status).
    ``refuse(index, doc)``: a per-document (status, error type), or None."""

    def __init__(self):
        self.docs: dict[tuple[str, str], tuple[dict, int]] = {}
        self.down = None
        self.refuse = lambda index, doc: None
        self.requests = 0

    def write(self, op, index, doc_id, doc, seq_no=None) -> tuple[int, dict]:
        why = self.refuse(index, doc)
        if why:
            return why[0], {"error": {"type": why[1], "reason": "r"}, "status": why[0]}
        have = self.docs.get((index, doc_id))
        if (op == "create" and have) or (seq_no is not None and (not have or have[1] != seq_no)):
            return 409, {"error": {"type": "version_conflict_engine_exception", "reason": "r"}, "status": 409}
        self.docs[(index, doc_id)] = (doc, have[1] + 1 if have else 0)
        return (200, {"result": "updated"}) if have else (201, {"result": "created"})

    def answer(self, method, path, body) -> tuple[int, dict]:
        self.requests += 1
        if self.down == "refused":
            raise ConnectionRefusedError(111, "Connection refused")
        if self.down == "timeout":
            raise TimeoutError("timed out")
        if self.down == "reset":
            raise ConnectionResetError(104, "Connection reset by peer")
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


def event(n: int, tenant: str = "default") -> dict:
    return {"class_uid": 3002, "time": 1_760_000_000_000 + n, "event_id": f"evt-{n}",
            "siem": {"tenant": tenant, "sector": "common", "ingest_id": f"ing-{n}"}}


def alert(n: int) -> dict:
    return {"alert_id": f"al-{n}", "time": 1_760_000_000_000 + n, "score": 80, "tenant_id": "default"}


class Run:
    """One ws3 topic worker on a fake Redis and a fake OpenSearch."""

    def __init__(self, topic: str, bulk: bool = True):
        self.topic = topic
        self.server, self.search = FakeRedis(), FakeOpenSearch()
        self.bus, self.sim = redis_bus(self.server), Sim(self.server)
        os.environ["WS3_BULK"] = "1" if bulk else "0"
        self.group, self.handler = build_handlers(self.search.store(), leaves=seal.LeafPublisher(self.bus))[topic]
        self.log = ""

    def send(self, *payloads):
        for p in payloads:
            self.bus.produce(self.topic, key="k", payload=p)

    def go(self, seconds: float):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sim.run(self.bus, self.topic, self.group, self.handler, seconds)
        self.log = out.getvalue()
        return self

    @property
    def dead(self) -> list[dict]:
        return [json.loads(f["payload"]) for _i, f in self.server.streams.get(f"{self.topic}.deadletter", [])]

    @property
    def waiting(self) -> dict:
        return self.server.counts(self.topic, self.group)


#: what a real installation meets -> (whole-request state, per-document refusal)
OUTAGES = {
    "connection refused": ("refused", None),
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


def test_valid_messages_survive_every_outage():
    for name, (down, refusal) in OUTAGES.items():
        for topic, make in (("normalized.events", event), ("scored.events", event), ("alerts", alert)):
            for bulk in (True, False) if topic != "scored.events" else (True,):
                run = Run(topic, bulk)
                run.send(*(make(n) for n in range(200)))
                run.search.down = down
                if refusal:
                    run.search.refuse = lambda _i, _d, why=refusal: why
                run.go(HOUR)
                where = f"{name}, {topic}, {'bulk' if bulk else 'per document'}"
                check(not run.dead, f"{where}: {len(run.dead)} of 200 valid messages dead-lettered during the outage")
                run.search.down, run.search.refuse = None, lambda _i, _d: None
                run.go(300)
                check(not run.dead, f"{where}: {len(run.dead)} dead letters after the recovery")
                check(len(run.search.docs) == 200, f"{where}: {len(run.search.docs)} of 200 stored after the recovery")
                check(not run.waiting, f"{where}: {len(run.waiting)} still unacknowledged")


def test_the_store_fails_in_the_middle_of_operation():
    """It has just taken writes, so the first failures could still be the messages' own."""
    for name, (down, refusal) in OUTAGES.items():
        run = Run("normalized.events")

        def fail(run=run, down=down, refusal=refusal):
            run.search.down = down
            if refusal:
                run.search.refuse = lambda _i, _d: refusal

        def recover(run=run):
            run.search.down, run.search.refuse = None, lambda _i, _d: None
        for n in range(400):
            run.sim.at(n * 10, lambda n=n, run=run: run.send(event(n)))
        run.sim.at(305, fail)
        run.sim.at(3305, recover)
        run.go(3300)
        stored = len(run.search.docs)
        check(30 <= stored <= 32, f"{name}: the set-up is wrong, {stored} stored before the outage")
        check(run.waiting and max(run.waiting.values()) <= 2, f"{name}: redeliveries used up: {run.waiting}")
        run.go(1000)
        check(not run.dead, f"{name}: {len(run.dead)} dead letters")
        check(len(run.search.docs) == 400, f"{name}: {len(run.search.docs)} of 400 stored")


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


def test_one_blocked_index_does_not_hold_up_the_rest():
    """The store takes other documents, so this is no outage: the redeliveries
    are counted as before, and the messages end up in the dead letters (from
    where they can be requeued) instead of waiting for ever."""
    run = Run("normalized.events")
    run.search.refuse = lambda index, _d: (429, "cluster_block_exception") if "-acme-" in index else None
    for n in range(200):
        run.sim.at(n * 5, lambda n=n: run.send(event(n, "acme" if n % 10 == 0 else "default")))
    run.go(1000)
    check(len(run.search.docs) == 180, f"{len(run.search.docs)} of 180 stored while one index is blocked")
    run.go(HOUR)
    check(all(d["payload"]["siem"]["tenant"] == "acme" for d in run.dead), "a message of another index was given up on")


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
