"""OpenSearch StorageAdapter.

Builds the correct HTTP requests against ``OPENSEARCH_URL`` using only the
Python standard library (``http.client``/``urllib``). Live-verified against a
real OpenSearch 2.13 cluster (idempotent upsert, real 409 CAS conflict,
transient-retry) via ``storage/test_opensearch_live.py`` (``make test-live``).

Idempotency is delegated to OpenSearch: documents are indexed with an explicit
``_id`` (the ``ingest_id`` / ``alert_id``). Re-indexing the same ``_id`` updates
the document in place rather than creating a duplicate, satisfying the
at-least-once contract.

P1-4 (2026-07-21 audit): two perf fixes, one deliberately NOT attempted here:

  - **Persistent connection** (``_request`` below): every call used to go
    through ``urllib.request.urlopen``, which opens a fresh TCP+HTTP
    connection per call -- no keep-alive reuse across separate calls. Now a
    single ``http.client`` connection is kept open on ``self`` and reused,
    with one transparent reconnect-and-retry if the peer closed it (idle
    keep-alive timeout, cluster restart, etc.) -- this benefits every call
    site, including the daemon's per-message ``index()`` path, without any
    change to callers.
  - **Real ``_bulk`` API** (:meth:`bulk_index`): wired into the batch/tooling
    path (``services/ws3-indexer/main.py``'s ``run()``, used by
    ``tools/integration_e2e.py``/``demo_e2e.py``/tests), which drains a whole
    topic before returning and has no per-message ack semantics to preserve.
  - **Cross-message batching in the live daemon** was deferred at the time
    and is now done (load test 2026-10-28, benchmark/loadtest.md: the
    one-PUT-per-document path capped the whole pipeline near 25 events/s):
    :meth:`bulk_write` plus ``shared.runner``'s batch path and ws3 main.py's
    ``BatchIndexHandler`` -- gather a read pass, one ``/_bulk``, ack only after
    the per-item results are known, partial failures left unacked per item.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.parse
from typing import TypedDict

from canonical import CANONICAL_FINDERS, dated_base, preferred_copy, preferred_index

from .adapter import StorageAdapter

try:
    from shared.log import get_logger  # noqa: E402
except Exception:  # noqa: BLE001 - standalone/fallback; logging is best-effort
    get_logger = None

_LOG = get_logger("ws3-indexer-storage") if get_logger else None


def _log_rw_warn(msg: str, *args, **kwargs) -> None:
    """Log a read-path warning. Callers pass a %-style ``msg`` + positional
    ``args`` (the stdlib-logging convention) -- shared.log.Logger only takes
    a plain message plus keyword fields (no `.warning()`/positional-args
    method exists on it), so the %-formatting happens here before handing
    off to whichever logger is available.
    """
    formatted = msg % args if args else msg
    if _LOG is not None:
        _LOG.warn(formatted, **kwargs)
    else:  # pragma: no cover - only when shared.log is unavailable
        import logging  # noqa: PLC0415
        logging.getLogger("ws3-indexer-storage").warning(formatted, **kwargs)


def _read_error_is_index_missing(exc: urllib.error.HTTPError) -> bool:
    """Whether a read-path HTTPError is a benign 'index missing' that the
    read methods may swallow into an empty result (matching MemoryStore's
    return-empty-on-no-index), versus a real server failure that MUST NOT be
    silently turned into empty results.

    Gap-hunt (2026-08-26): every read path (_list, count, _search_alert,
    find_report) used to swallow ALL HTTPError -- including 5xx -- into an
    empty/None result with zero logging, so a red/recovering cluster or a
    circuit-breaker trip made GET /alerts answer 200 {alerts:[],count:0} and
    POST /alerts/{id}/triage answer 404 'alert not found'. Only the 4xx
    'index missing' cases are safe to collapse to empty; everything else
    propagates so the caller/dead-letter surface an honest error.
    """
    if exc.code == 404:
        return True  # index genuinely does not exist -> empty set
    if exc.code == 400:
        # OpenSearch raises 400 with index_not_found_exception for a pattern
        # that matches no live (non-aliased-for-search) index in some versions.
        try:
            body = exc.read() or b""
        except Exception:  # noqa: BLE001
            body = b""
        if b"index_not_found" in body or b"IndexNotFoundException" in body:
            return True
    return False

# Bounded retry for a WRITE so a brief OpenSearch blip is absorbed inside one bus
# delivery instead of leaving the message unacked -> eventually dead-lettered.
# Transient = connection error / 5xx; permanent = 4xx (bad mapping/doc) and is
# surfaced immediately (retrying it would just burn redeliveries).
_INDEX_RETRIES = 3
_INDEX_BACKOFF_S = 0.5


def error_type(exc: urllib.error.HTTPError) -> str | None:
    """OpenSearch's name for the failure, from the body of its answer."""
    try:
        error = json.loads(exc.read()).get("error")
        return error.get("type") if isinstance(error, dict) else None
    except Exception:  # noqa: BLE001 - a proxy's HTML page, an empty body
        return None


# The server gives these answers after it has waited as long as the request allowed. Such a write is not
# repeated at once: it would hold up the other messages for as long again, and the runner tries it later.
SERVER_WAITED = frozenset({"unavailable_shards_exception", "process_cluster_event_timeout_exception"})


class _HTTPError(urllib.error.HTTPError):
    """Constructed locally (no real urlopen call to build one from) when the
    persistent-connection path gets a non-2xx response -- same shape/behavior
    every existing caller already expects from urllib.error.HTTPError (a
    `.code` attribute, raised on 4xx/5xx)."""

    def __init__(self, code: int, msg: str, body: bytes):
        super().__init__(url="", code=code, msg=msg, hdrs=None, fp=None)  # type: ignore[arg-type]
        self._body = body

    def read(self, n: int = -1) -> bytes:
        return self._body


class PartialAnswer(TimeoutError):
    """A placement lookup was answered without some shards (see _locate_search). A TimeoutError,
    because that is what it is to a caller: some of OpenSearch gave no answer in time, and the
    message is not at fault."""


def _is_partial(result: dict) -> bool:
    """HTTP 200, but a shard failed, had no copy to ask, or ran out of time."""
    shards = result.get("_shards") or {}
    return bool(result.get("timed_out") or shards.get("failed")
                or shards.get("successful", 0) < shards.get("total", 0))


class _Node(TypedDict):
    host: str
    port: int
    https: bool
    base: str


def _basic_auth_headers(username: str, password: str) -> dict[str, str]:
    """{"Authorization": "Basic ..."} for a set username, {} otherwise."""
    if not username:
        return {}
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {token}"}


class OpenSearchStore(StorageAdapter):
    def __init__(self, url: str | None = None, timeout: float = 10.0) -> None:
        url_str: str = url or os.getenv("OPENSEARCH_URL") or "http://localhost:9200"
        # FIX H6 (2026-08-06): comma-separated node list for 3-node HA. Single
        # URL => one node => behavior byte-for-byte unchanged (the common
        # single-instance case). Multiple nodes => on any connection-level
        # failure we rotate to the next node, giving the writer real failover
        # instead of pinning to opensearch-1 forever (cluster green, app dead).
        self._nodes: list[_Node] = []
        for part in url_str.split(","):
            part = part.strip()
            if not part:
                continue
            parsed = urllib.parse.urlsplit(part)
            self._nodes.append({
                "host": parsed.hostname or "localhost",
                "port": parsed.port or (443 if parsed.scheme == "https" else 9200),
                "https": parsed.scheme == "https",
                "base": f"{parsed.scheme}://{parsed.netloc}".rstrip("/"),
            })
        if not self._nodes:
            self._nodes.append({
                "host": "localhost", "port": 9200, "https": False,
                "base": "http://localhost:9200",
            })
        self._node_idx = 0
        self.timeout = timeout
        # S3 hardened profile: with the OpenSearch security plugin on, every request carries HTTP
        # basic auth for OPENSEARCH_USERNAME / OPENSEARCH_PASSWORD (WS-3's own fengarde_indexer
        # user in infra/docker-compose.hardened.yml). Unset (the demo profile) = no header,
        # exactly the pre-S3 requests.
        self._auth_headers: dict[str, str] = _basic_auth_headers(
            os.getenv("OPENSEARCH_USERNAME", ""), os.getenv("OPENSEARCH_PASSWORD", ""))
        # S3b d: the hardened profile serves OpenSearch over HTTPS with FENGARDE's own CA
        # (infra/opensearch/hardened-certs.sh). OPENSEARCH_CA_FILE names that CA's PEM file: https
        # connections then verify the certificate chain AND the host name against it, and nothing
        # else is trusted. Unset = the system trust store, still verifying (an https URL never
        # skips verification). A set but unreadable file fails here, at start-up, not per request.
        ca_file = os.getenv("OPENSEARCH_CA_FILE", "").strip()
        self._ssl_context: ssl.SSLContext | None = (
            ssl.create_default_context(cafile=ca_file) if ca_file else None)
        # FIX (2026-08-19, found live under real multi-topic-thread load via
        # tools/fengarde_bench_live.py): this used to be a single shared
        # ``self._conn: http.client.HTTPConnection | None``. ws3-indexer's
        # real daemon (main.py) runs one worker thread PER topic against ONE
        # shared OpenSearchStore instance, and http.client.HTTPConnection is
        # NOT safe for concurrent request/response cycles on one socket --
        # two threads racing .request()/.getresponse() on the SAME
        # connection interleave on the wire and raise
        # ``http.client.ResponseNotReady: Idle``. This never showed up under
        # the low-volume single-feeder-burst traffic every prior live-Docker
        # check used; a sustained multi-thousand-event live-bench run hits
        # it routinely. Fixed with a thread-local connection: each thread
        # gets its OWN socket (see _connection()/_reset_connection_locked()
        # below), while node-selection state (_host/_port/_https/base) stays
        # shared and _node_lock-guarded exactly as before -- only the part
        # that genuinely can't be shared (the raw connection) is now per-thread.
        self._local = threading.local()
        # FIX H6 follow-up (2026-08-06): one OpenSearchStore instance is
        # shared across every topic-consumer thread. Without a lock, two
        # threads hitting a connection failure at the same moment could each
        # read/mutate _node_idx / _host / _port / _https / base concurrently
        # and corrupt which node a request actually goes to (e.g. one thread
        # reads the post-rotation host while another has only half-applied
        # the rotation). This lock guards node-selection bookkeeping; the
        # actual blocking socket I/O in _request()/bulk_index() runs OUTSIDE
        # the lock so concurrent requests aren't needlessly serialized on
        # the network round-trip -- only the bookkeeping around them is atomic.
        self._node_lock = threading.Lock()
        with self._node_lock:
            self._use_current_node()

    def _use_current_node(self) -> None:
        """Point _host/_port/_https/.base at the current node so the rest of
        the class (connection, retry, base-path building) is unchanged.
        Caller must hold self._node_lock."""
        node = self._nodes[self._node_idx]
        self._host = node["host"]
        self._port = node["port"]
        self._https = node["https"]
        self.base = node["base"]

    def _rotate_node(self) -> None:
        """Advance to the next node in the list (round-robin), resetting any
        stale connection so the next request uses the new node. Acquires
        self._node_lock itself -- callers must NOT already hold it."""
        with self._node_lock:
            self._reset_connection_locked()
            if len(self._nodes) > 1:
                self._node_idx = (self._node_idx + 1) % len(self._nodes)
                self._use_current_node()

    def _connection(self) -> http.client.HTTPConnection:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        with self._node_lock:
            host, port, https = self._host, self._port, self._https
        new: http.client.HTTPConnection
        if https:
            new = http.client.HTTPSConnection(host, port, timeout=self.timeout, context=self._ssl_context)
        else:
            new = http.client.HTTPConnection(host, port, timeout=self.timeout)
        self._local.conn = new
        return new

    def _reset_connection(self) -> None:
        """Acquires self._node_lock itself -- callers must NOT already hold it."""
        with self._node_lock:
            self._reset_connection_locked()

    def _reset_connection_locked(self) -> None:
        """Resets the CALLING thread's own connection (thread-local, see
        __init__'s FIX note) -- held under self._node_lock only for
        consistency with node-selection bookkeeping, not because thread-local
        access itself needs the lock. Caller must hold self._node_lock."""
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            self._local.conn = None

    def _server_wait(self) -> str:
        """``timeout`` for every write: how long OpenSearch may wait for a shard before it
        answers. Its own default is a minute, longer than this client waits. One document
        for an index with a missing shard then left the whole request without an answer,
        although the other documents were written. A third of the client's timeout, because
        the server can wait twice: for a new index, and for the shard."""
        return f"timeout={max(1, int(self.timeout * 1000 / 3))}ms"

    # -- low-level request helper ------------------------------------------
    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        """Persistent-connection request (P1-4). One retry on any connection-
        level failure (broken keep-alive, idle-timeout close, etc.) with a
        fresh connection -- covers the common "connection went stale between
        requests" case without the caller needing to know. Genuine transient
        failures (5xx, refused connection on the fresh attempt) still raise,
        same as before, for `index()`'s own retry loop to handle."""
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json", **self._auth_headers}
        # FIX H6: try each node in the list (single-node list = one attempt
        # round, byte-for-byte prior behavior). A connection-level failure
        # rotates to the next node so the writer keeps working when a node
        # goes down (instead of pinning to opensearch-1 until the app restarts).
        max_attempts = len(self._nodes) * 2  # *2: a full extra lap after every node has been tried once, mirroring P1-4's rebuild
        for attempt in range(max_attempts):
            conn = self._connection()
            try:
                conn.request(method, path, body=data, headers=headers)
                resp = conn.getresponse()
                payload = resp.read()
            except (http.client.HTTPException, OSError) as exc:
                # Connection-level failure -> drop this node and try the next.
                self._rotate_node()
                if attempt == max_attempts - 1:
                    # Wrap as urllib.error.URLError: every existing caller's
                    # retry logic (index()'s `except urllib.error.URLError`)
                    # was written against urlopen()'s exception shape; this
                    # keeps that contract intact now that connections go
                    # through http.client directly instead of urlopen.
                    raise urllib.error.URLError(exc) from exc
                continue
            if resp.status >= 400:
                self._reset_connection() if resp.status >= 500 else None
                raise _HTTPError(resp.status, resp.reason, payload)
            return json.loads(payload) if payload else {}
        raise AssertionError("unreachable")  # pragma: no cover

    # -- P1-4: real NDJSON _bulk API -----------------------------------------
    def bulk_index(self, items: "list[tuple[str, str, dict]]") -> dict:
        """Index many (index, doc_id, document) tuples in ONE request via
        OpenSearch's ``/_bulk`` NDJSON endpoint -- used by the batch/tooling
        path (``run()``), not the live daemon (see module docstring).
        Returns ``{"indexed": n, "errors": [...]}``; a per-item failure
        inside the bulk response does not fail the whole call (matches
        `_bulk`'s own semantics: partial success is normal), but is
        collected in ``errors`` for the caller to inspect/retry.

        **FIX H6 scope note**: unlike ``_request()``/``index()``, a
        connection-level failure here only resets and retries the SAME node
        (``self._reset_connection()``, one retry) -- it does not rotate
        through ``self._nodes`` the way the live-daemon write path does.
        Currently harmless (only the batch/tooling path calls this, never
        ``main.py``'s daemon loop), but multi-node failover is NOT covered
        here if a caller is ever added that needs it."""
        if not items:
            return {"indexed": 0, "errors": []}
        lines = []
        for index, doc_id, document in items:
            action = {"index": {"_index": index, "_id": str(doc_id)}}
            lines.append(json.dumps(action))
            lines.append(json.dumps(document))
        body = ("\n".join(lines) + "\n").encode("utf-8")
        headers = {"Content-Type": "application/x-ndjson", **self._auth_headers}
        for attempt in (0, 1):
            conn = self._connection()
            try:
                conn.request("POST", f"/_bulk?{self._server_wait()}", body=body, headers=headers)
                resp = conn.getresponse()
                payload = resp.read()
            except (http.client.HTTPException, OSError) as exc:
                self._reset_connection()
                if attempt == 1:
                    raise urllib.error.URLError(exc) from exc
                continue
            if resp.status >= 500:
                self._reset_connection()
                raise _HTTPError(resp.status, resp.reason, payload)
            if resp.status >= 400:
                raise _HTTPError(resp.status, resp.reason, payload)
            break
        result = json.loads(payload) if payload else {}
        errors = []
        indexed = 0
        # Per-item results IN INPUT ORDER (OpenSearch's bulk API guarantees
        # this) so a caller (run()) can map each result back to the (index,
        # doc_id) it came from -- e.g. to preserve the created-vs-updated
        # distinction index() callers already rely on.
        results = []
        for item in result.get("items", []):
            entry = item.get("index", {})
            status = entry.get("status")
            ok = isinstance(status, int) and status < 400
            if ok:
                indexed += 1
            else:
                errors.append(entry)
            results.append({"_id": entry.get("_id"), "ok": ok,
                            "created": entry.get("result") == "created"})
        return {"indexed": indexed, "errors": errors, "results": results}

    def bulk_write(self, items: "list[tuple[str, str, str, dict]]") -> "list[dict]":
        """Live-daemon batch write: ONE ``/_bulk`` request for many
        ``(op, index, doc_id, document[, version])`` tuples, ``op`` being
        ``"index"`` (idempotent upsert, same as :meth:`index`) or ``"create"``
        (create-only, same as :meth:`index_if_absent`). An optional ``version``
        ``(seq_no, primary_term)`` as returned by :meth:`get_versioned` /
        :meth:`mget_versioned` makes the item conditional (:meth:`index_cas`
        semantics): a stale version comes back as HTTP 409 for that item.

        Returns one ``{"status": int, "error_type": str | None}`` per input
        item, IN INPUT ORDER (the bulk API guarantees this), so the caller can
        decide per item: 2xx = written; 409 on ``create`` = already present
        (the success path of create-only, not an error); 429/5xx = retryable;
        any other 4xx = permanent (bad document/mapping). A partial failure
        never raises. Whole-request failures (connection down on every node,
        HTTP error status for the request itself) DO raise, so the caller
        leaves every message of the batch unacked.

        Unlike :meth:`bulk_index` this rotates through ``self._nodes`` on a
        connection-level failure, like :meth:`_request` (multi-node HA)."""
        if not items:
            return []
        lines = []
        for item in items:
            op, index, doc_id, document = item[:4]
            if op not in ("index", "create"):
                raise ValueError(f"unsupported bulk op {op!r}")
            meta = {"_index": index, "_id": str(doc_id)}
            if len(item) > 4 and item[4] is not None:  # optional (seq_no, primary_term): CAS
                meta["if_seq_no"], meta["if_primary_term"] = int(item[4][0]), int(item[4][1])
            lines.append(json.dumps({op: meta}))
            lines.append(json.dumps(document))
        body = ("\n".join(lines) + "\n").encode("utf-8")
        headers = {"Content-Type": "application/x-ndjson", **self._auth_headers}
        payload = b""
        max_attempts = len(self._nodes) * 2
        for attempt in range(max_attempts):
            conn = self._connection()
            try:
                conn.request("POST", f"/_bulk?{self._server_wait()}", body=body, headers=headers)
                resp = conn.getresponse()
                payload = resp.read()
            except (http.client.HTTPException, OSError) as exc:
                self._rotate_node()
                if attempt == max_attempts - 1:
                    raise urllib.error.URLError(exc) from exc
                continue
            if resp.status >= 400:
                if resp.status >= 500:
                    self._reset_connection()
                raise _HTTPError(resp.status, resp.reason, payload)
            break
        result = json.loads(payload) if payload else {}
        out = []
        for item in result.get("items", []):
            entry: dict = next(iter(item.values()), {}) if isinstance(item, dict) else {}
            err = entry.get("error")
            out.append({"status": entry.get("status", 500),
                        "error_type": err.get("type") if isinstance(err, dict) else None})
        if len(out) != len(items):
            raise RuntimeError(f"bulk response has {len(out)} items for {len(items)} requested")
        return out

    def mget_versioned(self, keys: "list[tuple[str, str]]") -> dict:
        """Batch twin of :meth:`get_versioned`: ONE ``/_mget`` for many
        ``(index, doc_id)`` pairs. Returns ``{(index, doc_id): (source, version)}``
        for the documents that exist (``version`` = ``(seq_no, primary_term)``);
        missing ones are absent from the result. Real-time like a doc GET (mget
        reads the live document, not the refreshed search view)."""
        if not keys:
            return {}
        body = {"docs": [{"_index": i, "_id": str(d)} for i, d in keys]}
        result = self._request("POST", "/_mget", body)
        docs = result.get("docs", [])
        if len(docs) != len(keys):
            raise RuntimeError(f"mget returned {len(docs)} docs for {len(keys)} requested")
        out = {}
        for key, doc in zip(keys, docs):
            source = doc.get("_source")
            if doc.get("found") and isinstance(source, dict) and source:
                out[key] = (source, (doc.get("_seq_no"), doc.get("_primary_term"))
                            if doc.get("_seq_no") is not None else None)
        return out

    # -- StorageAdapter ----------------------------------------------------
    def ensure_template(self, name: str, template: dict) -> None:
        """PUT an index template (Contract E mapping + ILM choice)."""
        self._request("PUT", f"/_index_template/{name}", template)

    def ensure_index(self, index: str) -> None:
        """PUT an empty index (mappings come from the matching _index_template);
        an already-existing index is the success path, not an error."""
        try:
            self._request("PUT", f"/{urllib.parse.quote(index, safe='')}")
        except urllib.error.HTTPError as exc:
            if exc.code == 400 and b"resource_already_exists_exception" in exc.read():
                return
            raise

    def index(self, index: str, doc_id: str, document: dict) -> bool:
        """Index a document with an explicit ``_id`` (idempotent upsert).

        Using ``op_type=index`` (the default with an explicit id) makes the
        write idempotent: the same id overwrites rather than duplicating.
        Returns ``True`` when OpenSearch reports ``created``.
        """
        path = f"/{index}/_doc/{urllib.parse.quote(doc_id, safe='')}?{self._server_wait()}"
        last_exc: BaseException | None = None
        for attempt in range(_INDEX_RETRIES):
            try:
                result = self._request("PUT", path, document)
                return result.get("result") == "created"
            except urllib.error.HTTPError as exc:
                if 400 <= exc.code < 500 or error_type(exc) in SERVER_WAITED:
                    raise  # permanent (bad mapping/document), or it has waited already: don't retry
                last_exc = exc  # 5xx: server-side transient
            except urllib.error.URLError as exc:
                last_exc = exc  # connection refused / timeout: transient
            if attempt < _INDEX_RETRIES - 1:
                time.sleep(_INDEX_BACKOFF_S * (2 ** attempt))
        assert last_exc is not None
        raise last_exc

    def index_if_absent(self, index: str, doc_id: str, document: dict) -> bool:
        """Create-only write (see StorageAdapter.index_if_absent).

        Uses ``op_type=create``, which OpenSearch rejects with a 409 when the
        document already exists. That 409 is the SUCCESS path for this
        method's contract ("someone already wrote it, leave theirs alone"),
        not an error -- it is what keeps a late normalized-events write from
        clobbering the scored copy. Race-free without a read first: the
        existence check is the write, server-side.

        Every other 4xx still raises, same as :meth:`index` -- a 409 means
        "already present", a 400 means the document itself is bad.
        """
        path = (f"/{index}/_doc/{urllib.parse.quote(doc_id, safe='')}"
                f"?op_type=create&{self._server_wait()}")
        last_exc: BaseException | None = None
        for attempt in range(_INDEX_RETRIES):
            try:
                result = self._request("PUT", path, document)
                return result.get("result") == "created"
            except urllib.error.HTTPError as exc:
                if exc.code == 409:
                    return False  # already indexed -> suppressed, not an error
                if 400 <= exc.code < 500 or error_type(exc) in SERVER_WAITED:
                    raise  # permanent (bad mapping/document), or it has waited already: don't retry
                last_exc = exc  # 5xx: server-side transient
            except urllib.error.URLError as exc:
                last_exc = exc  # connection refused / timeout: transient
            if attempt < _INDEX_RETRIES - 1:
                time.sleep(_INDEX_BACKOFF_S * (2 ** attempt))
        assert last_exc is not None
        raise last_exc

    def count(self, index: str) -> int:
        try:
            result = self._request("GET", f"/{index}/_count")
        except urllib.error.HTTPError as exc:
            if _read_error_is_index_missing(exc):
                return 0
            _log_rw_warn("opensearch count %s failed (HTTP %s): %s",
                        index, exc.code, exc.reason)
            raise
        return int(result.get("count", 0))

    # -- C1 triage: cross-index lookup by alert_id --------------------------
    #
    # Multi-replica safety: triage_api.py serializes its read-modify-write with
    # an in-PROCESS lock (correct for one replica), and ALSO threads OpenSearch
    # optimistic concurrency through find_alert_versioned/index_cas below:
    # the search returns _seq_no/_primary_term, the write passes them back as
    # if_seq_no/if_primary_term, and OpenSearch rejects a stale write with 409
    # so the caller re-reads and retries. That closes the cross-replica lost-
    # update window a process lock cannot. The CAS wire format is unit-tested
    # against a fake transport (test_storage_cas.py), and the real 409 is
    # live-verified against an actual cluster by
    # storage/test_opensearch_live.py::_test_cas_conflict_on_stale_version
    # (`make test-live`).
    # Which of several copies of one alert comes first: triaged last, then newest. A copy without
    # triage.updated_at sorts last (OpenSearch's default for a missing value).
    _ALERT_COPY_SORT = [{"triage.updated_at": {"order": "desc", "unmapped_type": "long"}},
                        {"time": {"order": "desc", "unmapped_type": "long"}}]

    def _search_alert(self, alert_id: str) -> dict | None:
        # FIX (#12): the same _id can exist in two adjacent daily alerts-*
        # indices (a re-indexed/re-timed alert), and a size-1 search with no
        # sort returns either one arbitrarily. Sorted by time desc the
        # search deterministically returns the NEWEST copy.
        # unmapped_type: a fresh daily index that hasn't taken its first
        # write yet has no mapping for `time` at all -- sorting a wildcard
        # pattern where ANY matching index lacks the sort field 400s with
        # "No mapping found for [time] in order to sort on" (live-caught in
        # CI, 2026-08-27). Same idiom every other cross-index sort in this
        # codebase already uses (see find_report below, _list's sort_field).
        # Before that, the copy an analyst triaged: after a missing shard (INTERFACE.md,
        # "Which day") a newer copy without the triage can stand beside it.
        body = {"size": 1, "query": {"term": {"_id": alert_id}},
                "seq_no_primary_term": True, "sort": self._ALERT_COPY_SORT}
        try:
            result = self._request("POST", "/alerts-*/_search", body)
        except urllib.error.HTTPError as exc:
            if _read_error_is_index_missing(exc):
                return None
            _log_rw_warn("opensearch search alert %s failed (HTTP %s): %s",
                        alert_id, exc.code, exc.reason)
            raise
        hits = result.get("hits", {}).get("hits", [])
        if not hits:
            return None
        hit = hits[0]
        source = hit.get("_source")
        if not isinstance(source, dict) or not source:
            # No/empty _source (e.g. _source disabled on the index or a
            # corrupted doc): treat as not found rather than letting a triage
            # update re-index an empty body and wipe the original alert.
            return None
        return hit

    def find_alert(self, alert_id: str) -> tuple[str, dict] | None:
        """Locate an alert doc by id across all daily alerts-* indices via a
        _search with an _id term query (a direct GET needs the exact index
        name, which the client -- only holding alert_id -- doesn't have)."""
        hit = self._search_alert(alert_id)
        if hit is None:
            return None
        index, source = hit.get("_index"), hit["_source"]
        if not isinstance(index, str) or not isinstance(source, dict):
            return None
        return index, source

    def find_alerts(self, alert_ids, *, tenant_id: str | None = None) -> list[dict]:
        """Bulk cross-index lookup by id across all daily alerts-* indices
        (review-fix, 2026-09-04) via a single `terms` query -- one round
        trip for a whole incident's member-alert set, not one _search per
        id (was `_build_incident_evidence`'s N+1, triage_api.py).

        Same duplicate-_id risk `_search_alert`/FIX #12 documents (a
        re-indexed/re-timed alert can exist in two adjacent daily indices):
        oversize the fetch and sort so that, per id, the FIRST hit is the copy
        triaged last, else the newest -- same contract as
        find_alert's single-id lookup, just deduped across one bulk result
        instead of one size-1 search per id. `tenant_id` is part of the query,
        so it filters before the size limit and the dedup."""
        wanted = list({str(a) for a in alert_ids})
        if not wanted:
            return []
        query: dict = {"terms": {"_id": wanted}}
        if tenant_id is not None:
            tenant: dict = {"term": {"tenant_id": tenant_id}}
            if tenant_id == "default":  # may be stored without the field, see _list
                tenant = {"bool": {"should": [tenant, {"bool": {"must_not": [{"exists": {"field": "tenant_id"}}]}}]}}
            query = {"bool": {"filter": [query, tenant]}}
        body = {"size": len(wanted) * 4, "query": query, "sort": self._ALERT_COPY_SORT}
        try:
            result = self._request("POST", "/alerts-*/_search", body)
        except urllib.error.HTTPError as exc:
            if _read_error_is_index_missing(exc):
                return []
            _log_rw_warn("opensearch bulk find alerts failed (HTTP %s): %s",
                        exc.code, exc.reason)
            raise
        hits = result.get("hits", {}).get("hits", [])
        seen: set[str] = set()
        out: list[dict] = []
        for h in hits:
            doc_id = h.get("_id")
            source = h.get("_source")
            if not isinstance(doc_id, str) or doc_id in seen:
                continue
            if not isinstance(source, dict) or not source:
                continue
            seen.add(doc_id)
            out.append(source)
        return out

    def find_events(self, event_ids) -> list[dict]:
        """Bulk cross-index lookup by id across all events-* indices
        (Phase 5, 2026-09-04) via a single `terms` query -- one round trip
        for a whole incident's worth of events, not one GET per id."""
        wanted = list({str(e) for e in event_ids})
        if not wanted:
            return []
        body = {"size": len(wanted), "query": {"terms": {"_id": wanted}}}
        try:
            result = self._request("POST", "/events-*/_search", body)
        except urllib.error.HTTPError as exc:
            if _read_error_is_index_missing(exc):
                return []
            _log_rw_warn("opensearch bulk find events failed (HTTP %s): %s",
                        exc.code, exc.reason)
            raise
        hits = result.get("hits", {}).get("hits", [])
        return [h["_source"] for h in hits if isinstance(h.get("_source"), dict)]

    # -- ADR-013 WP-4: seal receipts and checkpoints ---------------------------
    # Both indices hold hashes only (seal.py). Default-tenant documents live in
    # seal-*-YYYY.MM.DD, others in seal-*-{tenant}-YYYY.MM.DD: one wildcard
    # covers both and the tenant_id term picks the tenant.

    def _seal_search(self, pattern: str, body: dict, label: str) -> list[dict]:
        try:
            result = self._request("POST", f"/{pattern}/_search", body)
        except urllib.error.HTTPError as exc:
            if _read_error_is_index_missing(exc):
                return []
            _log_rw_warn(f"opensearch search {label} failed (HTTP %s): %s", exc.code, exc.reason)
            raise
        hits = result.get("hits", {}).get("hits", [])
        return [h["_source"] for h in hits if isinstance(h.get("_source"), dict)]

    def find_seal_receipts(self, tenant_id: str, doc_ids) -> list[dict]:
        wanted = sorted({str(d) for d in doc_ids})
        if not wanted:
            return []
        body = {"size": self.SEAL_RECEIPTS_MAX,
                "query": {"bool": {"filter": [{"term": {"tenant_id": tenant_id}},
                                              {"terms": {"doc_id": wanted}}]}},
                "sort": [{"leaf_index": {"order": "asc"}}]}
        return self._seal_search("seal-receipts-*", body, "seal receipts")

    def find_doc_receipts(self, tenant_id: str, doc_type: str, doc_id: str, *, sha256: str | None = None,
                          below: int | None = None, limit: int = 100) -> list[dict]:
        flt: list[dict] = [{"term": {"tenant_id": tenant_id}}, {"term": {"leaf_kind": "doc"}},
                           {"term": {"doc_type": doc_type}}, {"term": {"doc_id": doc_id}}]
        if sha256 is not None:
            flt.append({"term": {"sha256": sha256}})
        if below is not None:
            flt.append({"range": {"leaf_index": {"lt": int(below)}}})
        body = {"size": max(1, min(int(limit), 1000)), "query": {"bool": {"filter": flt}},
                "sort": [{"leaf_index": {"order": "desc"}}]}
        return self._seal_search("seal-receipts-*", body, "seal receipts of a document")

    def find_receipts_below(self, tenant_id: str, below: int, limit: int = 500) -> list[dict]:
        body = {"size": max(1, min(int(limit), 1000)),
                "query": {"bool": {"filter": [{"term": {"tenant_id": tenant_id}},
                                              {"range": {"leaf_index": {"lt": int(below)}}}]}},
                "sort": [{"leaf_index": {"order": "desc"}}]}
        return self._seal_search("seal-receipts-*", body, "seal receipts below an index")

    def find_seal_checkpoints(self, tenant_id: str, limit: int = 20) -> list[dict]:
        body = {"size": max(1, min(int(limit), 1000)),
                "query": {"bool": {"filter": [{"term": {"tenant_id": tenant_id}}]}},
                "sort": [{"tree_size": {"order": "desc"}}]}
        return self._seal_search("seal-checkpoints-*", body, "seal checkpoints")

    def _search_by_id_wildcard(self, index_pattern: str, doc_id: str,
                                log_label: str) -> tuple[str, dict] | None:
        """Shared lookup for the one-document-per-id records: entities,
        incident graphs and incidents, in day buckets (S7b) or the older flat indices. An id
        normally exists once; should it exist twice, ``preferred_index`` picks
        the same copy writes go to."""
        body = {"size": 20, "query": {"term": {"_id": doc_id}}}
        try:
            result = self._request("POST", f"/{index_pattern}/_search", body)
        except urllib.error.HTTPError as exc:
            if _read_error_is_index_missing(exc):
                return None
            _log_rw_warn(f"opensearch search {log_label} %s failed (HTTP %s): %s",
                        doc_id, exc.code, exc.reason)
            raise
        hits = result.get("hits", {}).get("hits", [])
        found = {h["_index"]: h["_source"] for h in hits
                 if isinstance(h.get("_index"), str) and isinstance(h.get("_source"), dict) and h["_source"]}
        if not found:
            return None
        index = preferred_index(list(found))
        return index, found[index]

    # Ids per locate_canonical search. With up to LOCATE_HITS_PER_ID copies each,
    # one chunk stays within the default index.max_result_window (10,000).
    LOCATE_CHUNK = 500
    LOCATE_HITS_PER_ID = 20

    def locate_canonical(self, family: str, doc_ids: list[str]) -> dict[str, str]:
        """One ``terms`` search on ``_id`` over ``{family}*`` per chunk of ids,
        instead of one search per id (S7b follow-up F2). Not ``_msearch``: that
        still runs one search per id, each fanning out to every day bucket's shards;
        one ``terms`` search is one shard request per shard for the whole chunk.
        ``_source`` is off: placement needs only the index names. Should a chunk
        have more copies than the page holds (``hits.total`` above the hits
        returned), that chunk falls back to per-id lookups rather than guess."""
        if family not in CANONICAL_FINDERS:
            raise ValueError(f"not a canonical family: {family!r}")
        wanted = list(dict.fromkeys(str(d) for d in doc_ids))
        out: dict[str, str] = {}
        for start in range(0, len(wanted), self.LOCATE_CHUNK):
            chunk = wanted[start:start + self.LOCATE_CHUNK]
            body = {"size": len(chunk) * self.LOCATE_HITS_PER_ID, "_source": False,
                    "track_total_hits": True, "query": {"terms": {"_id": chunk}}}
            result = self._locate_search(family, body)
            if result is None:  # no index of this family yet
                continue
            hits = result.get("hits", {}).get("hits", [])
            total = result.get("hits", {}).get("total", {})
            total_n = total.get("value") if isinstance(total, dict) else total
            if isinstance(total_n, int) and total_n > len(hits):
                out.update(super().locate_canonical(family, chunk))
                continue
            copies: dict[str, list[str]] = {}
            for h in hits:
                if isinstance(h.get("_id"), str) and isinstance(h.get("_index"), str):
                    copies.setdefault(h["_id"], []).append(h["_index"])
            out.update({doc_id: preferred_index(names) for doc_id, names in copies.items()})
        return out

    def locate_dated(self, base: str, doc_ids: list[str]) -> dict[str, str]:
        """One ``terms`` search on ``_id`` over ``{base}-*`` per chunk of ids. That pattern
        also matches the indices of a tenant (``events-common-*`` finds
        ``events-common-acme-...``), so only names that are ``base`` plus a day count. A chunk
        with more copies than the page holds is split; one id alone takes what the page shows.
        For alerts each hit also carries ``triage.updated_at``: the triaged copy counts first."""
        source: "bool | list[str]" = ["triage.updated_at"] if base.split("-", 1)[0] == "alerts" else False
        out: dict[str, str] = {}
        wanted = list(dict.fromkeys(str(d) for d in doc_ids))
        chunks = [wanted[n:n + self.LOCATE_CHUNK] for n in range(0, len(wanted), self.LOCATE_CHUNK)]
        while chunks:
            chunk = chunks.pop(0)
            result = self._locate_search(f"{base}-", {
                "size": len(chunk) * self.LOCATE_HITS_PER_ID, "_source": source,
                "track_total_hits": True, "query": {"terms": {"_id": chunk}}})
            if result is None:  # no index of this family yet
                continue
            hits = result.get("hits", {}).get("hits", [])
            total = result.get("hits", {}).get("total", {})
            total_n = total.get("value") if isinstance(total, dict) else total
            if isinstance(total_n, int) and total_n > len(hits) and len(chunk) > 1:
                half = len(chunk) // 2
                chunks += [chunk[:half], chunk[half:]]
                continue
            copies: dict[str, dict[str, object]] = {}
            for h in hits:
                name = h.get("_index")
                if isinstance(h.get("_id"), str) and isinstance(name, str) and name != base \
                        and dated_base(name) == base:
                    copies.setdefault(h["_id"], {})[name] = h.get("_source")
            out.update({doc_id: preferred_copy(found) for doc_id, found in copies.items()})
        return out

    # HTTP statuses on which one locate search is repeated in place before the batch's
    # family fails (review of #293, finding 2). Connection-level failures are already
    # retried by _request (every node, twice); a 4xx other than 429 would fail again.
    LOCATE_RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
    # How long partial answers fail the lookup: time for a short outage of a shard to end, but far less
    # than the half hour after which the runner may give up on a waiting message (shared/dependency.py). As
    # long without a partial answer ends the wait; so it must stay longer than the runner's pauses between
    # two tries (at most 30 s, 60 s after a crash), or each try would begin a new one.
    LOCATE_PARTIAL_WAIT_S = 120.0
    _clock = staticmethod(time.monotonic)

    def _locate_search(self, family: str, body: dict) -> dict | None:
        """One locate_canonical search, repeated once in place on a transient HTTP
        status. A failure on the second try still raises, and place_many then
        fails every uncached message of the family together (F1); results of
        earlier chunks are dropped with it, because a partial answer would make a
        missing id look new. None when no index of the family exists yet.

        An answer without some shards is repeated once and then fails the same way, but
        not for ever: with one old shard lost for good, no alert would be stored any more.
        When partial answers have kept coming for LOCATE_PARTIAL_WAIT_S they are used
        (logged once); a record on a missing shard may then be stored a second time. A
        complete answer does not end that period: all messages of the family share it, and
        one that meets a shard that answers now and then would wait too long."""
        for attempt in (0, 1):
            try:
                result = self._request("POST", f"/{family}*/_search", body)
                if not _is_partial(result) or (attempt == 1 and self._partial_long_enough(family)):
                    return result
                if attempt == 1:
                    shards = result.get("_shards") or {}
                    raise PartialAnswer(f"opensearch locate {family}: {shards.get('successful')} of "
                                        f"{shards.get('total')} shards answered, timed_out={result.get('timed_out')}")
            except urllib.error.HTTPError as exc:
                if _read_error_is_index_missing(exc):
                    return None
                if attempt == 0 and exc.code in self.LOCATE_RETRY_STATUSES:
                    _log_rw_warn("opensearch locate %s: HTTP %s, retrying once", family, exc.code)
                    continue
                _log_rw_warn("opensearch locate %s failed (HTTP %s): %s", family, exc.code, exc.reason)
                raise
        raise AssertionError("unreachable")  # pragma: no cover

    def _partial_long_enough(self, family: str) -> bool:
        """Notes a partial answer; True when they have kept coming for LOCATE_PARTIAL_WAIT_S."""
        now = self._clock()
        # family -> [first partial answer of this period, latest one, already logged]
        periods: dict = self.__dict__.setdefault("_partial_periods", {})
        period = periods.get(family)
        if period is None or now - period[1] >= self.LOCATE_PARTIAL_WAIT_S:
            period = periods[family] = [now, now, False]
        period[1] = now
        if now - period[0] < self.LOCATE_PARTIAL_WAIT_S:
            return False
        if not period[2]:
            period[2] = True
            _log_rw_warn("opensearch locate %s: answers without some shards for %s s, going on without them; "
                         "a record may be stored twice (check GET _cat/shards)",
                         family, int(self.LOCATE_PARTIAL_WAIT_S))
        return True

    def find_entity(self, entity_id: str) -> tuple[str, dict] | None:
        """Cross-index lookup across entities*/entities-*-tenant (Phase 5,
        2026-09-04). Wildcard covers both the flat default-tenant "entities"
        index and any "entities-{tenant}" one -- "entities*" matches both."""
        return self._search_by_id_wildcard("entities*", entity_id, "entity")

    def find_incident_graph(self, incident_id: str) -> tuple[str, dict] | None:
        """Cross-index lookup across incident-graphs*/incident-graphs-*-
        tenant (Phase 5, 2026-09-04)."""
        return self._search_by_id_wildcard("incident-graphs*", incident_id, "incident graph")

    def find_incident(self, incident_id: str) -> tuple[str, dict] | None:
        """Locate an incident doc by id across all daily incidents(-tenant)-*
        indices (Phase 5, 2026-09-04). Should an id exist twice, this is the
        copy WS-3 updates (canonical.py), as for entities and graphs."""
        return self._search_by_id_wildcard("incidents-*", incident_id, "incident")

    # -- v0.4 Track R: cross-index lookup by report_id -----------------------
    def find_report(self, alert_id: str) -> dict | None:
        """Locate a report doc (report_id == f"{alert_id}:report") across all
        daily reports-* indices. Mirrors _search_alert's shape.

        FIX (#4): the report_id is deterministic, but the daily index rolls
        over -- regenerating a report on a later day lands in a newer daily
        index while yesterday's copy still exists. A size-1 search with no
        sort returns either arbitrarily (a stale copy). Sorting generated_at
        desc deterministically returns the NEWEST report."""
        report_id = f"{alert_id}:report"
        # unmapped_type: same cross-index sort gap as _search_alert above --
        # a daily reports-* index with no mapping for `generated_at` yet
        # 400s a wildcard-pattern sort with no fallback type.
        body = {"size": 1, "query": {"term": {"_id": report_id}},
                "sort": [{"generated_at": {"order": "desc", "unmapped_type": "long"}}]}
        try:
            result = self._request("POST", "/reports-*/_search", body)
        except urllib.error.HTTPError as exc:
            if _read_error_is_index_missing(exc):
                return None
            _log_rw_warn("opensearch find report %s failed (HTTP %s): %s",
                        alert_id, exc.code, exc.reason)
            raise
        hits = result.get("hits", {}).get("hits", [])
        if not hits:
            return None
        source = hits[0].get("_source")
        return source if isinstance(source, dict) and source else None

    def find_alert_versioned(self, alert_id: str):
        """(index, doc, version) where version carries OpenSearch's
        (_seq_no, _primary_term) for a CAS write via index_cas. Version is
        None when the cluster didn't return them (then CAS degrades to a
        plain write -- the old single-replica behavior, never worse)."""
        hit = self._search_alert(alert_id)
        if hit is None:
            return None
        seq_no, primary_term = hit.get("_seq_no"), hit.get("_primary_term")
        version = (seq_no, primary_term) \
            if isinstance(seq_no, int) and isinstance(primary_term, int) else None
        return hit.get("_index"), hit["_source"], version

    def get_versioned(self, index: str, doc_id: str):
        """Exact-(index, doc_id) read via a direct GET -- the live-stack race
        fix (2026-08-28, see StorageAdapter.get_versioned's docstring for the
        full account). `find_alert_versioned`'s `_search_alert` goes through
        `/alerts-*/_search`, which only sees documents OpenSearch has
        REFRESHED (default refresh_interval=1s) -- a caller re-reading a doc
        THIS SAME PROCESS just wrote milliseconds ago can get stale (or
        empty) results and lose every CAS retry to state that already
        landed. `GET /{index}/_doc/{id}` reads the live document directly
        (bypasses the search/refresh layer entirely -- OpenSearch's doc GET
        is real-time by default), closing the race whether the concurrent
        writer is this process or another one.
        """
        try:
            result = self._request(
                "GET", f"/{index}/_doc/{urllib.parse.quote(doc_id, safe='')}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            _log_rw_warn("opensearch get %s/%s failed (HTTP %s): %s",
                        index, doc_id, exc.code, exc.reason)
            raise
        if not result.get("found"):
            return None
        source = result.get("_source")
        if not isinstance(source, dict) or not source:
            return None
        seq_no, primary_term = result.get("_seq_no"), result.get("_primary_term")
        version = (seq_no, primary_term) \
            if isinstance(seq_no, int) and isinstance(primary_term, int) else None
        return source, version

    def index_cas(self, index: str, doc_id: str, document: dict, version) -> bool:
        """Conditional write: only succeeds if the doc is still at `version`
        ((_seq_no, _primary_term) from find_alert_versioned). OpenSearch
        rejects a stale write with HTTP 409 -> return False so the caller
        re-reads and retries. version=None falls back to an unconditional
        write (legacy behavior)."""
        if version is None:
            self.index(index, doc_id, document)
            return True
        seq_no, primary_term = version
        path = (f"/{index}/_doc/{urllib.parse.quote(doc_id, safe='')}"
                f"?if_seq_no={int(seq_no)}&if_primary_term={int(primary_term)}&{self._server_wait()}")
        try:
            self._request("PUT", path, document)
        except urllib.error.HTTPError as exc:
            if exc.code == 409:  # version conflict: someone wrote in between
                return False
            raise
        return True

    # -- M4.3 versioned REST API: bounded list/browse -----------------------
    # The offline contract tests exercise MemoryStore.list_alerts/list_events;
    # the OpenSearch request shape is verified against a real cluster by
    # storage/test_opensearch_live.py where relevant (`make test-live`).
    def _list(self, index_pattern: str, term_filters: dict, limit: int,
              sort_field: str = "time",
              default_filters: dict | None = None,
              extra_must: list[dict] | None = None) -> list[dict]:
        # `extra_must`: additional ready-made query clauses (WP-6.2 dashboard feeds).
        # `default_filters` (e.g. {"tenant_id": "default", "triage.status":
        # "new"}): when a caller asks for the DEFAULT value of a field that
        # MemoryStore materializes (default tenant / initial triage) but
        # OpenSearch may have STORED ABSENT, a bare {term:...} query matches
        # nothing. Emit {bool: {should: [{term}, {bool:{must_not:[{exists}]}}]}}
        # so docs that carry the explicit value OR never had the field both
        # match -- the MemoryStore-equivalent semantics. Gap-hunt (2026-08-26)
        # #WS3-9/#WS6-9.
        default_filters = default_filters or {}
        must: list[dict] = []
        for k, v in term_filters.items():
            if v is None:
                continue
            if k in default_filters and v == default_filters[k]:
                # also match docs that simply never set the field
                clause = {"bool": {"should": [
                    {"term": {k: v}},
                    {"bool": {"must_not": [{"exists": {"field": k}}]}},
                ]}}
            else:
                clause = {"term": {k: v}}
            must.append(clause)
        must.extend(extra_must or [])
        query = {"bool": {"must": must}} if must else {"match_all": {}}
        body = {
            "size": max(1, min(int(limit), 200)),
            "query": query,
            "sort": [{sort_field: {"order": "desc", "unmapped_type": "long"}}],
        }
        try:
            result = self._request("POST", f"/{index_pattern}/_search", body)
        except urllib.error.HTTPError as exc:
            if _read_error_is_index_missing(exc):
                return []
            _log_rw_warn("opensearch list on %s failed (HTTP %s): %s",
                        index_pattern, exc.code, exc.reason)
            raise
        return [hit["_source"] for hit in result.get("hits", {}).get("hits", [])
                if isinstance(hit.get("_source"), dict)]

    def list_alerts(self, *, tenant_id: str | None = None,
                     status: str | None = None, limit: int = 50,
                     actor: str | None = None, src_ip: str | None = None) -> list[dict]:
        # Design-C (2026-07-29 audit): a full cross-alert correlation engine
        # (rolling risk score per actor/ip across hours-to-days, surfaced as
        # an "incident") is a real, larger design effort -- deferred, see
        # SSOT.md. This is the safe scoped improvement in the meantime: let
        # an analyst manually pull every alert for one actor/source IP,
        # newest-first, across the retention window -- the exact query a
        # human needs to spot a low-and-slow multi-stage attack that stays
        # under any single rule's own threshold, without inventing a new
        # aggregation subsystem or window state.
        filters = {"tenant_id": tenant_id, "triage.status": status,
                  "actor.user.name": actor, "src_endpoint.ip": src_ip}
        return self._list("alerts-*", filters, limit,
                          default_filters={"tenant_id": "default",
                                           "triage.status": "new"})

    def list_incidents(self, *, tenant_id: str | None = None,
                        entity_type: str | None = None, entity_value: str | None = None,
                        limit: int = 50) -> list[dict]:
        filters = {"tenant_id": tenant_id, "entity_type": entity_type,
                   "entity_value": entity_value}
        # Gap-hunt (2026-08-27) #WS3-1 read-plane: MemoryStore.list_incidents
        # materializes the default tenant ("default") for a doc whose
        # tenant_id is ABSENT; OpenSearch may store it absent, so a bare
        # {"term": {"tenant_id":"default"}} matches nothing. Emit the
        # default-filter should-clause so docs that carry the explicit value
        # OR never had the field both match.
        return self._list("incidents-*", filters, limit, sort_field="last_seen",
                          default_filters={"tenant_id": "default"})

    def list_events(self, *, family: str | None = None, tenant_id: str | None = None,
                     limit: int = 50) -> list[dict]:
        pattern = f"events-{family}*" if family else "events-*"
        filters = {"siem.tenant": tenant_id}
        # Same default-tenant materialization parity as list_incidents above
        # (MemoryStore.list_events reads (siem.tenant or "default")); events
        # carry tenant under siem.tenant, not top-level tenant_id.
        return self._list(pattern, filters, limit,
                          default_filters={"siem.tenant": "default"})

    def dashboard_hits(self, kind: str, *, tenant_id: str | None = None,
                       gte_ms: int = 0) -> list[dict]:
        # Same queries nginx used to send straight to OpenSearch (WP-6.2 moved
        # them here so the tenant filter is applied server-side).
        rng = {"range": {"time": {"gte": gte_ms}}}
        limit = self.DASHBOARD_KINDS[kind]
        if kind == "events":
            return self._list("events-*", {"siem.tenant": tenant_id}, limit,
                              default_filters={"siem.tenant": "default"}, extra_must=[rng])
        extra: list[dict] = ([{"exists": {"field": "rule_title"}}, rng] if kind == "alerts"
                             else [{"prefix": {"alert_id": "ai-"}}])
        return self._list("alerts-*", {"tenant_id": tenant_id}, limit,
                          default_filters={"tenant_id": "default"}, extra_must=extra)
