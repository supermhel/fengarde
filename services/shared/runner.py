"""Shared service runner (T3).

Owns the long-running consume loop ONCE for every bus-consuming service, so the
five batch services collapse to a single ``serve(...)`` call instead of each
hand-rolling a daemon + health endpoint + ack/DLQ logic.

Design (the parts the T3 Opus review flagged as unwritten):

1. **One thread PER topic** — not one thread iterating topics. WS-3 reads four
   topics; a single thread doing blocking reads would starve topics 2..N. Each
   topic gets its own worker thread that owns its own ``consume`` loop.

2. **Ack AFTER the handler returns** — ``bus.consume`` no longer auto-acks. The
   worker acks only once the handler returns without raising. A raising handler
   leaves the message unacked (in Redis it stays in the PEL for redelivery).

3. **Real redelivery + cap -> DLQ** — between new-message reads each worker calls
   ``bus.claim_pending(topic, group, min_idle_ms, max_redeliveries)``. For Redis
   that reclaims idle PEL entries via XAUTOCLAIM and reads the delivery count from
   XPENDING (``times_delivered``) — a Redis-side counter that survives a restart.
   When the count reaches ``max_redeliveries`` the message is produced to
   ``<topic>.deadletter`` and acked. (MemoryBus has no PEL; its redelivery path is
   exercised deterministically by ``test_runner.py`` via ``_process_message``.)

4. **A dependency that is down is not the message's fault** -- when a handler
   raises ``DependencyUnavailable`` (shared/dependency.py), the delivery is not
   counted and the message waits. If nothing can get through, the worker stops
   the topic; if only this message was refused, it goes on with the others.

5. **Re-entry / daemon loop** — ``consume`` returns on the first empty read; the
   worker wraps it in ``while not shutdown.is_set()`` so the service stays up, and
   exits cleanly when the shutdown Event is set (SIGTERM is wired to set it).

Health: a stdlib ``ThreadingHTTPServer`` thread (mirrors ws6/app.py) answers
``GET /health`` with ``{"status":"ok","service":<name>}``. ``GET /ready`` answers
503 as well while a dependency takes nothing of a topic; ``/health`` stays 200
then, so that a container healthcheck does not restart a service that is waiting.

Usage::

    from shared.runner import serve
    serve({"normalized.events": ("cg-detect", handler)}, health_port=8004)
"""
from __future__ import annotations

import json
import math
import os
import signal
import sys
import threading
import time
import traceback
from collections import defaultdict
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from shared import bus_groups
from shared.bus import id_order
from shared.deadletter import NOT_FOR_THIS_GROUP, failed_entry, open_requeued
from shared.dependency import DependencyUnavailable, as_unavailable
from shared.log import get_logger
from shared.record_versions import RecordVersions

# topic -> (consumer_group, handler).  handler(payload: dict) -> None; raise to fail.
Handlers = dict[str, "tuple[str, Callable[[dict], None]]"]

_log = get_logger("shared.runner")

# Gap-hunt #3 (2026-08-27): the /metrics provider path used to swallow every
# provider error with a bare `pass` -- a broken bus factory or metrics
# provider rendered /metrics as a silent {} with zero signal. Warn once per
# (component, error type) so the failure is visible in the logs without
# spamming once per /metrics scrape.
_metric_warned: set = set()
_metric_warn_lock = threading.Lock()


def _warn_once(component: str, exc: BaseException) -> None:
    key = (component, type(exc).__name__)
    with _metric_warn_lock:
        if key in _metric_warned:
            return
        _metric_warned.add(key)
    _log.warn(
        "metrics provider error ignored; the affected metric is unavailable "
        "until it recovers",
        component=component, error_type=type(exc).__name__, error=str(exc))

# P2-4 (2026-07-21 audit): a poison message redelivered in a tight loop used to
# call traceback.print_exc() on every single delivery -- turning one bad
# message into an unbounded stderr flood (and the syscall/format cost that
# goes with it) until it hit max_redeliveries. This throttles: print the full
# traceback at most once per _THROTTLE_WINDOW_S per (topic, exception type),
# with a count of how many were suppressed in between.
_THROTTLE_WINDOW_S = 30.0
# Gap-hunt #2 (2026-08-27): _throttle_state is a module-global dict keyed
# (topic, exc_type) that was never pruned -- a service that sees a long tail
# of distinct (topic, exception) pairs grew it without bound. Cap it: at
# most _THROTTLE_STATE_MAX entries, oldest (by last emission) evicted when a
# brand-new key would push it past the cap.
_THROTTLE_STATE_MAX = 256
_throttle_lock = threading.Lock()
_throttle_state: "dict[tuple[str, str], dict]" = {}


def _throttled_print_exc(topic: str, exc: BaseException) -> None:
    key = (topic, type(exc).__name__)
    now = time.monotonic()
    with _throttle_lock:
        st = _throttle_state.get(key)
        if st is None or now - st["last"] >= _THROTTLE_WINDOW_S:
            suppressed = st["suppressed"] if st else 0
            if (key not in _throttle_state
                    and len(_throttle_state) >= _THROTTLE_STATE_MAX):
                # bound memory (gap-hunt #2): drop the oldest bucket before
                # inserting a brand-new one.
                oldest_key = min(
                    _throttle_state, key=lambda k: _throttle_state[k]["last"])
                del _throttle_state[oldest_key]
            _throttle_state[key] = {"last": now, "suppressed": 0}
            emit = True
        else:
            st["suppressed"] += 1
            emit = False
            suppressed = 0
    if emit:
        if suppressed:
            print(f"[runner] {suppressed} more {type(exc).__name__} on topic "
                  f"'{topic}' suppressed in the last {_THROTTLE_WINDOW_S:.0f}s",
                  file=sys.stderr)
        traceback.print_exc()


class WorkerDied(RuntimeError):
    """A consumer worker thread ended while serve() was still running.

    Raised by serve() only when the caller passes ``fail_on_worker_death=True``.
    A worker absorbs every ``Exception`` from the bus and the handler, so it can
    only end early on a failure outside that net: its ``bus_factory()`` call at
    start (e.g. Sentinel cannot name a master yet) or a ``BaseException``.
    Without the flag serve() keeps blocking with no consumer left (R3-1)."""


class HealthState:
    """Shared liveness signal updated by the topic workers and read by /health.

    The old /health returned a static ``{"status":"ok"}`` even when a worker
    could not reach the bus -- a wedged/deaf service reported healthy, so nothing
    (orchestrator, compose healthcheck) ever restarted it. Workers now flip
    ``bus_ok`` on consume/claim exceptions and back on success; /health reports
    503 + ``status:"degraded"`` while the bus is unreachable so a healthcheck can
    act on it. Simple flag, no locking needed (single writer per worker, boolean
    store is atomic enough for a liveness hint)."""

    def __init__(self) -> None:
        self.bus_ok = True
        self.last_error = ""
        self.last_error_class = ""
        # worker -> (topic, since, what for, since when nothing of the topic got through or None)
        self._waits: "dict[int, tuple[str, float, str, float | None]]" = {}
        self._waits_lock = threading.Lock()

    def wait_goes_on(self, worker: int, topic: str, since: float, what: str, stuck_since: "float | None") -> None:
        with self._waits_lock:
            self._waits[worker] = (topic, since, what, stuck_since)

    def wait_ends(self, worker: int) -> None:
        with self._waits_lock:
            self._waits.pop(worker, None)

    def waiting(self) -> "dict[str, dict]":
        """Topics with messages that wait for a dependency: ``{topic: {since_s, for,
        others_pass}}``. ``others_pass`` is false once nothing of the topic has got
        through for ``_STUCK_S``, at once when nothing can."""
        now = time.monotonic()
        with self._waits_lock:
            waits = sorted(self._waits.values(), key=lambda w: w[1], reverse=True)
        return {topic: {"since_s": int(now - since), "for": what,
                        "others_pass": stuck is None or now - stuck < _STUCK_S}
                for topic, since, what, stuck in waits}

    def mark_ok(self) -> None:
        self.bus_ok = True
        self.last_error = ""
        self.last_error_class = ""

    def mark_error(self, exc: BaseException) -> None:
        # last_error keeps the detail for in-process use and the log (_throttled_print_exc prints the traceback);
        # /health shows only last_error_class: an exception text can name the bus host and port (HEALTH-N2).
        self.bus_ok = False
        self.last_error = f"{type(exc).__name__}: {exc}"
        self.last_error_class = type(exc).__name__


class Metrics:
    """Per-topic acked/failed/deadlettered counters (P2.3).

    The batch ``stats`` dicts only ever existed in ``run_once``/the old
    per-service batch ``run()``; the daemon path (``serve()``/``_topic_worker``)
    counted nothing, so an operator watching a production container had no way
    to see drops (redeliveries piling up, messages dead-lettering) short of
    reading raw logs. One counter per (topic, result), exported on ``/metrics``.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: "dict[str, dict[str, int]]" = defaultdict(lambda: defaultdict(int))

    def incr(self, topic: str, result: str) -> None:
        with self._lock:
            self._counts[topic][result] += 1

    def snapshot(self) -> dict:
        with self._lock:
            return {topic: dict(results) for topic, results in self._counts.items()}


# Socket read timeout (seconds) for the stdlib health/API servers. Without it a
# slow client that opens a connection and dribbles/withholds bytes pins a worker
# thread indefinitely (slowloris). BaseHTTPRequestHandler.timeout is honored by
# StreamRequestHandler's socket setup.
HTTP_TIMEOUT_S = 15


def _sanitize_label(value: str) -> str:
    """Escape a Prometheus label value per the exposition-format spec
    (backslash, double-quote, newline) -- topic/service names are internal
    constants today, but this keeps the endpoint safe if that ever changes."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus(service_name: str, topics: dict, extra: dict | None = None) -> str:
    """M7 observability (2026-07-22): plain-text Prometheus exposition format,
    hand-rolled against stdlib only -- no ``prometheus_client`` dependency
    added to every service's requirements.txt for what is, today, a handful
    of counters this module already tracks. Same per-topic acked/failed/
    deadlettered counts as the existing JSON ``/metrics`` route (unchanged,
    byte-identical, for any existing consumer); this is a second, additive
    route, not a replacement.
    """
    lines = [
        "# HELP fengarde_topic_events_total Per-topic bus event outcomes.",
        "# TYPE fengarde_topic_events_total counter",
    ]
    for topic, results in sorted(topics.items()):
        for result, count in sorted(results.items()):
            lines.append(
                f'fengarde_topic_events_total{{service="{_sanitize_label(service_name)}",'
                f'topic="{_sanitize_label(topic)}",result="{_sanitize_label(result)}"}} {count}')
    if extra:
        lines.append("# HELP fengarde_extra Service-specific gauges (see /metrics JSON for detail).")
        lines.append("# TYPE fengarde_extra gauge")
        for key, value in sorted(extra.items()):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue  # only numeric leaves render as a gauge; nested/text detail stays in /metrics
            lines.append(
                f'fengarde_extra{{service="{_sanitize_label(service_name)}",'
                f'field="{_sanitize_label(key)}"}} {value}')
    return "\n".join(lines) + "\n"


def _make_health_handler(service_name: str, state: "HealthState | None" = None,
                         metrics: "Metrics | None" = None,
                         extra_metrics_fn: "Callable[[], dict] | None" = None,
                         health_check: "Callable[[], str | None] | None" = None,
                         health_info: "Callable[[], dict] | None" = None):
    class _HealthHandler(BaseHTTPRequestHandler):
        timeout = HTTP_TIMEOUT_S

        def _send(self, code: int, payload: dict):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_text(self, code: int, text: str):
            body = text.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _degraded(self) -> "dict | None":
            """Why this service is not alive, or None."""
            if state is not None and not state.bus_ok:
                # HEALTH-N2: the error class only, never the exception text (it can name host:port).
                cls = state.last_error_class
                return {"status": "degraded", "service": service_name,
                        "error": f"bus unreachable ({cls})" if cls else "bus unreachable"}
            if health_check is not None:
                # The service's own liveness (e.g. ws1's ingest listeners). A handler exception is absorbed by the
                # worker loop and never reached /health, so a dead listener read 200 (review M2b of PR #245).
                try:
                    problem = health_check()
                except Exception as exc:  # a broken check is itself unhealthy, never a silent 200
                    problem = f"health check failed: {type(exc).__name__}"
                if problem:
                    return {"status": "degraded", "service": service_name, "error": str(problem)}
            return None

        def do_GET(self):  # noqa: N802 (stdlib naming)
            path = self.path.rstrip("/")
            if path == "/ready":
                degraded = self._degraded()
                if degraded is not None:
                    return self._send(503, degraded)
                waits = state.waiting() if state is not None else {}
                stuck = any(not w["others_pass"] for w in waits.values())
                return self._send(503 if stuck else 200,
                                  {"status": "waiting" if stuck else "ready", "service": service_name,
                                   **({"waiting": waits} if waits else {})})
            if path in ("/health", ""):
                degraded = self._degraded()
                if degraded is not None:
                    return self._send(503, degraded)
                payload = {"status": "ok", "service": service_name}
                if health_info is not None:
                    # Extra state for a healthy service (ws10: `ingesting` vs `vouching`); a broken provider is ignored.
                    try:
                        payload.update({k: v for k, v in health_info().items() if k not in payload})
                    except Exception:
                        pass
                return self._send(200, payload)
            if path == "/metrics":
                # FENGARDE-OPEN-BY-DESIGN (WP-0.1-A, assertion #5): /metrics and
                # /metrics/prom are intentionally unauthenticated -- they expose
                # aggregate counters/gauges only (no tenant data, no PII, no write
                # surface); the server binds all interfaces (0.0.0.0) so the metrics
                # are scrapeable from other containers on the Compose network, whose
                # internal network confines the listener. ACCEPTED OPEN SURFACE,
                # recorded in SECURITY.md by the orchestrator;
                # check_lane_coverage.py recognizes this marker.
                payload = {"service": service_name,
                          "topics": metrics.snapshot() if metrics is not None else {}}
                if extra_metrics_fn is not None:
                    try:
                        payload["extra"] = extra_metrics_fn()
                    except Exception as exc:  # a broken provider must not break /metrics
                        payload["extra_error"] = type(exc).__name__  # the text can name a host: log only
                        _warn_once("metrics", exc)
                return self._send(200, payload)
            if path == "/metrics/prom":
                extra = None
                if extra_metrics_fn is not None:
                    try:
                        extra = extra_metrics_fn()
                    except Exception:
                        extra = None  # same "a broken provider must not break metrics" rule as above
                text = render_prometheus(
                    service_name, metrics.snapshot() if metrics is not None else {}, extra)
                return self._send_text(200, text)
            return self._send(404, {"error": "no such path"})

        def log_message(self, *_):  # quiet
            pass

    return _HealthHandler


def _process_message(bus, topic, group, msg, handler, max_redeliveries,
                     delivery_count, metrics: "Metrics | None" = None,
                     ack_fn=None, waiting: "_Waiting | None" = None):
    """Process one delivery of one message.

    ``delivery_count`` is how many times this message has now been delivered
    (1 on first delivery). Returns one of: "acked" (handler ok, acked),
    "deadlettered" (cap reached -> routed to <topic>.deadletter + acked),
    "failed" (handler raised, left unacked for redelivery), or, only with
    ``waiting``, "unavailable" (a dependency did not take it: recorded there, to be
    given back uncounted; "deadlettered" once it has waited for too long).

    A dead letter that `tools/dlq_peek.py --requeue` put back on the topic is
    opened here (shared/deadletter.py): the group that had failed on it gets the
    message inside, every other group acknowledges the entry unprocessed.

    Factored out so the redelivery/DLQ decision is one testable function that
    both the live worker and the MemoryBus simulation in test_runner.py drive.

    ``ack_fn`` (P1-8 remainder, 2026-07-21 audit): defaults to ``None``, which
    acks immediately via ``bus.ack(msg, group)`` -- the exact original
    behavior, so every existing caller (including test_runner.py's direct
    calls) is unaffected. ``_topic_worker`` below passes a closure that
    defers the ack into a batch instead, flushed once via ``bus.ack_batch()``
    at the end of the current consume/claim_pending pass. Only the WRITE
    (acked vs failed vs deadlettered) is decided here; WHEN the ack physically
    happens is the caller's choice.
    """
    do_ack = ack_fn if ack_fn is not None else bus.ack
    payload = open_requeued(topic, group, msg.payload)
    if payload is NOT_FOR_THIS_GROUP:
        do_ack(msg, group)
        if metrics is not None:
            metrics.incr(topic, "acked")
        return "acked"
    if delivery_count > max_redeliveries:
        # Exhausted: poison the message to the dead-letter topic and ack it so it
        # stops being redelivered.
        bus.produce(f"{topic}.deadletter", key=msg.key,
                    payload=failed_entry(topic, group, msg.id, delivery_count, payload))
        do_ack(msg, group)
        if metrics is not None:
            metrics.incr(topic, "deadlettered")
        return "deadlettered"
    try:
        from shared.log import set_trace_id  # noqa: E402
        set_trace_id(getattr(msg, "id", None))  # follow this event across services
        handler(payload)
    except Exception as exc:  # handler signalled failure -> do NOT ack; leave for redelivery
        verdict = waiting.judge(msg, exc) if waiting is not None else None
        if verdict == _WAITS:
            return "unavailable"
        if verdict == _GIVEN_UP:
            bus.produce(f"{topic}.deadletter", key=msg.key,
                        payload=failed_entry(topic, group, msg.id, delivery_count, payload))
            do_ack(msg, group)
            if metrics is not None:
                metrics.incr(topic, "deadlettered")
            return "deadlettered"
        _throttled_print_exc(topic, exc)
        if metrics is not None:
            metrics.incr(topic, "failed")
        return "failed"
    do_ack(msg, group)
    if waiting is not None:
        waiting.got_through([msg])
    if metrics is not None:
        metrics.incr(topic, "acked")
    return "acked"


def _process_batch(bus, topic, group, entries, handler, max_redeliveries,
                   metrics: "Metrics | None" = None, ack_fn=None,
                   waiting: "_Waiting | None" = None):
    """Batch twin of :func:`_process_message` for handlers that expose
    ``handle_batch(payloads) -> list[Exception | None]`` (and optionally a
    ``batch_max`` int bounding how many messages are gathered per call).

    ``entries`` is ``[(msg, delivery_count), ...]``. Same per-message outcomes
    as the single path, decided PER ITEM:

    * ``delivery_count > max_redeliveries`` -> dead-lettered + acked, without
      calling the handler (identical to the single path).
    * handler result ``None`` -> acked.
    * handler result an Exception, or ``handle_batch`` itself raised -> NOT
      acked (left in the PEL for redelivery, which re-enters this function via
      claim_pending with the real delivery count).
    * with ``waiting``, a result that says a dependency did not take it -> recorded
      there, to be given back uncounted (counted here as "unavailable"), or
      dead-lettered once it has waited for too long.

    Acks happen strictly AFTER ``handle_batch`` returns, so a message is never
    acked before its write outcome is known. Returns per-outcome counts.
    """
    do_ack = ack_fn if ack_fn is not None else bus.ack
    counts = {"acked": 0, "failed": 0, "deadlettered": 0}
    live = []
    payloads = []       # as the handler sees them: a requeued dead letter is opened
    for msg, delivered in entries:
        payload = open_requeued(topic, group, msg.payload)
        if payload is NOT_FOR_THIS_GROUP:
            do_ack(msg, group)
            counts["acked"] += 1
            if metrics is not None:
                metrics.incr(topic, "acked")
        elif delivered > max_redeliveries:
            bus.produce(f"{topic}.deadletter", key=msg.key,
                        payload=failed_entry(topic, group, msg.id, delivered, payload))
            do_ack(msg, group)
            counts["deadlettered"] += 1
            if metrics is not None:
                metrics.incr(topic, "deadlettered")
        else:
            live.append((msg, delivered))
            payloads.append(payload)
    if not live:
        return counts
    began = time.monotonic()
    try:
        results = handler.handle_batch(payloads)
        if len(results) != len(live):
            raise RuntimeError(f"handle_batch returned {len(results)} results "
                               f"for {len(live)} messages")
    except Exception as exc:  # whole batch failed -> nothing acked
        results = [exc] * len(live)
    got_through = [msg for (msg, _delivered), res in zip(live, results) if res is None]
    if waiting is not None:
        waiting.batch_took(len(live), time.monotonic() - began, all_through=len(got_through) == len(live))
        if got_through:
            waiting.got_through(got_through)
    for (msg, delivered), payload, res in zip(live, payloads, results):
        verdict = waiting.judge(msg, res) if waiting is not None and res is not None else None
        if verdict == _WAITS:
            counts["unavailable"] = counts.get("unavailable", 0) + 1
        elif verdict == _GIVEN_UP:
            bus.produce(f"{topic}.deadletter", key=msg.key,
                        payload=failed_entry(topic, group, msg.id, delivered, payload))
            do_ack(msg, group)
            counts["deadlettered"] += 1
            if metrics is not None:
                metrics.incr(topic, "deadlettered")
        elif res is None:
            do_ack(msg, group)
            counts["acked"] += 1
            if metrics is not None:
                metrics.incr(topic, "acked")
        else:
            try:  # traceback.print_exc() needs an active exception
                raise res
            except Exception as raised:  # noqa: BLE001
                _throttled_print_exc(topic, raised)
            counts["failed"] += 1
            if metrics is not None:
                metrics.incr(topic, "failed")
    return counts


# Messages a dependency does not take (shared/dependency.py): the pauses between two tries, how often the
# log repeats it, and when `/ready` says that nothing gets through.
_WAIT_FIRST_S = 1.0
_WAIT_MAX_S = 30.0
_WAIT_LOG_EVERY_S = 60.0
_STUCK_S = 60.0
# A pass over the topic ends after so many refusals, or after so long without a success: the others get
# their turn, and the next pass goes on where this one ended.
_PASS_REFUSALS = 10_000
_PASS_S = 5.0
_BATCH_LIMIT = 10_000       # a handler's own ``batch_max`` is lower
# When to give up on a refused message: see _Waiting.begin_sweep.
_REFUSED_MAX_WAIT_HOURS = 1.0

_WAITS, _GIVEN_UP = "waits", "given up"


def _refused_max_wait_s() -> float:
    raw = os.getenv("BUS_REFUSED_MAX_WAIT_HOURS", "").strip()
    try:
        hours = float(raw) if raw else _REFUSED_MAX_WAIT_HOURS
    except ValueError:
        hours = -1.0
    if not 0 <= hours < float("inf"):
        raise ValueError(f"BUS_REFUSED_MAX_WAIT_HOURS must be a number of hours, 0 or more: {raw!r}")
    return hours * 3600


class _Waiting:
    """What one worker does with messages a dependency did not take
    (shared/dependency.py describes the two kinds).

    A *round* is one turn of the worker's loop: a pass over the messages that were
    delivered before, then one over the new ones. At its end the messages that
    were refused, and those handed over but not tried, go back to the bus
    uncounted and can be claimed again at once; :meth:`due` and the pauses set
    the pace."""

    def __init__(self, bus, topic, group, handler, claim_idle_ms, max_redeliveries, service_name, state,
                 metrics) -> None:
        self.bus, self.topic, self.group = bus, topic, group
        self.claim_idle_ms, self.max_redeliveries = claim_idle_ms, max_redeliveries
        self.state, self.metrics = state, metrics
        self.log = get_logger(service_name)
        self.max_wait_s = _refused_max_wait_s() or math.inf
        record_of = getattr(handler, "record_of", None)     # see shared/record_versions.py
        self.versions = RecordVersions(bus, topic, group, record_of) \
            if record_of is not None and hasattr(bus, "history") else None
        self.since: "float | None" = None           # messages have been waiting
        self.stuck_since: "float | None" = None     # ... and nothing has got through
        self.got = 0                                # messages that got through
        self.newest: "str | None" = None            # newest message a dependency did not take here
        self.got_at = time.monotonic()              # ... the last one
        # When to give up, see begin_sweep()
        self.mark: "str | None" = None
        self.clock, self.got_at_mark = 0.0, 0
        self.sweeps, self.got_at_sweep = 0, 0
        self.first_helped: "str | None" = None      # the oldest that got through at a later try
        self.give_up_to: "str | None" = None
        self.stopped = False                        # nothing can get through
        self.pause = 0.0
        self.batch_limit = {True: _BATCH_LIMIT, False: _BATCH_LIMIT}    # of retries, of new messages
        self.after: "str | None" = None             # where the next pass over the older messages begins
        self.retry_pause = 0.0
        self.retry_at = 0.0
        self._logged = 0.0
        self._what = ""
        self.new_round()

    def new_round(self) -> None:
        self.refused: list = []         # messages
        self.untried: list = []         # messages
        self.why: "DependencyUnavailable | None" = None
        self.stop = False
        self.passed = False
        self.complete = False           # a pass over all older messages
        self.new_pass(retry=False)

    def new_pass(self, *, retry: bool) -> None:
        self.retry = retry
        self.moved_at = time.monotonic()            # the pass began, or the last message got through
        self.pass_refused = 0
        self.pass_passed = False
        self.pass_whole = self.after is None
        if self.versions is not None:
            self.versions.new_pass()

    def due(self) -> bool:
        """Is it time to try the older messages again?"""
        return self.stopped or time.monotonic() >= self.retry_at

    def older(self):
        """The messages of the group that were delivered before and wait."""
        if self.after is None:
            self.begin_sweep()
        behind = {} if self.after is None else {"after": self.after}
        return self.bus.claim_pending(self.topic, self.group, self.claim_idle_ms, self.max_redeliveries, **behind)

    def replaced(self, msg) -> bool:
        return self.versions is not None and self.versions.replaced(msg)

    def begin_sweep(self) -> None:
        """A sweep tries every waiting message once, in as many passes as it takes.

        Decides here whether it is the last try for some. Nothing behind a waiting
        message can be trimmed from its stream, so a single one that is refused for
        ever would fill Redis. In an outage or an overload, though, waiting is right.
        So ``clock`` runs only while others get through (:meth:`got_through`). When it
        has reached half of ``max_wait_s``, the messages that were waiting when it
        started (up to ``mark``) are given up if they are refused once more, as soon
        as more messages got through in that time than are waiting now: dead letters
        are in Redis as well, so with fewer it would gain nothing. Then it starts
        again for the rest, which so wait between half and all of ``max_wait_s``.

        A dependency that takes only so many messages a minute refuses the others, and
        valid ones can wait their turn for hours. The oldest are tried first, so those
        see older ones get through at a later try, while one that is refused for ever is
        overtaken by younger ones. So only messages older than every one that got
        through at a later try (``first_helped``) are given up.

        With very many waiting messages that time holds only a few sweeps. Three are
        enough when no refused message ever gets through. When some do (the
        dependency refuses at random because it is overloaded), it takes ten.

        Another consumer may hold such a message during the last sweep. It then stays
        given up for the next ones, until this consumer tries it or an outage begins."""
        others_got_through = self.got > self.got_at_sweep
        if self.give_up_to is not None:
            outage = not others_got_through and self.stuck_since is not None    # only refusals since the last sweep
            if outage or not self._still_waits(self.give_up_to):
                self.give_up_to = None
        self.sweeps += others_got_through       # not those during an outage
        self.got_at_sweep = self.got
        if self.mark is not None:
            if self.clock < self.max_wait_s / 2 or self.sweeps < (10 if self.first_helped else 3) \
                    or self.got - self.got_at_mark <= self.bus.pending_count(self.topic, self.group):
                return
            self.give_up_to = min(self.mark, self.first_helped or self.mark, key=id_order)
        self.mark, self.clock, self.sweeps, self.got_at_mark = self.newest, 0.0, 0, self.got
        self.first_helped = None

    def got_through(self, msgs: list) -> None:
        self.passed = self.pass_passed = True
        self.got += len(msgs)
        if self.retry:
            self.first_helped = min([m.id for m in msgs] + [self.first_helped or msgs[0].id], key=id_order)
        now = time.monotonic()
        # The time since the last success counts, but not all of an outage: so half of max_wait_s
        # takes at least ten successes.
        self.clock += min(now - self.got_at, self.max_wait_s / 20)
        self.got_at = self.moved_at = now

    def judge(self, msg, exc: BaseException) -> "str | None":
        """None: the message's own failure."""
        why = as_unavailable(exc)
        if why is None:
            return None
        if self.metrics is not None:
            self.metrics.incr(self.topic, "unavailable")
        self.why = why
        self.pass_refused += 1
        if self.newest is None or id_order(msg.id) > id_order(self.newest):
            self.newest = msg.id
        if why.everything:
            self.stop = True
        else:
            if self.give_up_to is not None and id_order(msg.id) <= id_order(self.give_up_to):
                return _GIVEN_UP
        self.refused.append(replace(msg, payload={}))   # thousands of them: only what give_back() needs
        return _WAITS

    def enough(self) -> bool:
        """Should this pass end here?"""
        return self.stop or self.pass_refused >= _PASS_REFUSALS or (
            self.pass_refused > 0 and time.monotonic() - self.moved_at >= _PASS_S)

    def batch(self, batch_max: int) -> int:
        """How many messages to hand over at once."""
        return 1 if self.stopped and not self.passed else min(batch_max, self.batch_limit[self.retry])

    def batch_took(self, count: int, seconds: float, *, all_through: bool) -> None:
        """A pass can end only between two batches. Where a handler writes one by one and
        each refusal takes seconds, a large batch would keep the others waiting for minutes."""
        if seconds > _PASS_S and not all_through:
            self.batch_limit[self.retry] = max(1, int(count * _PASS_S / seconds))
        else:
            self.batch_limit[self.retry] = min(_BATCH_LIMIT, self.batch_limit[self.retry] * 2)

    def end_retries(self, reached_the_end: bool) -> None:
        if reached_the_end:
            self.after = None
            self.complete = self.pass_whole
        if self.pass_refused:
            self.retry_pause = 0.0 if self.pass_passed else _longer(self.retry_pause)
        self.retry_at = time.monotonic() + self.retry_pause if self.pass_refused else 0.0

    def end_round(self, did_work: bool, bus_error: bool) -> "float | None":
        """Returns how long the worker is to pause, or None when it just goes on."""
        now = time.monotonic()
        held = self.refused + self.untried
        give_back = getattr(self.bus, "give_back", None)
        if held and give_back is not None:
            try:                        # claimable at once: another replica may reach the dependency
                give_back(self.topic, self.group, held, idle_ms=self.claim_idle_ms)
            except Exception as exc:  # noqa: BLE001 - they stay pending, one delivery further on
                _throttled_print_exc(self.topic, exc)
        if self.passed:
            self.stuck_since = None
        if self.why is not None:
            self.since = now if self.since is None else self.since
            if not self.passed and self.stuck_since is None:
                self.stuck_since = now
        if self.stop:
            self.stopped, self.after = True, None
            self.pause = _longer(0.0 if self.passed else self.pause)
        else:
            if self.stopped and (self.why is not None or self.passed or not (did_work or bus_error)):
                self.stopped, self.pause = False, 0.0
            if self.complete and self.why is None and not bus_error:
                if self.newest is None or not self._still_waits(self.newest):
                    self._over(now)
                else:                   # another consumer holds one: look again in a second
                    self.retry_at = now + _WAIT_FIRST_S
        self._report(now)
        return self.pause if self.stop else None

    def _still_waits(self, last_id: str) -> bool:
        """Has the group not finished with every message up to ``last_id``? This
        consumer cannot see one that another consumer is just trying."""
        try:
            return self.bus.is_pending_up_to(self.topic, self.group, last_id)
        except Exception as exc:  # noqa: BLE001 - not known, so do not conclude anything
            _throttled_print_exc(self.topic, exc)
            return True

    def _over(self, now: float) -> None:
        """Everything that waited was tried, and nothing was refused."""
        self.retry_pause, self.newest, self.mark = 0.0, None, None
        if self.versions is not None:
            self.versions.clear()
        if self.since is None:
            return
        self.log.info("no message waits for a dependency any more", topic=self.topic, group=self.group,
                      waited_s=int(now - self.since))
        self.since, self.stuck_since, self._logged = None, None, 0.0
        if self.state is not None:
            self.state.wait_ends(id(self))

    def _report(self, now: float) -> None:
        if self.since is None or (self.why is None and not self.passed):
            return
        if self.state is not None:
            what = self.why.what if self.why is not None else self._what
            self.state.wait_goes_on(id(self), self.topic, self.since, what,
                                    now - _STUCK_S if self.stop else self.stuck_since)
        if self.why is None:
            return
        self._what = self.why.what
        if not self._logged or now - self._logged >= _WAIT_LOG_EVERY_S:
            self._logged = now
            text = ("a dependency takes nothing: the messages wait on the bus, none is dead-lettered for it" if self.stop
                    else "a dependency refused messages: they wait on the bus, the others go on")
            self.log.error(text, topic=self.topic, group=self.group, waiting_for=self.why.what,
                           waiting_s=int(now - self.since), refused_now=len(self.refused))


def _longer(pause: float) -> float:
    return min(_WAIT_MAX_S, max(_WAIT_FIRST_S, pause * 2))


def _close(iterator) -> None:
    """End a bus generator now, so that it gives back what it had claimed but not handed out."""
    close = getattr(iterator, "close", None)
    if close is not None:
        close()


def _flush_gathered(bus, topic, group, batch_entries, handler, max_redeliveries, metrics, pending_acks, waiting):
    """A bus error in the middle of a read pass must not strand the messages
    already gathered for a batch (they would sit unprocessed in the PEL until
    the 60 s claim window): process them now and ack best-effort. A failed ack
    just leaves them to be redelivered, which the idempotent handler absorbs."""
    if not batch_entries:
        return
    try:
        _process_batch(bus, topic, group, batch_entries, handler, max_redeliveries,
                       metrics, ack_fn=lambda m, g: pending_acks.append(m), waiting=waiting)
        if pending_acks:
            bus.ack_batch(pending_acks, group)
    except Exception as exc:  # noqa: BLE001 - bus is already failing; PEL redelivery covers it
        _throttled_print_exc(topic, exc)


def _topic_worker(bus_factory, topic, group, handler, *, max_redeliveries,
                  shutdown, claim_idle_ms, idle_sleep_s, consume_block_ms,
                  service_name, state=None, metrics=None):
    """Own the consume loop for ONE topic until shutdown is set."""
    bus = bus_factory()
    # Batch-capable handler (ws3-indexer's bulk writer): gather the messages of
    # one read pass and hand them over together. The flush interval is the read
    # cadence itself -- consume() returns when the block expires or the read
    # drains -- so a lone message waits at most one read, never a timer.
    batched = callable(getattr(handler, "handle_batch", None))
    batch_max = max(1, int(getattr(handler, "batch_max", 100) or 100))
    waiting = _Waiting(bus, topic, group, handler, claim_idle_ms, max_redeliveries, service_name, state, metrics)
    while not shutdown.is_set():
        did_work = False
        waiting.new_round()

        # 1) Redeliveries first: reclaim idle PEL entries and apply the cap.
        #
        # P1-8 remainder (2026-07-21 audit): acks for this pass are deferred
        # into `pending_acks` and flushed ONCE via bus.ack_batch() after the
        # loop, instead of one XACK round-trip per message -- the batch
        # boundary is this claim_pending() call, mirroring the read-side
        # BUS_XREADGROUP_COUNT batching bus.py already does. If the pipeline
        # flush itself fails, entries just stay in the PEL and get
        # redelivered later (bus.ack_batch's own docstring) -- same
        # at-least-once/idempotent-handler contract this whole loop already
        # depends on, so a failed flush degrades to "slightly late
        # redelivery," never a silent double-ack or a lost ack.
        pending_acks: list = []
        bus_error_this_iter = False
        batch_entries: list = []
        claimed = None
        try:
            waiting.new_pass(retry=True)
            claimed = waiting.older() if waiting.due() else None
            to_the_end = claimed is not None
            for msg, times_delivered in claimed or ():
                did_work = True
                waiting.after = msg.id
                if waiting.replaced(msg):       # a newer version of its record is stored already
                    pending_acks.append(msg)
                    if metrics is not None:
                        metrics.incr(topic, "replaced")
                elif batched:
                    batch_entries.append((msg, times_delivered))
                    if len(batch_entries) >= waiting.batch(batch_max):
                        _process_batch(bus, topic, group, batch_entries, handler,
                                       max_redeliveries, metrics,
                                       ack_fn=lambda m, g: pending_acks.append(m), waiting=waiting)
                        batch_entries = []
                else:
                    _process_message(bus, topic, group, msg, handler,
                                     max_redeliveries, times_delivered, metrics,
                                     ack_fn=lambda m, g: pending_acks.append(m), waiting=waiting)
                if waiting.enough() or shutdown.is_set():
                    to_the_end = False
                    break
            _close(claimed)
            if batch_entries:
                _process_batch(bus, topic, group, batch_entries, handler,
                               max_redeliveries, metrics,
                               ack_fn=lambda m, g: pending_acks.append(m), waiting=waiting)
            if claimed is not None:
                waiting.end_retries(to_the_end)
            if pending_acks:
                bus.ack_batch(pending_acks, group)
            if state is not None:
                state.mark_ok()
        except Exception as exc:
            bus_error_this_iter = True
            _close(claimed)
            _flush_gathered(bus, topic, group, batch_entries, handler,
                            max_redeliveries, metrics, pending_acks, waiting)
            if state is not None:
                state.mark_error(exc)  # bus unreachable -> /health reports degraded
            # Gap-hunt finding (2026-08-23): this update /health (above) but
            # never /metrics -- an operator watching ONLY /metrics/prom (the
            # convention every other failure class in this file uses) saw no
            # signal at all for "the bus connection itself is failing,"
            # only an absence of `acked` increments, indistinguishable from
            # a genuinely idle topic.
            _throttled_print_exc(topic, exc)

        # 2) New messages. Bound the blocking read (RedisBus.consume blocks up to
        # block_ms on XREADGROUP): a long block would leave the worker deaf to a
        # shutdown set mid-block, so serve()'s worker.join() could time out. A
        # short block keeps shutdown latency ~= consume_block_ms. MemoryBus
        # ignores block_ms (drains and returns), so this is Redis-only cost.
        #
        # Same batched-ack treatment as the claim_pending pass above, at the
        # same natural batch boundary: one bus.consume() call already reads
        # up to BUS_XREADGROUP_COUNT messages in one XREADGROUP round-trip,
        # so acking all of them in one XACK pipeline flush at the end of this
        # loop matches the read side instead of paying a round-trip per
        # message on the write side too.
        #
        # Not while nothing can get through: the older messages come first. What a read
        # has already handed over when the pass ends is given back untried.
        pending_acks = []
        batch_entries = []
        try:
            waiting.new_pass(retry=False)
            for msg in (bus.consume(topic, group=group, block_ms=consume_block_ms)
                        if not waiting.stop else ()):
                did_work = True
                if waiting.enough():
                    waiting.untried.append(msg)
                    continue
                # First delivery == count 1 (the PEL/XPENDING counter starts at 1
                # once a message is read into a group). Redeliveries are handled by
                # the claim_pending branch above, which carries the real count.
                if batched:
                    batch_entries.append((msg, 1))
                    if len(batch_entries) >= waiting.batch(batch_max):
                        _process_batch(bus, topic, group, batch_entries, handler,
                                       max_redeliveries, metrics,
                                       ack_fn=lambda m, g: pending_acks.append(m), waiting=waiting)
                        batch_entries = []
                else:
                    _process_message(bus, topic, group, msg, handler,
                                     max_redeliveries, 1, metrics,
                                     ack_fn=lambda m, g: pending_acks.append(m), waiting=waiting)
                if shutdown.is_set():
                    break
            if batch_entries:
                _process_batch(bus, topic, group, batch_entries, handler,
                               max_redeliveries, metrics,
                               ack_fn=lambda m, g: pending_acks.append(m), waiting=waiting)
            if pending_acks:
                bus.ack_batch(pending_acks, group)
            if state is not None:
                state.mark_ok()
        except Exception as exc:
            bus_error_this_iter = True
            _flush_gathered(bus, topic, group, batch_entries, handler,
                            max_redeliveries, metrics, pending_acks, waiting)
            if state is not None:
                state.mark_error(exc)
            _throttled_print_exc(topic, exc)
        if bus_error_this_iter and metrics is not None:
            metrics.incr(topic, "bus_error")

        pause = waiting.end_round(did_work, bus_error_this_iter)
        if pause is not None:
            shutdown.wait(pause)
        elif not did_work:
            # consume() returned empty (MemoryBus drained, or Redis block expired
            # with nothing new). Sleep briefly so we don't busy-spin, but stay
            # responsive to shutdown.
            shutdown.wait(idle_sleep_s)


def _serialize_metrics(bus_factory, handlers, metrics_provider, state: "HealthState | None" = None) -> dict:
    """Merge deadletter-topic depth, PEL-eviction counters and, per topic, how long
    its messages have been waiting for a dependency (0 = not waiting) into whatever
    the caller's own metrics_provider already returns. A dead-letter topic has no
    consumer group ANYWHERE in this codebase -- nothing else ever reports how
    many messages are sitting in it, so the only way to notice a real backlog
    was running tools/dlq_peek.py by hand (found live: raw.events.deadletter
    held 80 real entries with zero visibility on a running Docker/Redis
    stack). bus_factory() returns a fresh client per call; on RedisBus that
    client points at the SAME shared server, so .depth() reads the real,
    shared stream length. On the default MemoryBus (test/dev only) each fresh
    instance is empty by construction, so this reads 0 there -- uninformative,
    not misleading, consistent with MemoryBus's documented reduced-fidelity
    scope elsewhere in this module.

    A broken bus factory / depth() / provider must NEVER silent-drop (gap-
    hunt #3): each failure is logged once per (component, error type) via
    _warn_once so /metrics degrades to a partial dict with visible signal
    instead of a silent {}.
    """
    depths = {}
    if state is not None:
        waits = state.waiting()
        for topic in handlers:
            depths[f"{topic}.waiting_s"] = waits.get(topic, {}).get("since_s", 0)
    try:
        b = bus_factory()
    except Exception as exc:
        _warn_once("bus_factory", exc)
        b = None
    if b is not None:
        for topic in handlers:
            try:
                depths[f"{topic}.deadletter_depth"] = b.depth(f"{topic}.deadletter")
            except Exception as exc:
                _warn_once("deadletter_depth", exc)
            # gap-hunt (2026-08-26): _pel_evicted was counted since R3-54 but
            # never exposed -- a group that never acks silently drops its
            # oldest pending work forever with zero signal. MemoryBus-only: the Redis buses (plain and
            # Sentinel) have no synthetic PEL cap, so they are skipped instead of logging an
            # AttributeError warning on every service (seen live in ws5/ws8 under redis-sentinel).
            if hasattr(b, "pel_evicted"):
                try:
                    depths[f"{topic}.pel_evicted"] = b.pel_evicted(topic)
                except Exception as exc:
                    _warn_once("pel_evicted", exc)
    if metrics_provider is not None:
        try:
            depths.update(metrics_provider())
        except Exception as exc:
            _warn_once("metrics_provider", exc)
    return depths

def serve(handlers: Handlers, *, health_port: int | None = None,
          max_redeliveries: int = 5, shutdown: threading.Event | None = None,
          service_name: str | None = None, claim_idle_ms: int = 60000,
          idle_sleep_s: float = 0.5, consume_block_ms: int = 1000,
          install_signal_handlers: bool = True,
          bus_factory: Callable | None = None,
          metrics_provider: "Callable[[], dict] | None" = None,
          topic_workers: "dict[str, int] | None" = None,
          health_check: "Callable[[], str | None] | None" = None,
          health_info: "Callable[[], dict] | None" = None,
          on_health_bound: "Callable[[int], None] | None" = None,
          fail_on_worker_death: bool = False) -> None:
    """Run the bus consume loop for every topic in ``handlers`` until shutdown.

    Args:
        handlers: topic -> (consumer_group, handler). handler(payload) -> None;
            raise to signal failure (message is not acked -> redelivered).
            Raise shared.dependency.DependencyUnavailable when a dependency
            did not take it: the message then waits, uncounted. A handler whose
            messages replace records names them with ``record_of(payload)``
            (shared/record_versions.py).
        health_port: if set, start a /health and /ready thread on this port.
        max_redeliveries: redeliver up to this many times, then DLQ to
            ``<topic>.deadletter``.
        shutdown: caller-supplied Event; created if None. SIGTERM/SIGINT set it.
        service_name: reported by /health; derived from the topics/groups if None.
        claim_idle_ms: how long a PEL entry must be idle before it is reclaimed.
        idle_sleep_s: pause between empty reads (keeps MemoryBus/Redis from spinning).
        consume_block_ms: max time a worker's RedisBus.consume() blocks on
            XREADGROUP before returning to re-check shutdown; bounds shutdown
            latency (MemoryBus ignores it). Keep < the worker.join() timeout.
        install_signal_handlers: wire SIGTERM/SIGINT to set shutdown (main thread).
        bus_factory: returns a Bus; defaults to shared.bus.Bus. Each worker gets
            its own Bus instance (Redis consumer-name isolation; thread-safety).
        metrics_provider: optional zero-arg callable returning a JSON-able dict
            merged into ``/metrics`` under ``"extra"`` (e.g. an ingest-edge
            server's produced/dropped/shed counters) alongside the per-topic
            acked/failed/deadlettered counts this runner tracks itself.
        topic_workers: optional topic -> thread count, default 1 for any topic
            not listed (unchanged behavior for every existing caller). A count
            > 1 spins up that many consumer threads sharing the topic's
            consumer group, each with its own bus instance -- the standard way
            to let a slow/CPU-light-but-IO-bound handler (e.g. one that
            dispatches into its own internal thread pool, like ws5-ai's LLM
            triage) actually process more than one message at a time. Redis
            consumer groups are built for exactly this (multiple named
            consumers per group load-balance deliveries), so this is safe and
            effective under ``BUS_BACKEND=redis`` (the real deployment).
            ``BUS_BACKEND=memory`` is a DIFFERENT story, independent of this
            parameter: the default ``bus_factory`` (``shared.bus.Bus``)
            constructs a brand-new, isolated ``_MemoryBus()`` on every call,
            so under the memory backend two threads calling ``bus_factory()``
            already do not observe each other's stream -- true for two
            threads on the SAME topic (``topic_workers > 1``) exactly as it
            is already true for two threads on DIFFERENT topics with today's
            single-thread-per-topic default (every existing multi-topic
            caller, e.g. ws4-detection's ``bus_factory``, hits this too, just
            never needed multiple threads to expose it). A caller that wants
            real multi-thread delivery under the memory backend must pass a
            ``bus_factory`` that returns ONE shared instance across calls;
            production callers never need to, since ``BUS_BACKEND=redis``
            shares state via the server, not via Python object identity.
        health_check: optional zero-arg callable run on every ``/health``
            request after the bus check: ``None``/empty means healthy, a string
            is the reason and makes ``/health`` answer 503 ``degraded``. An
            exception in the check also answers 503. Without it ``/health``
            reflects bus reachability only.
        health_info: optional zero-arg callable whose dict is added to a 200
            ``/health`` answer (ws10: ``ingesting`` and ``vouching``); it never
            changes the status, and an exception in it is ignored.
        on_health_bound: optional callable given the port the /health server
            actually bound, once it is listening. Pass ``health_port=0`` with
            it to let the OS pick a free port (tests do this so concurrent
            runs on one machine never collide on a fixed port).
        fail_on_worker_death: if True, serve() checks its worker threads on
            every poll and raises ``WorkerDied`` when one has ended while
            shutdown is not set. The ``finally`` below still stops the other
            workers and closes the /health server, so the port stops
            answering. Off by default, so services that run serve() on their
            main thread keep today's behavior. ws6-inventory turns it on: its
            consumer runs on a side thread under a restart supervisor
            (services/ws6-inventory/bus_consumer.py), which needs serve() to
            return when its consumer is gone.
    """
    if shutdown is None:
        shutdown = threading.Event()
    _refused_max_wait_s()       # a setting that cannot be read must stop the start, not one worker
    if bus_factory is None:
        from shared.bus import Bus
        bus_factory = Bus
    if service_name is None:
        groups = sorted({g for g, _ in handlers.values()})
        service_name = (groups[0] if len(groups) == 1
                        else "+".join(sorted(handlers))) or "service"

    if install_signal_handlers:
        def _on_signal(_signum, _frame):
            shutdown.set()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, _on_signal)
            except (ValueError, OSError):
                # not on the main thread (e.g. under a test runner); skip silently
                pass

    state = HealthState()
    metrics = Metrics()

    def _combined_metrics_provider():
        """Merge deadletter-topic depth + PEL-eviction counters into whatever
        the caller's own metrics_provider already returns. See
        _serialize_metrics for the details."""
        return _serialize_metrics(bus_factory, handlers, metrics_provider, state)

    # Health thread (stdlib ThreadingHTTPServer, mirrors ws6/app.py).
    health_srv = None
    health_thread = None
    if health_port is not None:
        health_srv = ThreadingHTTPServer(
            ("0.0.0.0", health_port),
            _make_health_handler(service_name, state, metrics, _combined_metrics_provider, health_check,
                                 health_info))
        if on_health_bound is not None:
            try:
                on_health_bound(health_srv.server_address[1])
            except BaseException:
                health_srv.server_close()
                raise
        health_thread = threading.Thread(
            target=health_srv.serve_forever, name="health", daemon=True)
        health_thread.start()

    # One or more worker threads per topic (topic_workers, default 1).
    topic_workers = topic_workers or {}
    workers: list[threading.Thread] = []
    for topic, (group, handler) in handlers.items():
        count = max(1, int(topic_workers.get(topic, 1)))
        for i in range(count):
            name = f"consume:{topic}" if count == 1 else f"consume:{topic}#{i}"
            t = threading.Thread(
                target=_topic_worker,
                args=(bus_factory, topic, group, handler),
                kwargs=dict(max_redeliveries=max_redeliveries, shutdown=shutdown,
                            claim_idle_ms=claim_idle_ms, idle_sleep_s=idle_sleep_s,
                            consume_block_ms=consume_block_ms,
                            service_name=service_name, state=state, metrics=metrics),
                name=name, daemon=True)
            t.start()
            workers.append(t)

    from shared.log import get_logger  # noqa: E402
    log = get_logger(service_name)
    log.info("serving", topics=list(handlers),
             health_port=health_srv.server_address[1] if health_srv is not None else None,
             max_redeliveries=max_redeliveries)

    # Block the main thread until shutdown, then drain workers.
    try:
        while not shutdown.is_set():
            shutdown.wait(0.25)
            if fail_on_worker_death:
                # Collect the dead workers BEFORE reading shutdown: a worker
                # ends cleanly only after shutdown is set, and shutdown is never
                # cleared, so "dead and shutdown still unset" means it died.
                dead = [t.name for t in workers if not t.is_alive()]
                if dead and not shutdown.is_set():
                    err = WorkerDied(f"consumer worker(s) ended unexpectedly: {', '.join(dead)}")
                    state.mark_error(err)
                    log.error("consumer worker died", workers=dead)
                    raise err
    finally:
        shutdown.set()
        for t in workers:
            t.join(timeout=5)
        if health_srv is not None:
            health_srv.shutdown()
            health_srv.server_close()
        log.info("shut down cleanly")


def start_depth_watchdog(bus, log, shutdown: threading.Event, topics: "list[str]",
                         *, warn_at: int = 100000, interval_s: float = 30.0
                         ) -> "threading.Thread | None":
    """P2.4: periodically sample ``topics``' real consumer BACKLOG and log a
    warning when any crosses ``warn_at``, so an operator sees a backpressure
    buildup before it OOMs Redis. Signal only, never a fix: internal topics
    (normalized.events/scored.events/ai.requests) are deliberately never
    MAXLEN-trimmed on the unconsumed side -- see ``bus.py``'s
    ``_RedisBus.depth()`` docstring -- trimming an unconsumed bank audit event
    is a completeness violation a SIEM cannot make silently. The only real
    shedding lever is the ingest edge (``SyslogUDPServer``'s token bucket).
    ``warn_at<=0`` disables. Originally ws1-only (``raw.events``); shared here
    so ws2/ws4 can watch their own produced topics too.

    P1-7 (2026-07-21 audit): uses ``bus.lag()`` (true per-group backlog), not
    ``bus.depth()``/XLEN. Before this fix, XLEN only ever grew (nothing
    trimmed acked history), so once a topic's LIFETIME volume alone passed
    ``warn_at`` this warned on every single check forever, whether or not any
    consumer was actually behind -- pure noise, real lag was never measured.
    P0-5's reaper narrows that gap for depth() too now, but lag() is still the
    correct signal: it reflects backlog, not retained-history size.
    """
    if warn_at <= 0 or not topics:
        return None

    def _loop():
        while not shutdown.is_set():
            for topic in topics:
                try:
                    backlog = bus.lag(topic)
                    if backlog >= warn_at:
                        log.warn("topic backlog crossed warning threshold",
                                topic=topic, backlog=backlog, threshold=warn_at)
                except Exception as exc:
                    log.warn("depth watchdog check failed", topic=topic, error=str(exc))
            shutdown.wait(interval_s)

    t = threading.Thread(target=_loop, name="depth-watchdog", daemon=True)
    t.start()
    return t


# While Redis is this full, the clean-up runs every few seconds and not only every ``interval_s``: what
# is done with has to go before the stages behind it can write (bus.FILL_UP_TO, whose lowest share is higher).
_PRESSURE_SHARE = 0.85
_PRESSURE_EVERY_S = 5.0


def _reap_under_pressure(bus, topics: "list[str]", also: "dict[str, tuple[str, ...]]") -> int:
    """Delete what every group has finished with, if Redis is nearly full. The warnings
    about groups that are missing or idle stay with the regular pass."""
    share = getattr(bus, "memory_share", None)
    if share is None or share() < _PRESSURE_SHARE:
        return 0
    return sum(bus.trim_acked(topic, also.get(topic, ())) for topic in topics)


def start_stream_reaper(bus, log, shutdown: threading.Event, topics: "list[str]",
                        *, interval_s: float = 300.0,
                        also_expected: "dict[str, tuple[str, ...]] | None" = None,
                        ) -> "threading.Thread | None":
    """P0-5 (2026-07-21 audit): periodically call ``bus.trim_acked(topic)`` on
    each of ``topics`` so entries every consumer group has finished with don't
    accumulate in Redis forever.

    This is a DIFFERENT operation from the "no MAXLEN trim" decision documented
    on ``start_depth_watchdog``/``_RedisBus.depth()`` -- that decision is about
    never dropping an UNCONSUMED event (an audit-completeness violation).
    ``trim_acked`` only ever removes entries every registered consumer group has
    already consumed AND acknowledged (see its docstring for the exact safety
    proof); a topic no group has ever consumed is left untouched, and so is one
    that a group of the contract has not registered on yet (``shared/bus_groups.py``;
    ``also_expected`` adds groups per topic that only this installation runs).

    A service that is switched off therefore keeps its topics, and Redis grows. From
    the second pass in a row on, the loop logs a warning that names the topic and the
    missing groups (one pass is a normal start). Start the service, or name its group
    in ``BUS_GROUPS_OFF`` if it is off on purpose. A service that ran before and left
    its group behind is warned about when messages are waiting and no consumer of the
    group has asked for any for an hour (``trim_stalled_by``). Groups named as off are
    logged as a warning at start: what they have not read is deleted.

    ``.deadletter`` topics are excluded here -- they're an operator-facing
    inspection queue (``tools/dlq_peek.py``), not a normal processing topic, and
    should be cleared deliberately, not swept on a timer.

    Any one service can run this for a topic; correctness doesn't depend on
    which service calls it (``trim_acked`` queries Redis directly via
    ``XINFO GROUPS``/``XPENDING``, a global view of every consumer group on the
    stream, not just the caller's own). Safe to run redundantly from multiple
    services on overlapping topic lists.

    While Redis is nearly full it also runs in between (``_reap_under_pressure``).

    ``interval_s<=0`` disables both."""
    if interval_s <= 0 or not topics:
        return None
    reap_topics = [t for t in topics if not t.endswith(".deadletter")]
    if not reap_topics:
        return None
    also = also_expected or {}
    off, unknown = bus_groups.declared_off(), bus_groups.unknown_off()
    if off:
        log.warn("stream clean-up ignores these groups: messages they have not read are deleted",
                 groups=sorted(off), setting=bus_groups.OFF_ENV)
    if unknown:
        log.warn("unknown group names in the setting have no effect", setting=bus_groups.OFF_ENV, unknown=unknown)

    def _loop():
        waiting: "set[str]" = set()     # topics an expected group was missing on in the last pass
        idle: "set[tuple[str, str]]" = set()    # (topic, group) with nobody reading in the last pass
        next_pass = time.monotonic()
        while not shutdown.is_set():
            left = next_pass - time.monotonic()
            if left > 0:
                try:
                    trimmed = _reap_under_pressure(bus, reap_topics, also)
                    if trimmed:
                        log.info("Redis is nearly full: trimmed acked stream entries early", trimmed=trimmed)
                except Exception as exc:
                    log.warn("stream reaper failed", topic="(early pass)", error=str(exc))
                shutdown.wait(min(left, _PRESSURE_EVERY_S))
                continue
            for topic in reap_topics:
                try:
                    missing = bus.trim_blocked_by(topic, also.get(topic, ()))
                    if missing:
                        if topic in waiting:
                            log.warn("stream is kept and grows: a consumer group has never read it. Start its "
                                     "service, or name the group in BUS_GROUPS_OFF if it is off on purpose",
                                     topic=topic, missing=missing)
                        waiting.add(topic)
                        continue
                    waiting.discard(topic)
                    stalled = {(topic, group) for group in bus.trim_stalled_by(topic)}
                    for _, group in sorted(stalled):
                        if (topic, group) in idle:
                            log.warn("stream is kept and grows: a consumer group has messages waiting and nobody "
                                     "has read with it for an hour. Start its service, or name the group in "
                                     "BUS_GROUPS_OFF if it is off on purpose", topic=topic, group=group)
                    idle.difference_update({p for p in idle if p[0] == topic} - stalled)
                    idle.update(stalled)
                    trimmed = bus.trim_acked(topic, also.get(topic, ()))
                    if trimmed:
                        log.info("trimmed acked stream entries",
                                topic=topic, trimmed=trimmed)
                except Exception as exc:
                    log.warn("stream reaper failed", topic=topic, error=str(exc))
            next_pass = time.monotonic() + interval_s
            shutdown.wait(min(interval_s, _PRESSURE_EVERY_S))

    t = threading.Thread(target=_loop, name="stream-reaper", daemon=True)
    t.start()
    return t


def run_once(bus, handlers: Handlers, *, max_redeliveries: int = 5) -> dict:
    """Single-pass drain of every topic (no threads, no daemon loop).

    Convenience for MemoryBus / tests and for services that want runner ack+DLQ
    semantics in a batch context. Returns per-topic counts of acked/failed/
    deadlettered messages. Mirrors the old per-service ``run()`` batch shape.
    """
    counts: dict[str, dict] = {}
    for topic, (group, handler) in handlers.items():
        c = {"acked": 0, "failed": 0, "deadlettered": 0}
        for msg in bus.consume(topic, group=group):
            result = _process_message(bus, topic, group, msg, handler,
                                      max_redeliveries, 1)
            c[result] += 1
        counts[topic] = c
    return counts
