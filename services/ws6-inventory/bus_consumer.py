"""M7 Track Y follow-up: WS-6's assets.updates bus consumer.

Closes a gap that predates this feature: contracts/bus-topics.md has named
WS-6 as assets.updates' consumer since Phase 0, and requirements.txt has
carried the dependency ("redis>=5.0  # to also consume assets.updates from
the bus") since F1 -- neither was ever implemented, so the topic has had zero
consumers and WS-6's inventory has had no data path other than direct HTTP
POSTs. This module is that consumer.

Every observation upserts into the same durable, per-tenant InventoryStore
the HTTP POST /assets/upsert path already writes to -- one store, two ways
in. A genuinely alertable first sighting (InventoryStore.upsert_with_diff's
baseline-gated new_device signal, see store.py) is republished onto
raw.events, in the shape services/ws2-normalization/parsers/inventory_diff.py
expects, so ws4-detection's ot_new_device_on_segment rule has a real producer
for the first time.

Only ever imported from ws6-inventory's own ``__main__`` block, and only when
BUS_BACKEND is set. app.py and store.py stay importable -- and testable
zero-infra -- with no dependency on `shared` at all, unchanged.
"""
from __future__ import annotations

import json
import math
import os
import sys
import threading
import time
import traceback
import uuid
from dataclasses import dataclass
from typing import Any, Callable

from shared.bus import Bus
from shared.ip_utils import canonical_mac
from shared.log import get_logger
from shared.tenant_gate import TenantGate
from store import InventoryStore

log = get_logger("ws6-inventory-bus")


def build_notification(obs: dict) -> dict:
    """An assets.updates observation -> the raw shape inventory_diff's parser
    expects. ``sector``/``device_type`` are OT-only fields WS-1's collectors
    never populate on a plain network observation -- left as "" (never
    fabricated as "ot") since a guessed "ot" would wrongly escalate the
    parser's severity for a device that was never actually observed there.

    The MAC goes out in the canonical ``AA:BB:CC:DD:EE:FF`` form the store keys
    on (2026-12-16): ws6 accepts a dash-separated MAC, but inventory_diff's
    parser takes colons only, so a dash spelling passed through would be
    dropped there and the device, already on file, never announced again.
    """
    mac = obs.get("mac")
    return {
        "mac": canonical_mac(mac) or mac,
        "ip": obs.get("ip"),
        "hostname": obs.get("hostname"),
        "device_type": obs.get("device_type", ""),
        "sector": obs.get("sector", ""),
        "seen_at": obs.get("seen_at"),
    }


# Any fixed UUID does; changing it would give an observation in flight during the upgrade a second id.
_NOTIFICATION_NAMESPACE = uuid.UUID("6f1d5f0e-3c1b-5b8e-9a55-0c2f6c1a7e42")


def notification_ingest_id(tenant_id: str, notification: dict) -> str:
    """The ``ingest_id`` of a new-device notification: the same observation always gets the same id.

    A producer to raw.events has to set one (contracts/bus-topics.md), because ws2 makes up a random id for a
    message without it, on every delivery. The delivery ws2 could not acknowledge before a Redis failover then came
    back as a second event with a second alert for the one device (measured: docs/reports/ha-recovery-2026-12-24.md).
    Derived rather than random, so that announcing the observation again (its write was rolled back after the
    publish) is absorbed the same way. ``seen_at`` is part of it: a later sighting is another observation.
    """
    return str(uuid.uuid5(_NOTIFICATION_NAMESPACE, json.dumps([tenant_id, notification], sort_keys=True, default=str)))


def _observation_tenant(obs):
    """What the tenant gate judges: ``tenant_id``, the value the store files the device under."""
    return obs.get("tenant_id") if isinstance(obs, dict) else None


def make_handler(store: InventoryStore, bus: Bus, gate: TenantGate | None = None):
    """A shared.runner.serve()-compatible handler for the assets.updates topic.

    ``gate`` (app.py always passes one): the tenant allow-list, applied before
    anything is stored or published (shared/tenant_gate.py)."""

    def handler(payload: dict) -> None:
        if gate is not None:
            admitted = gate.admit(bus, "assets.updates", "cg-inventory", payload, _observation_tenant)
            if admitted is None:
                return
            payload = admitted
        mac = payload.get("mac")
        if not mac:
            log.warn("assets.updates observation missing mac, dropped", payload=payload)
            return

        def announce(tenant_id: str) -> None:
            """Publish the new-device notification. Invoked by
            InventoryStore.upsert_with_diff(..., on_new_device=...) INSIDE its
            write transaction, BEFORE the asset row is committed.

            Gap-hunt #1 (CRITICAL, 2026-08-26): the old order was
            upsert-then-produce. A transient bus.produce() failure then left
            the device committed, so the redelivery saw is_new_device=False and
            ACKed cleanly -- the one new-device alert was permanently lost.
            With the produce hoisted BEFORE the commit, a failure rolls the
            upsert back, the message stays unacked, the redelivery sees a
            still-unknown mac and announces again. A genuine repeat sighting
            (row already committed by an acked earlier delivery) still does not
            republish: the callback is only invoked for an-alertable
            first-ever sightings."""
            notification = build_notification(payload)
            bus.produce(
                "raw.events",
                key=notification["mac"],
                payload={"source_type": "inventory_diff", "raw": notification,
                         # received_at: this event does not pass WS-1, so WS-6 stamps the receipt
                         # time WS-2 turns into siem.received_ms (WS-3 picks the index by it). It is
                         # not part of the ingest_id: the same observation keeps its id.
                         "meta": {"tenant_id": tenant_id, "received_at": int(time.time()),
                                  "ingest_id": notification_ingest_id(tenant_id, notification)}},
            )
            log.info(
                "new device detected, published inventory-diff notification",
                mac=notification["mac"], tenant_id=tenant_id,
            )

        store.upsert_with_diff(payload, on_new_device=announce)

    return handler


def run_forever(store: InventoryStore, *, health_port: int | None = None,
                metrics_provider=None, shutdown: threading.Event | None = None,
                bus_factory: Callable[[], Any] | None = None,
                health_info: Callable[[], dict] | None = None,
                on_health_bound: Callable[[int], None] | None = None,
                claim_idle_ms: int = 60000,
                gate: TenantGate | None = None,
                health_check: Callable[[], str | None] | None = None) -> None:
    """Run ONE consumer attempt: returns when ``shutdown`` is set, raises when
    the consumer fails. ``run_supervised`` below restarts it; app.py's
    __main__ starts that, not this.

    Gap-hunt #8 (2026-08-26): runner.serve() tracks this consumer's
    acked/failed/deadlettered counters internally but only surfaces them via
    /metrics on its health thread -- ws6 was the only consumer that passed
    health_port=None and threw that signal away. Wire a real port (default
    ``INVENTORY_BUS_HEALTH_PORT``, 8006: the API's 8000 is taken in the same
    container) so the counters are actually readable and a container healthcheck
    can target it. ``metrics_provider`` is forwarded to serve() and merged
    under /metrics' ``extra`` (app.py passes its auth-failure slow counter).

    R3-1: ``fail_on_worker_death=True`` makes serve() raise when its worker
    thread ends, instead of blocking forever with nothing consuming.
    ``bus_factory``, ``on_health_bound`` and ``claim_idle_ms`` exist for the
    tests; production uses the defaults.
    """
    from shared.runner import serve

    factory = bus_factory or Bus
    bus = factory()
    if health_port is None:
        health_port = int(os.getenv("INVENTORY_BUS_HEALTH_PORT", "8006"))
    serve(
        {"assets.updates": ("cg-inventory", make_handler(store, bus, gate))},
        health_port=health_port,
        service_name="ws6-inventory-bus-consumer",
        # This runs on a background thread inside app.py's process; the HTTP
        # server (app.py's serve(), main thread) already owns SIGTERM/SIGINT
        # for the whole process, same convention as ws3-indexer's webhook
        # thread (services/ws3-indexer/main.py).
        install_signal_handlers=False,
        metrics_provider=metrics_provider,
        shutdown=shutdown,
        bus_factory=factory,
        health_info=health_info,
        health_check=health_check,
        on_health_bound=on_health_bound,
        claim_idle_ms=claim_idle_ms,
        fail_on_worker_death=True,
    )


# --- D4: a consumer that hangs -----------------------------------------------
#
# A worker blocked for good inside a call (a stuck lock, a read with no timeout) is
# alive, so serve() and the supervisor below see nothing wrong. The worker's own
# bus calls are therefore a progress stamp. An idle worker makes them every
# second or two, and a batch makes them between two messages, so only a call or
# a message that does not end can make the stamp old.
#
# A Python thread cannot be killed, and a second consumer beside one that may
# wake up again would process the same messages beside it. So nothing is
# restarted in place: /health turns 503 after INVENTORY_BUS_STALL_S, and after
# twice that the process exits (Docker restarts an exited container, not an
# unhealthy one). Unacked messages are then reclaimed, as after any restart.

DEFAULT_STALL_S = 120.0
EXIT_GRACE_S = 3.0  # what an exit path waits for its log lines
MIN_STALL_S = 10.0  # an idle Redis read alone blocks for 1 s


class Progress:
    """When the consumer worker last got somewhere. Disarmed (age 0) while no
    attempt is running, so a restart back-off never counts."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._last: float | None = None

    def beat(self) -> None:
        self._last = self._clock()

    def disarm(self) -> None:
        self._last = None

    def age(self) -> float:
        last = self._last
        return 0.0 if last is None else self._clock() - last


class _WatchedBus:
    """A bus whose consume, claim, ack and produce calls stamp ``progress``.

    depth() and pel_evicted() are passed through unstamped: /metrics calls them
    from the health thread, and a scrape is not progress of the worker."""

    def __init__(self, bus: Any, progress: Progress) -> None:
        self._bus = bus
        self._progress = progress

    def __getattr__(self, name: str) -> Any:
        return getattr(self._bus, name)

    def _messages(self, method: Callable, *args: Any, **kwargs: Any):
        self._progress.beat()
        for item in method(*args, **kwargs):
            self._progress.beat()
            yield item
            self._progress.beat()  # the message was handled
        self._progress.beat()

    def consume(self, *args: Any, **kwargs: Any):
        return self._messages(self._bus.consume, *args, **kwargs)

    def claim_pending(self, *args: Any, **kwargs: Any):
        return self._messages(self._bus.claim_pending, *args, **kwargs)

    def _call(self, method: Callable, *args: Any, **kwargs: Any) -> Any:
        self._progress.beat()
        result = method(*args, **kwargs)
        self._progress.beat()
        return result

    def produce(self, *args: Any, **kwargs: Any) -> Any:
        return self._call(self._bus.produce, *args, **kwargs)

    def ack(self, *args: Any, **kwargs: Any) -> Any:
        return self._call(self._bus.ack, *args, **kwargs)

    def ack_batch(self, *args: Any, **kwargs: Any) -> Any:
        return self._call(self._bus.ack_batch, *args, **kwargs)


def _log_beside(write: Callable[[], Any]) -> None:
    """Run ``write`` (log lines of a path nothing watches: a restart, an exit) on
    a side thread and wait at most EXIT_GRACE_S. With a full output pipe (a
    stalled log reader) a write never returns, and it must not stop the caller."""
    writer = threading.Thread(target=write, name="bus-exit-log", daemon=True)
    writer.start()
    writer.join(EXIT_GRACE_S)


def _watch_progress(progress: Progress, exit_after_s: float, finished: threading.Event,
                    on_stall: Callable[[], None]) -> None:
    """Call ``on_stall`` once, when the stamp is older than ``exit_after_s`` at two
    looks in a row: a process that was paused gets to stamp again first."""
    old_looks = 0
    while not finished.wait(min(1.0, exit_after_s / 8)):
        age = progress.age()
        old_looks = old_looks + 1 if age > exit_after_s else 0
        if old_looks == 2:
            _log_beside(lambda: log.error(
                "bus consumer hangs: no progress; exiting so the container restarts",
                seconds=int(age)))
            on_stall()
            return


def stall_setting() -> float:
    """INVENTORY_BUS_STALL_S: default 120, 0 = off, never below MIN_STALL_S."""
    value = _env_float("INVENTORY_BUS_STALL_S", DEFAULT_STALL_S)
    return 0.0 if value == 0 else max(value, MIN_STALL_S)


# --- R3-1: restart supervision ------------------------------------------------
#
# The consumer runs on a daemon thread beside the HTTP API (app.py __main__).
# Before this, any failure there -- Bus() raising MasterNotFoundError while
# Sentinel is still electing, or the runner's worker thread dying -- ended the
# consumer for good. The API kept the process alive, so `restart:
# unless-stopped` never fired: inventory updates stopped while the API still
# answered. Docker does not restart an unhealthy container, only an exited one.
#
# Now the attempt is restarted with capped exponential back-off. While it is
# down, the /health port (8006) is closed: serve() closes it on the way out,
# and a Bus() failure means it was never bound. So the compose healthcheck
# reports unhealthy. After too many failures in a row, the supervisor exits
# the process so the restart policy recovers the container.
#
# Redelivery is unchanged: a restarted attempt runs on a new thread, which
# usually means a new Redis consumer name (bus.py::_consumer_name includes the
# thread ident). Idents can be reused, so it may also get the old name back;
# either way is fine. Whatever the dead attempt had read but not acked stays
# in the group's PEL, and claim_pending (XAUTOCLAIM, which takes idle entries
# from any consumer) reclaims it after claim_idle_ms, the same at-least-once
# path a container restart takes. The handler is idempotent on the mac (upsert_with_diff
# announces only before the first commit), so a redelivery cannot announce a
# device twice.


@dataclass
class SupervisorStatus:
    """Read by health_info and /metrics; written only by the supervisor thread."""
    running: bool = False
    restarts: int = 0
    consecutive_failures: int = 0
    last_error_class: str = ""
    last_backoff_s: float = 0.0
    gave_up: bool = False


def _exit_process() -> None:
    """Default give-up: end the whole process so the container restart policy
    acts. os._exit, not sys.exit: this runs on a side thread, where SystemExit
    would only end that thread and leave the API running -- the wedge again.

    The timer comes first and needs no output: logging or flushing into a full
    pipe blocks for good."""
    timer = threading.Timer(EXIT_GRACE_S, os._exit, args=(1,))
    timer.daemon = True
    timer.start()
    try:
        log.error("bus consumer cannot recover; exiting the process")
        sys.stdout.flush()
        sys.stderr.flush()
    finally:
        os._exit(1)


def backoff_delay(failures: int, initial_s: float, max_s: float) -> float:
    """Delay before the next attempt after ``failures`` failures in a row (>=1):
    initial, 2x, 4x, ... capped at max_s.

    The exponent is capped too: with INVENTORY_BUS_MAX_RESTARTS=0 the streak
    can pass 1024, where 2**n no longer fits a float and the conversion would
    raise OverflowError outside supervise()'s try -- the R3-1 wedge again."""
    return float(min(max_s, initial_s * (2 ** min(max(0, failures - 1), 60))))


def supervise(attempt: Callable[[threading.Event], None], *,
              stop: threading.Event | None = None,
              status: SupervisorStatus | None = None,
              backoff_initial_s: float = 1.0, backoff_max_s: float = 30.0,
              max_consecutive_failures: int = 10, stable_after_s: float = 60.0,
              on_give_up: Callable[[], None] | None = None,
              wait: Callable[[float], bool] | None = None,
              clock: Callable[[], float] = time.monotonic) -> None:
    """Run ``attempt(attempt_shutdown)`` and restart it whenever it raises or
    returns while ``stop`` is unset.

    Each attempt gets its own shutdown Event: serve() sets its event on the
    way out, so sharing ``stop`` would end the supervisor after the first
    failure. Setting ``stop`` reaches the running attempt through a small
    linker thread.

    An attempt that ran at least ``stable_after_s`` before failing counts as
    recovered: the failure streak and back-off start over. After
    ``max_consecutive_failures`` failures in a row (0 = never), it calls
    ``on_give_up`` (default: exit the process) and returns.
    """
    # A non-finite or too-small cap would turn the back-off into a hot loop
    # (nan/negative) or a hang (inf): a non-finite cap takes the default (30 s),
    # and the cap is never below the first delay.
    if not math.isfinite(backoff_initial_s) or backoff_initial_s <= 0:
        backoff_initial_s = 1.0
    if not math.isfinite(backoff_max_s):
        backoff_max_s = 30.0
    backoff_max_s = max(backoff_max_s, backoff_initial_s)
    stop = stop or threading.Event()
    status = status if status is not None else SupervisorStatus()
    wait = wait or stop.wait
    on_give_up = on_give_up or _exit_process
    while not stop.is_set():
        attempt_shutdown = threading.Event()
        linker = threading.Thread(target=_link_stop, args=(stop, attempt_shutdown),
                                  name="bus-supervisor-link", daemon=True)
        linker.start()
        started = clock()
        status.running = True
        error: BaseException | None = None
        try:
            attempt(attempt_shutdown)
        except BaseException as exc:  # noqa: BLE001 -- the whole point: nothing may end supervision
            error = exc
        finally:
            status.running = False
            attempt_shutdown.set()  # ends the linker
        if stop.is_set():
            return
        if clock() - started >= stable_after_s:
            status.consecutive_failures = 0
        status.consecutive_failures += 1
        status.last_error_class = type(error).__name__ if error is not None else "ReturnedEarly"
        if max_consecutive_failures and status.consecutive_failures >= max_consecutive_failures:
            status.gave_up = True

            def _last_words(error: BaseException | None = error) -> None:
                if error is not None:
                    traceback.print_exception(type(error), error, error.__traceback__, file=sys.stderr)
                log.error("bus consumer failed too many times in a row; giving up",
                          failures=status.consecutive_failures,
                          error_class=status.last_error_class)

            _log_beside(_last_words)
            on_give_up()
            return
        delay = backoff_delay(status.consecutive_failures, backoff_initial_s, backoff_max_s)
        status.last_backoff_s = delay
        status.restarts += 1

        def _restart_words(error: BaseException | None = error, delay: float = delay) -> None:
            if error is not None:
                traceback.print_exception(type(error), error, error.__traceback__, file=sys.stderr)
            # The error class only: an exception text can name the bus host and
            # port (runner.py HEALTH-N2). The traceback went to stderr.
            log.warn("bus consumer died; restarting after back-off",
                     restart=status.restarts, failures_in_a_row=status.consecutive_failures,
                     error_class=status.last_error_class, backoff_s=delay)

        _log_beside(_restart_words)  # nothing watches the supervisor here
        if wait(delay):
            return


def _link_stop(stop: threading.Event, attempt_shutdown: threading.Event) -> None:
    """Forward ``stop`` to one attempt; ends with the attempt."""
    while not attempt_shutdown.is_set():
        if stop.wait(0.25):
            attempt_shutdown.set()
            return


def _env_float(name: str, default: float) -> float:
    """A finite, non-negative float from the env; anything else (unset, empty,
    non-numeric, inf, nan, negative) falls back to ``default``. Never raises:
    this runs on the supervisor thread before supervise() starts, so a raise
    here would bring the R3-1 wedge back."""
    raw = os.getenv(name, "")
    if not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value < 0:
        _log_beside(lambda: log.warn("ignoring invalid setting; using the default",
                                     name=name, default=default))
        return default
    return value


def _env_int(name: str, default: int) -> int:
    """A non-negative integer from the env (``10``; ``10.0`` is accepted too);
    anything else falls back to ``default``. Never raises, like _env_float."""
    raw = os.getenv(name, "")
    if not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value < 0 or value != int(value):
        _log_beside(lambda: log.warn("ignoring invalid setting; using the default",
                                     name=name, default=default))
        return default
    return int(value)


def run_supervised(store: InventoryStore, *, health_port: int | None = None,
                   metrics_provider=None, stop: threading.Event | None = None,
                   status: SupervisorStatus | None = None,
                   gate: TenantGate | None = None,
                   stall_s: float | None = None,
                   on_stall: Callable[[], None] | None = None,
                   **supervise_kwargs) -> None:
    """Entry point for the consumer thread started from app.py's __main__:
    run_forever under ``supervise``.

    Settings (env): INVENTORY_BUS_RESTART_BACKOFF_MAX_S (default 30),
    INVENTORY_BUS_MAX_RESTARTS = failures in a row before the process exits
    (default 10: nine back-offs of 1+2+4+8+16+30+30+30+30 = 151 s; 0 = never
    exit);
    INVENTORY_BUS_STALL_S (default 120, 0 = off) = seconds without progress
    before /health is 503; after twice that the process exits, unless
    INVENTORY_BUS_MAX_RESTARTS is 0. Keyword
    arguments override them and also pass test hooks to run_forever:
    bus_factory, on_health_bound, claim_idle_ms.

    ``gate`` is built once by the caller and shared by every attempt: the list
    in effect survives a consumer restart, and an unusable list refuses the
    start on the main thread instead of failing here.
    """
    status = status if status is not None else SupervisorStatus()
    attempt_kwargs = {k: supervise_kwargs.pop(k) for k in
                      ("bus_factory", "on_health_bound", "claim_idle_ms")
                      if k in supervise_kwargs}
    supervise_kwargs.setdefault(
        "backoff_max_s", _env_float("INVENTORY_BUS_RESTART_BACKOFF_MAX_S", 30.0))
    supervise_kwargs.setdefault(
        "max_consecutive_failures", _env_int("INVENTORY_BUS_MAX_RESTARTS", 10))

    stall = stall_setting() if stall_s is None else stall_s
    progress = Progress()

    def _stalled() -> str | None:
        age = progress.age()
        return f"bus consumer made no progress for {int(age)} s" if stall and age > stall else None

    def _metrics() -> dict:
        extra = dict(metrics_provider() if metrics_provider is not None else {})
        extra["ws6_inventory.bus_consumer_restarts_total"] = status.restarts
        extra["ws6_inventory.bus_consumer_progress_age_s"] = round(progress.age(), 1)
        if gate is not None:
            extra.update(gate.metrics())
        return extra

    def _attempt(attempt_shutdown: threading.Event) -> None:
        kwargs = dict(attempt_kwargs)
        factory = kwargs.pop("bus_factory", None) or Bus
        progress.beat()
        try:
            run_forever(store, health_port=health_port, metrics_provider=_metrics,
                        shutdown=attempt_shutdown, gate=gate, health_check=_stalled,
                        bus_factory=lambda: _WatchedBus(factory(), progress),
                        health_info=lambda: {"bus_consumer_restarts": status.restarts},
                        **kwargs)
        finally:
            progress.disarm()

    finished = threading.Event()
    # MAX_RESTARTS=0 means "never exit": then a hang only shows on /health.
    if stall and supervise_kwargs["max_consecutive_failures"]:
        threading.Thread(target=_watch_progress,
                         args=(progress, 2 * stall, finished, on_stall or _exit_process),
                         name="bus-stall-watch", daemon=True).start()
    try:
        supervise(_attempt, stop=stop, status=status, **supervise_kwargs)
    finally:
        finished.set()
