"""WS-8 Correlation entrypoint.

Consume `alerts` (as a SECOND, independent consumer group alongside WS-3's
`cg-index` -- see contracts/bus-topics.md), track per-entity activity over a
long horizon, and produce `incidents` when a track shows real multi-stage
(>=2 distinct MITRE tactic) evidence. Never imports WS-3 or WS-4 (bus-only
coupling, ADR 004/007) -- see correlator.py for the engine and INTERFACE.md
for the full contract.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))

from shared.bus import Bus  # noqa: E402
from shared.identity_aliases import configure as configure_identity_aliases  # noqa: E402
from shared.runner import serve  # noqa: E402
from correlator import Correlator, DEFAULT_HORIZON_S, DEFAULT_MEMBER_CAP  # noqa: E402


def make_correlator() -> Correlator:
    configure_identity_aliases()  # F2: fail closed on a malformed alias map, same as WS-4
    horizon_s = int(os.getenv("CORRELATION_HORIZON_SECONDS", str(DEFAULT_HORIZON_S)))
    member_cap = int(os.getenv("CORRELATION_MEMBER_CAP", str(DEFAULT_MEMBER_CAP)))
    window_counter = None
    track_state = None
    backend = os.getenv("BUS_BACKEND", "memory").lower()
    # "redis-sentinel" (the HA compose) must be Redis-backed too: it used to
    # fall through to the in-process deque, losing window state on restart and
    # splitting it across replicas.
    if backend in ("redis", "redis-sentinel"):
        from shared.window import RedisWindowCounter, redis_client_for_backend
        # decode_responses=True (inside the helper) is required, not cosmetic:
        # found live (2026-08-18) that without it ZRANGE returns bytes from
        # RedisWindowCounter.members(), which never string-equal the plain-str
        # alert_ids correlator.py's side table is keyed by -- every track
        # silently lost all its members, so nothing promoted on real Redis.
        client = redis_client_for_backend(backend)
        # ws8's OWN Redis zset namespace -- NOT the ws4:win default (latent
        # collision); INTERFACE.md documents the key prefix as ws8:corr.
        window_counter = RedisWindowCounter(client, namespace="ws8:corr")
        # Per-track tactics/scores/members + incident claims live in the SAME
        # store (restart-survivable, shared across replicas); memory otherwise.
        from track_state import RedisTrackState
        track_state = RedisTrackState(client, ttl_s=horizon_s + 1)
    correlator = Correlator(window_counter, horizon_s=horizon_s, member_cap=member_cap,
                            track_state=track_state)
    # one line at startup: which window counter is live was invisible (found in the live HA proof)
    from shared.log import get_logger
    get_logger("ws8-correlation").info("window counter selected", backend=backend,
                                       counter=type(correlator.window_counter).__name__,
                                       track_state=type(correlator.state).__name__)
    return correlator


def make_handler(bus, correlator: Correlator):
    trace = os.getenv("WS8_TRACE_ALERTS") == "1"  # live proofs: which replica handled which alert
    if trace:
        import socket
        from shared.log import get_logger
        log = get_logger("ws8-correlation")
    # Called before a member leaves its track; a failed produce raises, so the alert stays
    # unacknowledged and the member stays where it is (correlator.py, `record_leaving`).
    correlator.on_leave = lambda record: bus.produce("incident.members", key=record["incident_id"], payload=record)

    def handle_alert(payload: dict) -> None:
        if trace:
            log.info("handled alert", alert_id=payload.get("alert_id"), replica=socket.gethostname())
        for incident in correlator.ingest_alert(payload):
            publish(incident)

    def publish(incident: dict) -> None:
        # Every alert sends its incident at once, whatever other replicas do: steady alerts must not
        # hold it back. Only a repeat may be left to another replica (`superseded` says why).
        while True:
            bus.produce("incidents", key=incident["incident_id"], payload=incident)
            # WP-2-C / ADR-009: emit the incident's relationship graph on its
            # own topic so consumers (WS-9, WS-3) can actually see it. The
            # graph is computed and cached inside the correlator; this is the
            # production wiring that makes it reachable (independent-review
            # finding: the feature existed but was never produced on the bus).
            graph = correlator.incident_graph(incident["incident_id"])
            if graph is not None:
                bus.produce("incident.graph",
                            key=incident["incident_id"], payload=graph)
            if not correlator.superseded(incident["incident_id"]):
                return
            again = correlator.rebuild(incident["incident_id"])
            if again is None or correlator.superseded(incident["incident_id"]):
                return
            incident = again
    return handle_alert


if __name__ == "__main__":
    from shared.prodcheck import prod_or_die  # noqa: E402
    prod_or_die("ws8-correlation", rbac=False)  # WP-3.2: prod needs the Redis bus password
    correlator = make_correlator()
    bus = Bus()
    handlers = {"alerts": ("cg-correlate", make_handler(bus, correlator))}
    serve(handlers, health_port=int(os.getenv("PORT", "8008")),
          service_name="ws8-correlation", metrics_provider=correlator.metrics)
