"""WS-1 Collectors entrypoint.

Wires the syslog / SNMP / NetFlow collectors to the message bus (Contract B):
raw payloads -> ``raw.events`` (partition key = source IP), asset observations
-> ``assets.updates`` (partition key = mac, falling back to ip).

Runs offline against the bundled mocks when no real transport is configured.
"""
from __future__ import annotations

import os
import sys
import math
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(SERVICES))  # for `shared`

from shared.bus import Bus  # noqa: E402
from collectors.syslog_collector import SyslogCollector  # noqa: E402
from collectors.snmp_collector import SnmpCollector  # noqa: E402
from collectors.netflow_collector import NetflowCollector  # noqa: E402
from collectors.syslog_udp_server import udp_rcvbuf_errors  # noqa: E402  # gap-hunt #71: needed at module scope by _syslog_metrics (was import-only-inside-main)
from collectors.http_json_collector import (  # noqa: E402  # WP-1.1: HTTP/JSON ingest
    HttpJsonCollector,
    load_sender_tokens,
    DEFAULT_HOST as INGEST_DEFAULT_HOST,
    DEFAULT_PORT as INGEST_DEFAULT_PORT,
    DEFAULT_MAX_BODY_BYTES as INGEST_DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_EVENTS_PER_SEC as INGEST_DEFAULT_MAX_EVENTS_PER_SEC,
)
from collectors.syslog_tcp_server import (  # noqa: E402  # WP-1.2: TCP syslog
    SyslogTCPServer, FRAMING_NEWLINE, FRAMING_OCTET, DEFAULT_HOST as TCP_DEFAULT_HOST,
    DEFAULT_PORT as TCP_DEFAULT_PORT,
    DEFAULT_MAX_FRAME_BYTES as TCP_DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_MAX_CONNECTIONS as TCP_DEFAULT_MAX_CONNECTIONS,
    DEFAULT_IDLE_TIMEOUT_S as TCP_DEFAULT_IDLE_TIMEOUT_S,
)
from collectors.extra_listeners import (  # noqa: E402  # per-port declared source_type
    ENV_VAR as EXTRA_LISTENERS_ENV, build_listener as build_extra_listener, parse_extra_listeners,
)
from collectors.tls_identity import build_server_context, crl_next_update  # noqa: E402  # ADR-012 S2-M

#: ADR-012 S2-M defaults: the client-certificate HTTPS ingest port and the IANA syslog-over-TLS port (RFC 5425).
MTLS_DEFAULT_PORT = 8555
SYSLOG_TLS_DEFAULT_PORT = 6514
#: Setting any of these turns the listener on (and a missing companion setting then stops ws1 with status 2).
MTLS_ENV = ("INGEST_MTLS_CERT_FILE", "INGEST_MTLS_KEY_FILE", "INGEST_MTLS_CLIENT_CA_FILE")
SYSLOG_TLS_ENV = ("SYSLOG_TLS_CERT_FILE", "SYSLOG_TLS_KEY_FILE", "SYSLOG_TLS_CLIENT_CA_FILE")
# Any of these set means the operator wants the listener: a missing certificate setting then stops ws1 (status 2)
# instead of leaving the listener silently off.
MTLS_SWITCH_ENV = MTLS_ENV + ("INGEST_MTLS_CRL_FILE", "INGEST_MTLS_HOST", "INGEST_MTLS_PORT",
                              "INGEST_MTLS_MAX_CONN_PER_PEER")
SYSLOG_TLS_SWITCH_ENV = SYSLOG_TLS_ENV + ("SYSLOG_TLS_CRL_FILE", "SYSLOG_TLS_HOST", "SYSLOG_TLS_PORT",
                                          "SYSLOG_TLS_MAX_CONN_PER_PEER")
#: Open connections one address may hold on the client-certificate HTTP listener (INGEST_MTLS_MAX_CONN_PER_PEER).
#: Off (0) by default: behind NAT or a Docker Desktop gateway every sender shares one address, and a cap there would
#: let one host lock all of them out. Set it where ws1 sees the senders' own addresses.
MTLS_DEFAULT_MAX_CONN_PER_PEER = 0

MOCKS = HERE / "mocks"


def _int_env(name: str, default: int, log, *, crash_on_bad: bool = False) -> int:
    """Read an int env var.

    When ``crash_on_bad`` is True (intended for bind ports where a typo is a
    real deployment misconfiguration), a non-integer value raises
    ``ValueError`` instead of being silently defaulted. Tuning knobs
    (workers, queue size, buffer sizes, silence watchdog) keep the
    degrade-not-crash behaviour so a typo doesn't take the whole daemon
    down.
    """
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        if crash_on_bad:
            raise
        log.warn("malformed env var, using default", name=name, value=raw, default=default)
        return default
    return value


def _float_env(name: str, default: float, log) -> float:
    """Read a float env var.

    Like :func:`_int_env`, a malformed or non-finite value (NaN, +inf, -inf)
    degrades to ``default`` (logged) instead of crashing startup. These are
    tuning knobs (max events/sec, silence watchdog), so a typo or
    non-finite value must not take the whole daemon down.
    """
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        log.warn("malformed env var, using default", name=name, value=raw, default=default)
        return default
    if math.isnan(value) or math.isinf(value):
        log.warn("env var is not a finite number, using default",
                 name=name, value=raw, default=default)
        return default
    return value


def build_collectors():
    syslog = SyslogCollector()
    snmp = SnmpCollector(devices_file=str(MOCKS / "sample_snmp.json"))
    netflow = NetflowCollector(flows_file=str(MOCKS / "sample_netflow.json"))
    return syslog, snmp, netflow


def run_once(bus) -> dict:
    """One collection cycle over the mock sources. Returns counts (for tests)."""
    syslog, snmp, netflow = build_collectors()
    raw_count = 0
    asset_count = 0

    # syslog: streaming source
    for line in (MOCKS / "sample_syslog.txt").read_text(encoding="utf-8").splitlines():
        payload = syslog.handle_line(line)
        if payload:
            bus.produce("raw.events", key=payload["meta"]["ip"], payload=payload)
            raw_count += 1

    # snmp + netflow: polling sources
    for collector in (snmp, netflow):
        for payload in collector.poll():
            bus.produce("raw.events", key=payload["meta"]["ip"], payload=payload)
            raw_count += 1

    # drain asset observations
    for collector in (syslog, snmp, netflow):
        for obs in collector.asset_observations():
            key = obs.get("mac") or obs.get("ip") or "unknown"
            bus.produce("assets.updates", key=key, payload=obs)
            asset_count += 1

    return {"raw.events": raw_count, "assets.updates": asset_count}


# Gap-hunt (2026-08-26) #70: WS-1's daemon /health used to be a hardcoded 200
# forever -- main() called serve({}, ...) with an EMPTY handler map, so zero
# _topic_worker threads ever started and the runner's HealthState (only ever
# flipped by those workers) stayed permanently "ok", even with the bus
# unreachable and the UDP ingest daemon dead. By registering a REAL liveness
# worker here we give the runner at least one worker thread to drive /health:
#   * bus unreachable -> the worker's consume() raises -> /health reports 503;
#   * UDP daemon down -> the handler raises on every heartbeat -> the message
#     is never acked, piling it into the PEL and counting "failed" on /metrics.
#     A handler exception never reached /health, so serve() also gets
#     listener_health_check(): /health answers 503 with the reason while a
#     required listener is down (review M2b of PR #245, follow-up).
# WS-1 is a producer (it has no bus-consumer contract), so this is a private
# self-check topic fed by _start_syslog_liveness_producer() below.
_HEALTH_TOPIC = "ws1.liveness"
_HEALTH_GROUP = "ws1-health"


class FailedListener:
    """Stand-in for a listener ws1 was configured to run but could not construct (review SF1 of PR #271).

    ``None`` means "not configured"; this object means "configured but failed", so the health check reports it.
    It holds no reason text from the exception: the check's reason is a fixed string. ``label`` names an extra
    listener (``5516/udp``) from the operator's own configuration, or ``SYSLOG_EXTRA_LISTENERS`` when the spec itself
    was refused."""

    def __init__(self, label: str = ""):
        self.label = label

    def is_running(self) -> bool:
        return False

    def metrics(self) -> dict:
        return {}

    def stop(self) -> None:
        pass


def _listener_label(listener) -> str:
    label = getattr(listener, "label", "")
    if label:
        return label
    port = getattr(listener, "port", None)
    proto = "tcp" if hasattr(listener, "framing") else "udp"
    return f"{port}/{proto}" if port is not None else "?"


def listener_health_check(udp, http=None, tcp=None, extras=(), cert_listeners=()):
    """Zero-arg check for ``serve(health_check=...)``: the reason a required ingest listener is down, else None.

    UDP is always required; HTTP and TCP only when present. ``None`` = not configured or refused at construction on
    purpose (for example no ingest token, logged at start); a ``FailedListener`` or a stopped listener is down.
    ``extras`` are the ``SYSLOG_EXTRA_LISTENERS`` listeners: each one configured is required. So is each
    client-certificate listener in ``cert_listeners`` (ADR-012 S2-M: ``(label, listener)`` pairs)."""

    def check():
        if udp is None or not udp.is_running():
            return "syslog UDP ingest daemon is not running"
        if http is not None and not http.is_running():
            return "HTTP/JSON ingest daemon is not running"
        if tcp is not None and not tcp.is_running():
            return "syslog TCP ingest daemon is not running"
        for extra in extras:
            if not extra.is_running():
                return f"extra syslog listener {_listener_label(extra)} is not running"
        for label, listener in cert_listeners:
            if not listener.is_running():
                return f"{label} ingest listener is not running"
        return None

    return check


def build_health_handlers(udp, http=None, tcp=None, extras=(), cert_listeners=()):
    """Runner handler map for the ws1 daemon (see _HEALTH_TOPIC docstring)."""
    check = listener_health_check(udp, http, tcp, extras, cert_listeners)

    def handler(payload):
        # A real worker that must both reach the bus AND prove the ingest
        # daemons -- WS-1's actual reason to exist -- are still running.
        problem = check()
        if problem:
            raise RuntimeError(problem)

    return {_HEALTH_TOPIC: (_HEALTH_GROUP, handler)}


def _start_syslog_liveness_producer(bus, log, shutdown, *, interval_s: float = 5.0):
    """Feed build_health_handlers()'s worker so the UDP-alive check actually
    runs (the handler only fires when a heartbeat arrives on its topic). Same
    shape as the other watchdog threads; publishes an empty JSON probe so the
    liveness worker re-checks UDP aliveness every interval."""
    import threading  # local: mirrors this module's other lazy imports

    def _loop():
        while not shutdown.is_set():
            try:
                bus.produce(_HEALTH_TOPIC, key="ws1", payload={"probe": 1})
            except Exception as exc:
                if log is not None:
                    log.warn("liveness heartbeat failed", error=str(exc))
            shutdown.wait(interval_s)

    t = threading.Thread(target=_loop, name="syslog-liveness-producer", daemon=True)
    t.start()
    return t


def _per_source_metrics_enabled(log) -> bool:
    """SYSLOG_METRICS_PER_SOURCE: on only for 1/true/yes/on. /metrics asks for no login, so the senders' addresses
    are not on it unless the operator says so; an unrecognised value stays off and is reported."""
    v = os.getenv("SYSLOG_METRICS_PER_SOURCE", "").strip().lower()
    if v in ("1", "true", "yes", "on"):
        log.warn("SYSLOG_METRICS_PER_SOURCE is on: /metrics shows the senders' addresses without login")
        return True
    if v not in ("", "0", "false", "no", "off"):
        log.warn("unrecognised SYSLOG_METRICS_PER_SOURCE value; sender addresses stay off /metrics", value=v)
    return False


def _syslog_metrics(udp, http=None, tcp=None, extras=(), cert_listeners=(), per_source=False) -> dict:
    """WS-1's ingest-edge metrics, FLAT (gap-hunt #71/#76).

    /metrics/prom (shared.runner.render_prometheus) only renders top-level
    NUMERIC leaves of the extra dict -- a nested ``{"syslog_udp": {...}}``
    wrapper made every ingest-edge gauge invisible to Prometheus scraping while
    the scrape looked structurally valid and simply empty. Return the counters
    at the top level so events_produced/dropped/shed/spooled/lost/queue_full
    and the new events_empty/recv_oserror_total all render as real gauges.
    ``per_source`` adds the breakdown by sender address, a (JSON-only) dict leaf.
    """
    m: dict = {}
    if udp is not None:
        m.update({
            "events_produced": udp.events_produced,
            "events_dropped": udp.events_dropped,
            "events_shed": udp.events_shed,
            "events_spooled": udp.events_spooled,
            "events_lost": udp.events_lost,
            "events_queue_full": udp.events_queue_full,
            "events_empty": udp.events_empty,          # gap-hunt #81 (distinct from dropped)
            "recv_oserror_total": udp.recv_oserror_total,  # gap-hunt #79
            # One loud sender shows here without its address (/metrics asks for no login).
            **udp.sender_load_metrics(),
        })
        if per_source:
            # FENGARDE E6: {ip: {produced, dropped, shed, empty, spooled, throttled}}, a capped (LRU-evicted) map;
            # the aggregates above stay authoritative.
            m["per_source"] = udp.per_source_metrics()
        # P0-4: the kernel-level drop counter (RcvbufErrors) -- the loss class
        # that reads as a healthy events_shed=0/events_dropped=0 at the app
        # layer alone (live-proven). None off-Linux / procfs unavailable;
        # omitted rather than reported as a misleading 0.
        kernel_rcvbuf_errors = udp_rcvbuf_errors()
        if kernel_rcvbuf_errors is not None:
            m["udp_rcvbuf_errors_cumulative"] = kernel_rcvbuf_errors
        # Ingestion-edge-redundancy design doc (fengarde-sec) step 2: the
        # "healthy but nothing is arriving" signal /health never had.
        m["seconds_since_last_event"] = round(udp.seconds_since_last_event(), 1)
        spool = getattr(udp, "_spool", None)
        if spool is not None:   # gap-hunt R4-74: torn/corrupt spool lines were counted but never exported
            m["spool_corrupt_lines_skipped"] = getattr(spool, "corrupt_lines_skipped", 0)
    if http is not None:
        m.update(http.metrics())
    if tcp is not None:
        m.update(tcp.metrics())
    for _label, listener in cert_listeners:  # ADR-012 S2-M: own metric prefixes (mtls_http_*, tls_syslog_*)
        m.update(listener.metrics())
    if extras:
        # SYSLOG_EXTRA_LISTENERS: how many are configured / up, and the events produced per declared type (flat
        # numeric leaves, so /metrics/prom renders them). The events themselves are already in events_produced
        # (one shared dispatcher).
        m["syslog_extra_listeners"] = len(extras)
        m["syslog_extra_listeners_running"] = sum(1 for e in extras if e.is_running())
        dispatcher = next((e.dispatcher for e in extras if getattr(e, "dispatcher", None) is not None), None)
        if dispatcher is None and udp is not None:
            dispatcher = udp.dispatcher
        if dispatcher is not None:
            for source_type, n in sorted(dispatcher.declared_metrics().items()):
                m[f"syslog_declared_events_produced_{source_type}"] = n
    return m


def start_extra_listeners(bus, log, *, udp=None, tcp=None, spec=None, reserved=(),
                          udp_kwargs=None, tcp_kwargs=None, max_events_per_sec: float = 0) -> list:
    """Bind and start every ``SYSLOG_EXTRA_LISTENERS`` listener; returns them (a FailedListener for each one down).

    They share the main UDP listener's dispatcher (else the TCP one's; else one dispatcher of their own), so the
    rate limits, the spool and the counters stay one pipeline. A refused spec gives ONE FailedListener labelled with
    the env var name; a bind failure gives a FailedListener for that port. Either way /health answers 503 while it
    lasts: a device whose port is silently missing would lose its logs without any signal."""
    spec = os.getenv(EXTRA_LISTENERS_ENV) if spec is None else spec
    try:
        specs = parse_extra_listeners(spec, reserved=reserved)
    except ValueError as exc:
        log.error("extra syslog listeners not started: bad " + EXTRA_LISTENERS_ENV, error=str(exc))
        return [FailedListener(EXTRA_LISTENERS_ENV)]
    if not specs:
        return []
    from collectors.syslog_dispatch import SyslogDispatcher  # noqa: E402
    if udp is not None:
        dispatcher = udp.dispatcher
    elif getattr(tcp, "dispatcher", None) is not None:
        dispatcher = tcp.dispatcher
    else:
        dispatcher = SyslogDispatcher(bus, max_events_per_sec=max_events_per_sec, logger=log)
    out: list = []
    for s in specs:
        try:
            listener = build_extra_listener(bus, s, dispatcher=dispatcher, udp_kwargs=udp_kwargs,
                                            tcp_kwargs=tcp_kwargs, logger=log)
            listener.start()
        except (ValueError, OSError) as exc:
            log.error("extra syslog listener not started", listener=s.label, source_type=s.source_type,
                      error=str(exc))
            out.append(FailedListener(s.label))
            continue
        log.info("extra syslog listener up", listener=s.label, source_type=s.source_type)
        out.append(listener)
    return out


class ClientCertStartError(Exception):
    """A client-certificate listener the operator configured did not start (ws1 exits with status 2)."""


def _crl_due(crl_file) -> str:
    """The CRL file's earliest nextUpdate as UTC ISO time for the start log ('' without a CRL): past it, OpenSSL
    refuses every sender until a fresh CRL is in place and ws1 restarted."""
    when = crl_next_update(crl_file) if crl_file else None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when)) if when else ""


def start_client_cert_listeners(bus, log, *, spool=None, max_events_per_sec: float = 0) -> list:
    """ADR-012 S2-M: start the optional client-certificate listeners; returns ``[(label, listener), ...]``.

    * ``mtls-http``: HTTPS ingest (``POST /v1/ingest``) that requires a client certificate chained to
      ``INGEST_MTLS_CLIENT_CA_FILE``; the certificate's CN is the sender (method ``mtls``). Server certificate and key
      in ``INGEST_MTLS_CERT_FILE`` / ``INGEST_MTLS_KEY_FILE``, optional ``INGEST_MTLS_CRL_FILE``, bind
      ``INGEST_MTLS_HOST`` (127.0.0.1) : ``INGEST_MTLS_PORT`` (8555). Body, rate and concurrency limits are the
      ``INGEST_HTTP_*`` ones, plus ``INGEST_MTLS_MAX_CONN_PER_PEER`` open connections per address (default 0 = no
      cap; see ``MTLS_DEFAULT_MAX_CONN_PER_PEER``). No spool and no bearer tokens on this port.
    * ``syslog-tls``: RFC 5425 syslog over TLS with octet-counting framing, same certificate rules with the
      ``SYSLOG_TLS_*`` settings, bind ``SYSLOG_TLS_HOST`` (127.0.0.1) : ``SYSLOG_TLS_PORT`` (6514), method
      ``syslog_tls``. Frame, connection and idle limits are the ``SYSLOG_TCP_*`` ones. It has a dispatcher, rate budget
      and event counters (``tls_events_*``) of its OWN: unauthenticated UDP or TCP traffic must not be able to spend
      the budget of verified senders. It writes to ``spool`` (the UDP listener's) when one is given and runs a drain
      loop of its own on it, next to the UDP one (``BoundedSpool.drain_into`` serialises them).

    A listener is on when any of its settings (``MTLS_SWITCH_ENV``, ``SYSLOG_TLS_SWITCH_ENV``) is set. Both need
    ``FENGARDE_SENDER_AUTH_KEY`` (to sign ``meta.sender_auth``). Any failure (a missing companion setting, an
    unreadable or non-PEM file, a CA file with no CA, a CRL file with no CRL, a certificate in it, a CRL past its
    nextUpdate, a CA without a CRL, no usable key, a bind failure) raises ``ClientCertStartError`` after stopping what
    this call already started: the operator asked for authenticated ingest, so ws1 must not run without it."""
    env = os.environ
    started: list = []

    def fail(what: str, exc: Exception):
        for _label, listener in started:
            listener.stop()
        log.error(f"{what} not started", error=str(exc))
        raise ClientCertStartError(what) from None

    if any(env.get(k) for k in MTLS_SWITCH_ENV):
        try:
            ctx = build_server_context(env.get("INGEST_MTLS_CERT_FILE"), env.get("INGEST_MTLS_KEY_FILE"),
                                       env.get("INGEST_MTLS_CLIENT_CA_FILE"), env.get("INGEST_MTLS_CRL_FILE"),
                                       what="client-certificate HTTP ingest (INGEST_MTLS_*)", warn=log.warn)
            listener = HttpJsonCollector(
                bus, ingest_token=None, tls_context=ctx, metrics_prefix="mtls_http_",
                host=env.get("INGEST_MTLS_HOST", INGEST_DEFAULT_HOST),
                port=_int_env("INGEST_MTLS_PORT", MTLS_DEFAULT_PORT, log, crash_on_bad=True),
                max_body_bytes=_int_env("INGEST_HTTP_MAX_BODY_BYTES", INGEST_DEFAULT_MAX_BODY_BYTES, log),
                max_events_per_sec=_float_env("INGEST_HTTP_MAX_EVENTS_PER_SEC",
                                              INGEST_DEFAULT_MAX_EVENTS_PER_SEC, log),
                max_concurrent=_int_env("INGEST_HTTP_MAX_CONCURRENT", 16, log),
                max_events_per_sec_per_source=_float_env("INGEST_HTTP_MAX_EVENTS_PER_SEC_PER_SOURCE", 0, log),
                max_connections_per_peer=_int_env("INGEST_MTLS_MAX_CONN_PER_PEER", MTLS_DEFAULT_MAX_CONN_PER_PEER,
                                                  log),
                extra_source_types=[s for s in env.get("INGEST_HTTP_EXTRA_SOURCE_TYPES", "").split(",")],
                logger=log)
            listener.start()
        except (ValueError, OSError) as exc:
            fail("client-certificate HTTP ingest", exc)
        started.append(("mtls-http", listener))
        log.info("client-certificate HTTP ingest listening", host=listener.host, port=listener.port,
                 crl=bool(env.get("INGEST_MTLS_CRL_FILE")), crl_next_update=_crl_due(env.get("INGEST_MTLS_CRL_FILE")))
    if any(env.get(k) for k in SYSLOG_TLS_SWITCH_ENV):
        try:
            tls_max_conns = _int_env("SYSLOG_TCP_MAX_CONNECTIONS", TCP_DEFAULT_MAX_CONNECTIONS, log)
            ctx = build_server_context(env.get("SYSLOG_TLS_CERT_FILE"), env.get("SYSLOG_TLS_KEY_FILE"),
                                       env.get("SYSLOG_TLS_CLIENT_CA_FILE"), env.get("SYSLOG_TLS_CRL_FILE"),
                                       what="syslog over TLS (SYSLOG_TLS_*)", warn=log.warn)
            tls_listener = SyslogTCPServer(
                bus, tls_context=ctx, metrics_prefix="tls_", framing=FRAMING_OCTET,
                host=env.get("SYSLOG_TLS_HOST", TCP_DEFAULT_HOST),
                port=_int_env("SYSLOG_TLS_PORT", SYSLOG_TLS_DEFAULT_PORT, log, crash_on_bad=True),
                max_frame_bytes=_int_env("SYSLOG_TCP_MAX_FRAME_BYTES", TCP_DEFAULT_MAX_FRAME_BYTES, log),
                max_events_per_sec=max_events_per_sec,
                max_connections=tls_max_conns,
                idle_timeout_s=_float_env("SYSLOG_TCP_IDLE_TIMEOUT_S", TCP_DEFAULT_IDLE_TIMEOUT_S, log),
                # its own per-address cap, defaulting to the connection cap (= no per-address limit): behind NAT or
                # a Docker Desktop gateway every sender shares one address (review of #322)
                max_connections_per_peer=_int_env("SYSLOG_TLS_MAX_CONN_PER_PEER", tls_max_conns, log),
                spool=spool, logger=log)
            tls_listener.start()
        except (ValueError, OSError) as exc:
            fail("syslog over TLS", exc)
        started.append(("syslog-tls", tls_listener))
        log.info("syslog over TLS listening", host=tls_listener.host, port=tls_listener.port,
                 crl=bool(env.get("SYSLOG_TLS_CRL_FILE")), crl_next_update=_crl_due(env.get("SYSLOG_TLS_CRL_FILE")))
    return started


def _seed_mock_enabled(log=None) -> bool:
    """WS1_SEED_MOCK: off only for 0/false/no/off; unset, blank or truthy keeps the demo seed. Any other value
    (e.g. 'n', 'f', 'disable') also keeps it on -- the safe default for the demo -- but warns, since the operator
    plainly meant something else."""
    v = os.getenv("WS1_SEED_MOCK", "1").strip().lower()
    if v in ("0", "false", "no", "off"):
        return False
    if log is not None and v not in ("", "1", "true", "yes", "on"):
        log.warn("unrecognised WS1_SEED_MOCK value; keeping the mock seed ON (use 0/false/no/off to disable)", value=v)
    return True


def _seed_mock(bus, log) -> None:
    """Seed the bundled mock events once, if switched on. A bus that refuses the write must not end the daemon: the
    seed is demo data, and the listeners behind it are not open yet. After a full restart of the HA profile Redis can
    be read-only for seconds; ws1 then exited here again and again, and Docker's growing restart delay kept syslog
    closed for longer than Redis was (docs/reports/ha-recovery-2026-12-24.md)."""
    if not _seed_mock_enabled(log):
        log.info("mock seed disabled", env="WS1_SEED_MOCK")
        return
    try:
        counts = run_once(bus)
    except Exception as exc:  # noqa: BLE001 -- whatever the bus client raises
        log.error("mock seed failed, starting without it", error=str(exc))
        return
    log.info("seeded", raw_events=counts["raw.events"], asset_updates=counts["assets.updates"])


def _ingest_dev_switch() -> bool:
    """FENGARDE_INGEST_DEV_LOOPBACK: the HTTP ingest takes events without a token from this machine. Any non-empty
    value is ON, "0" and "false" included. The prod gate and the listener both ask here, so they cannot disagree."""
    return bool(os.getenv("FENGARDE_INGEST_DEV_LOOPBACK"))


def _prod_problems() -> tuple:
    """ws1's own entry for the prod gate's list; prod_or_die reads it under FENGARDE_PROFILE=prod only. A token next
    to the switch does not help: the day the token goes missing, the switch would open the ingest."""
    if not _ingest_dev_switch():
        return ()
    return ("FENGARDE_INGEST_DEV_LOOPBACK is set (developer switch: HTTP ingest without a token). Remove it (any "
            "value counts, 0 too) and set FENGARDE_INGEST_TOKEN or FENGARDE_INGEST_SENDER_TOKENS_FILE instead",)


def main() -> None:
    from shared.prodcheck import prod_or_die  # noqa: E402
    # WP-3.2: prod needs the Redis bus password, and refuses the HTTP ingest's developer switch
    prod_or_die("ws1-collectors", rbac=False, extra=_prod_problems())
    # Daemon: seed raw.events once from the bundled mock sources (offline-friendly),
    # then start the REAL live ingestion path — a UDP syslog listener — and stay up
    # behind the runner's /health endpoint until SIGTERM. WS-1 is a producer, not a
    # bus consumer, so the runner gets a self-check health worker (gap-hunt #70)
    # instead of the old empty handler map that left /health a hardcoded 200; the
    # runner owns the signal handling + graceful shutdown loop.
    import threading  # noqa: E402

    from shared.runner import serve  # noqa: E402
    from shared.log import get_logger  # noqa: E402
    from collectors.syslog_udp_server import (  # noqa: E402
        SyslogUDPServer, DEFAULT_HOST, DEFAULT_PORT, DEFAULT_MAX_EVENTS_PER_SEC,
        DEFAULT_WORKERS, DEFAULT_QUEUE_MAXSIZE, DEFAULT_SO_RCVBUF)
    from collectors.spool import BoundedSpool, DEFAULT_MAX_BYTES as SPOOL_DEFAULT_MAX_BYTES  # noqa: E402

    log = get_logger("ws1-collectors")

    bus = Bus()
    # WS1_SEED_MOCK=0 skips the bundled mock events/assets (a real install must not get a fake cisco_asa deny per restart).
    # Default on: the demo, the e2e tests and the quick-start rely on the seed.
    _seed_mock(bus, log)

    # Live syslog ingestion (env-configurable; 5514 avoids privileged 514).
    syslog_host = os.getenv("SYSLOG_UDP_HOST", DEFAULT_HOST)
    # R2-#9: crash-on-bad like the health PORT -- this is a BIND port, so a
    # typo'd or non-numeric SYSLOG_UDP_PORT must fail loudly rather than
    # silently listening on the default (a silently-wrong listener is worse
    # than a crashed daemon). The tuning knobs below still degrade by design.
    syslog_port = _int_env("SYSLOG_UDP_PORT", DEFAULT_PORT, log, crash_on_bad=True)
    max_events_per_sec = _float_env("SYSLOG_MAX_EVENTS_PER_SEC",
                                    DEFAULT_MAX_EVENTS_PER_SEC, log)
    # B2 zero-loss-under-flood opt-in (see collectors/spool.py): unset by
    # default (plain shed-and-count, no disk I/O). Set SYSLOG_SPOOL_PATH to
    # enable a bounded on-disk replay buffer for shed/dropped events.
    spool_path = os.getenv("SYSLOG_SPOOL_PATH")
    spool = None
    if spool_path:
        spool_max_bytes = _int_env("SYSLOG_SPOOL_MAX_BYTES", SPOOL_DEFAULT_MAX_BYTES, log)
        spool = BoundedSpool(spool_path, max_bytes=spool_max_bytes, logger=log)
        log.info("syslog zero-loss spool enabled", path=spool_path, max_bytes=spool_max_bytes)
    # P0-4 (2026-07-21 audit): recv/dispatch decoupling knobs -- see
    # syslog_udp_server.py's module docstring for the live-proven kernel-drop
    # issue these exist to fix.
    udp_workers = _int_env("SYSLOG_UDP_WORKERS", DEFAULT_WORKERS, log)
    udp_queue_maxsize = _int_env("SYSLOG_UDP_QUEUE_MAXSIZE", DEFAULT_QUEUE_MAXSIZE, log)
    udp_so_rcvbuf = _int_env("SYSLOG_UDP_SO_RCVBUF", DEFAULT_SO_RCVBUF, log)

    udp = None
    try:
        udp = SyslogUDPServer(bus, host=syslog_host, port=syslog_port,
                              max_events_per_sec=max_events_per_sec,
                              spool=spool, logger=log,
                              workers=udp_workers, queue_maxsize=udp_queue_maxsize,
                              so_rcvbuf=udp_so_rcvbuf)
        udp.start()
    except OSError as exc:
        # e.g. port in use, or 514 without elevation. Stay up so /health can answer 503 with the reason.
        log.error("syslog UDP bind failed", host=syslog_host, port=syslog_port,
                  error=str(exc))

    # WP-1.1: HTTP/JSON ingest (POST /v1/ingest). Auth REQUIRED -- without
    # FENGARDE_INGEST_TOKEN the listener refuses to start, unless the explicit
    # loopback-only dev switch (FENGARDE_INGEST_DEV_LOOPBACK) is set, which
    # the prod gate at the top of main() refuses. A refused
    # start (missing token, unreadable spool path, bind failure) is logged and
    # the daemon stays up. Only the deliberate refusal (no token, no dev
    # loopback) leaves http=None ("not configured"); a requested listener that
    # fails to construct becomes a FailedListener, so /health answers 503
    # (review N3 of PR #271); a failed start() keeps its own stopped object.
    http: "HttpJsonCollector | FailedListener | None" = None
    try:
        ingest_spool = None
        ingest_spool_path = os.getenv("INGEST_HTTP_SPOOL_PATH")
        if ingest_spool_path:
            ingest_spool = BoundedSpool(
                ingest_spool_path,
                max_bytes=_int_env("INGEST_HTTP_SPOOL_MAX_BYTES",
                                   SPOOL_DEFAULT_MAX_BYTES, log),
                logger=log)
            log.info("http ingest zero-loss spool enabled",
                     path=ingest_spool_path)
        # ADR-012 S2: optional per-sender tokens (one '<sender_id> <token>' per line). A request presenting one is
        # authenticated AS that sender (meta.sender_auth). With this file set, a listener that does not start (bad
        # or missing file, no usable FENGARDE_SENDER_AUTH_KEY to sign meta.sender_auth, bind failure) makes ws1 EXIT
        # with status 2 (see the except branch below). Errors never quote a token, an id or the key (review M1).
        sender_tokens = None
        sender_tokens_path = os.getenv("FENGARDE_INGEST_SENDER_TOKENS_FILE")
        if sender_tokens_path:
            sender_tokens = load_sender_tokens(sender_tokens_path, os.getenv("FENGARDE_INGEST_TOKEN"))
        http = HttpJsonCollector(
            bus,
            ingest_token=os.getenv("FENGARDE_INGEST_TOKEN"),
            sender_tokens=sender_tokens,
            dev_loopback=_ingest_dev_switch(),
            host=os.getenv("INGEST_HTTP_HOST", INGEST_DEFAULT_HOST),
            port=_int_env("INGEST_HTTP_PORT", INGEST_DEFAULT_PORT, log,
                          crash_on_bad=True),
            max_body_bytes=_int_env("INGEST_HTTP_MAX_BODY_BYTES",
                                    INGEST_DEFAULT_MAX_BODY_BYTES, log),
            max_events_per_sec=_float_env(
                "INGEST_HTTP_MAX_EVENTS_PER_SEC",
                INGEST_DEFAULT_MAX_EVENTS_PER_SEC, log),
            spool=ingest_spool,
            max_concurrent=_int_env("INGEST_HTTP_MAX_CONCURRENT", 16, log),
            max_events_per_sec_per_source=_float_env("INGEST_HTTP_MAX_EVENTS_PER_SEC_PER_SOURCE", 0, log),
            extra_source_types=[s for s in os.getenv("INGEST_HTTP_EXTRA_SOURCE_TYPES", "").split(",")],
            trusted_proxies=os.getenv("INGEST_HTTP_TRUSTED_PROXIES", ""),
            logger=log)
        http.start()
        if sender_tokens:
            log.info("http ingest per-sender tokens loaded", senders=len(sender_tokens))
    except (ValueError, OSError) as exc:
        log.error("HTTP/JSON ingest not started", error=str(exc))
        if os.getenv("FENGARDE_INGEST_SENDER_TOKENS_FILE"):
            # Review M2b (PR #245): the operator asked for authenticated per-sender ingest, so fail the process
            # (the orchestrator sees the exit) instead of relying on /health.
            log.error("exiting: FENGARDE_INGEST_SENDER_TOKENS_FILE is set but HTTP/JSON ingest did not start",
                      exit_code=2)
            if udp is not None:
                udp.stop()
            raise SystemExit(2) from None
        if http is None and (os.getenv("FENGARDE_INGEST_TOKEN") or _ingest_dev_switch()):
            http = FailedListener()  # requested but not constructed (spool path, proxies, loopback rule, ...)

    # WP-1.2: TCP syslog listener (RFC 6587 framing: newline or
    # octet-counting via SYSLOG_TCP_FRAMING). Shares the UDP path's dispatch,
    # rate limiting and spool machinery (SyslogDispatcher). A failed start
    # (bad framing value, bind failure) is logged and the daemon stays up;
    # tcp becomes a FailedListener, so /health answers 503 with a fixed reason
    # (the listener binds in __init__, so None would read "not configured").
    tcp: "SyslogTCPServer | FailedListener | None" = None
    try:
        tcp_spool = None
        tcp_spool_path = os.getenv("SYSLOG_TCP_SPOOL_PATH")
        # With the UDP listener up, TCP shares its dispatcher (rate cap, counters, spool); a separate TCP spool is
        # only meaningful when TCP runs alone.
        if tcp_spool_path and udp is not None:
            log.info("syslog tcp shares the UDP dispatcher; SYSLOG_TCP_SPOOL_PATH is ignored (SYSLOG_SPOOL_PATH applies)")
        elif tcp_spool_path:
            tcp_spool = BoundedSpool(
                tcp_spool_path,
                max_bytes=_int_env("SYSLOG_TCP_SPOOL_MAX_BYTES",
                                   SPOOL_DEFAULT_MAX_BYTES, log),
                logger=log)
            log.info("syslog tcp zero-loss spool enabled",
                     path=tcp_spool_path)
        tcp = SyslogTCPServer(
            bus,
            host=os.getenv("SYSLOG_TCP_HOST", TCP_DEFAULT_HOST),
            port=_int_env("SYSLOG_TCP_PORT", TCP_DEFAULT_PORT, log,
                          crash_on_bad=True),
            framing=os.getenv("SYSLOG_TCP_FRAMING", FRAMING_NEWLINE),
            max_frame_bytes=_int_env("SYSLOG_TCP_MAX_FRAME_BYTES",
                                     TCP_DEFAULT_MAX_FRAME_BYTES, log),
            max_events_per_sec=_float_env("SYSLOG_TCP_MAX_EVENTS_PER_SEC",
                                          DEFAULT_MAX_EVENTS_PER_SEC, log),
            max_connections=_int_env("SYSLOG_TCP_MAX_CONNECTIONS",
                                     TCP_DEFAULT_MAX_CONNECTIONS, log),
            idle_timeout_s=_float_env("SYSLOG_TCP_IDLE_TIMEOUT_S",
                                      TCP_DEFAULT_IDLE_TIMEOUT_S, log),
            max_connections_per_peer=_int_env("SYSLOG_TCP_MAX_CONN_PER_PEER", 16, log),
            spool=tcp_spool,
            dispatcher=udp.dispatcher if udp is not None else None,
            logger=log)
        tcp.start()
    except (ValueError, OSError) as exc:
        log.error("syslog TCP listener not started", error=str(exc))
        if tcp is None:  # failed in construction (bind, framing, spool); a failed start() keeps its own object
            tcp = FailedListener()

    # ADR-012 S2-M: client-certificate listeners (HTTPS ingest, syslog over TLS), each on only when configured. The
    # operator asked for authenticated ingest, so one that does not start stops ws1 with status 2.
    try:
        cert_listeners = start_client_cert_listeners(
            bus, log, spool=getattr(udp, "_spool", None) if udp is not None else None,
            max_events_per_sec=_float_env("SYSLOG_TCP_MAX_EVENTS_PER_SEC", DEFAULT_MAX_EVENTS_PER_SEC, log))
    except ClientCertStartError as exc:
        log.error(f"exiting: {exc} is configured but did not start", exit_code=2)
        for listener in (udp, http, tcp):
            if listener is not None:
                listener.stop()
        raise SystemExit(2) from None

    # Per-port declared source_type (SYSLOG_EXTRA_LISTENERS="5516/udp=linux_ssh,..."): extra sockets on the same
    # dispatcher. The main ports, the HTTP ingest port, the client-certificate ports and the health port are reserved.
    reserved = [(syslog_port, "udp"),
                (_int_env("SYSLOG_TCP_PORT", TCP_DEFAULT_PORT, log, crash_on_bad=True), "tcp"),
                (_int_env("INGEST_HTTP_PORT", INGEST_DEFAULT_PORT, log, crash_on_bad=True), "tcp"),
                (_int_env("PORT", 8001, log, crash_on_bad=True), "tcp")]
    reserved += [(listener.port, "tcp") for _label, listener in cert_listeners]
    extras = start_extra_listeners(
        bus, log, udp=udp, tcp=tcp if isinstance(tcp, SyslogTCPServer) else None, reserved=reserved,
        max_events_per_sec=max_events_per_sec,
        udp_kwargs={"host": syslog_host, "workers": udp_workers, "queue_maxsize": udp_queue_maxsize,
                    "so_rcvbuf": udp_so_rcvbuf, "max_events_per_sec": max_events_per_sec},
        tcp_kwargs={"host": os.getenv("SYSLOG_TCP_HOST", TCP_DEFAULT_HOST),
                    "framing": os.getenv("SYSLOG_TCP_FRAMING", FRAMING_NEWLINE),
                    "max_frame_bytes": _int_env("SYSLOG_TCP_MAX_FRAME_BYTES", TCP_DEFAULT_MAX_FRAME_BYTES, log),
                    "max_connections": _int_env("SYSLOG_TCP_MAX_CONNECTIONS", TCP_DEFAULT_MAX_CONNECTIONS, log),
                    "idle_timeout_s": _float_env("SYSLOG_TCP_IDLE_TIMEOUT_S", TCP_DEFAULT_IDLE_TIMEOUT_S, log),
                    "max_connections_per_peer": _int_env("SYSLOG_TCP_MAX_CONN_PER_PEER", 16, log),
                    "max_events_per_sec": max_events_per_sec})

    per_source = _per_source_metrics_enabled(log)
    shutdown = threading.Event()
    depth_thread = _start_depth_watchdog(bus, log, shutdown)
    silence_thread = _start_ingest_silence_watchdog(udp, log, shutdown)
    # Gap-hunt (2026-08-26) #70: a REAL handler map (not serve({})) so the
    # runner starts at least one worker thread and /health is no longer a
    # hardcoded-200 lie; the liveness producer feeds the self-check worker.
    liveness_thread = _start_syslog_liveness_producer(bus, log, shutdown)
    try:
        serve(build_health_handlers(udp, http, tcp, extras, cert_listeners),
              health_port=_int_env("PORT", 8001, log, crash_on_bad=True),
              service_name="ws1-collectors", shutdown=shutdown,
              metrics_provider=lambda: _syslog_metrics(udp, http, tcp, extras, cert_listeners, per_source),
              bus_factory=lambda: bus,
              health_check=listener_health_check(udp, http, tcp, extras, cert_listeners))
    finally:
        for extra in extras:
            extra.stop()
        for _label, listener in cert_listeners:
            listener.stop()
        if udp is not None:
            udp.stop()
        if http is not None:
            http.stop()
        if tcp is not None:
            tcp.stop()
        if depth_thread is not None:
            depth_thread.join(timeout=5)
        if silence_thread is not None:
            silence_thread.join(timeout=5)
        if liveness_thread is not None:
            liveness_thread.join(timeout=5)


def _start_depth_watchdog(bus, log, shutdown, *, topic: str = "raw.events",
                          interval_s: float = 30.0):
    """B2/P2.4: thin wrapper over the shared watchdog (shared.runner) that keeps
    ws1's own env var name (RAW_EVENTS_DEPTH_WARN, default 100000, 0 disables)."""
    from shared.runner import start_depth_watchdog
    warn_at = _int_env("RAW_EVENTS_DEPTH_WARN", 100000, log)
    return start_depth_watchdog(bus, log, shutdown, [topic], warn_at=warn_at,
                                interval_s=interval_s)


def _start_ingest_silence_watchdog(udp, log, shutdown, *, interval_s: float = 30.0):
    """Ingestion-edge-redundancy design doc (fengarde-sec, 2026-08-06) step 2:
    "a healthy-but-silent ws1 with no sources looks fine" today -- /health
    only probes the bus, never whether any datagram has actually arrived.
    Same shape as _start_depth_watchdog (periodic check, structured warn log,
    env-configurable threshold, 0 disables) so an operator scanning ws1's
    logs sees one consistent watchdog convention, not two.

    SYSLOG_SILENCE_WARN_S default 300s (5min) -- long enough that a quiet
    network at 3am doesn't page anyone, short enough to catch "the feed died
    an hour ago and nobody noticed" well before an analyst would otherwise.
    No shipped default is a measured number (same "untuned guess, disclosed"
    posture as every other B2-class threshold in this project) -- tune
    against real traffic patterns.

    udp=None (bind failed at startup, main() logs and stays up for /health
    only) disables this: there is nothing to watch, and "silent" would be
    permanently and misleadingly true.
    """
    if udp is None:
        return None
    warn_after_s = _float_env("SYSLOG_SILENCE_WARN_S", 300, log)
    if warn_after_s <= 0:
        return None

    import threading  # local: mirrors this module's other lazy imports

    def _loop():
        warned = False
        while not shutdown.is_set():
            silence_s = udp.seconds_since_last_event()
            if silence_s >= warn_after_s:
                if not warned:
                    log.warn("no syslog datagrams received recently",
                            seconds_since_last_event=round(silence_s, 1),
                            threshold_s=warn_after_s)
                    warned = True
                # else: already warned, stay quiet until it recovers -- this
                # loop's own interval_s would otherwise re-warn every 30s for
                # as long as the outage lasts, drowning the one signal that
                # matters (it started) in repeats of itself.
            else:
                warned = False
            shutdown.wait(interval_s)

    t = threading.Thread(target=_loop, name="ingest-silence-watchdog", daemon=True)
    t.start()
    return t


if __name__ == "__main__":
    main()
