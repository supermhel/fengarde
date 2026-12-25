"""WS-2 Normalization entrypoint.

Consume ``raw.events`` -> parse via the per-source registry -> validate against
Contract A -> produce ``normalized.events`` (partition key = src_endpoint.ip).
Invalid events are dropped to a dead-letter topic instead of poisoning the stream.
"""
from __future__ import annotations

import os
import sys
import time as _time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))      # for `parsers`
sys.path.insert(0, str(SERVICES))  # for `shared`

from shared.bus import Bus  # noqa: E402
from shared.ocsf import validate  # noqa: E402
from shared.sanitize import strip_ansi_and_control  # noqa: E402
from shared.sender_auth import load_key as _sender_auth_key, verified_sender_auth  # noqa: E402
from parsers import resolve, resolve_declined  # noqa: E402
from adapters import adapt_record  # noqa: E402
from parsers.timeutil import NO_TIME, receipt_ms, to_epoch_ms  # noqa: E402
from enrichment import enrich  # noqa: E402


def _int_env(name: str, default: int, log, *, crash_on_bad: bool = False) -> int:
    """Read an int env var, degrading to ``default`` on a malformed value.

    Mirrors ws1-collectors/main.py::_int_env (NEWS hunt #4): the previous
    bare ``int(os.getenv(...))`` raised ``ValueError`` on a typo'd tuning knob
    and killed the daemon at startup. Tuning values degrade-to-default-logged
    instead; ``crash_on_bad`` keeps the opt-in loud path for bind ports. ``log``
    may be None to skip the degradation warning (tests)."""
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        if crash_on_bad:
            raise
        if log is not None:
            log.warn("malformed env var, using default",
                     name=name, value=raw, default=default)
        return default

# Free-text fields any parser may populate from raw, attacker-controlled log
# content -- sanitized uniformly here (one choke point for all 19 parsers)
# rather than in each parser individually. (path, is_list) where is_list means
# "a list of dicts with this key", used for actor.user/process which some
# parsers may extend; today none do, so this stays a flat dotted-path walk.
_FREE_TEXT_PATHS = (
    ("message",),
    ("actor", "user", "name"),
    ("actor", "user", "domain"),
    ("actor", "user", "uid"),
    ("actor", "process", "name"),
    ("src_endpoint", "hostname"),
    ("dst_endpoint", "hostname"),
    # "*" is a wildcard leaf: every string anywhere under the `unmapped` dict
    # is sanitized (any prefix -- unmapped.mcp.*, unmapped.ot.*, unmapped.db.*),
    # no matter how deep, since parsers copy attacker-controlled raw payload
    # bytes into unmapped.* verbatim.
    ("unmapped", "*"),
    # api.request.data carries arbitrary request bodies parsers forward as
    # free text; sanitize it too (M1 gap fix).
    ("api", "request", "data"),
    # api.operation carries a raw tool-name / event-type string parsers copy
    # verbatim from attacker-controlled content (mcp_agent str(tool),
    # n8n_audit str(event_type), opcua_audit event_type) -- a mapped, non-
    # unmapped field it shares with api.request.data, so it needs an explicit
    # path of its own (WP-2-G: was reaching downstream unsanitized).
    ("api", "operation"),
    ("api", "response"),
    ("api", "service"),
    # resources (cloudtrail): names a caller chose
    ("resources",),
    # email.{from,to,subject} (mail_gateway, 2026-10-14) are sender-chosen bytes
    ("email", "*"),
)

#: F4 (owner decision 2026-10-14, flag only): a record clock further than this from
#: the receipt time is stamped ``siem.clock_skew_ms`` (record time - received_at).
#: Behaviour is unchanged -- WS-4 still windows on ``time`` -- the stamp makes the
#: trust-model gap (evasion_findings F4: a forged record clock stretches a burst)
#: visible and queryable instead of silent. Same 5 min as WS-4's future-skew guard.
_CLOCK_SKEW_FLAG_MS = 300_000


def _sanitize_tree(value: Any) -> Any:
    """Recursively strip ANSI/control chars from every string leaf under a
    nested dict/list tree. Used for the ``("unmapped", "*")`` wildcard so ANY
    key under ``unmapped`` -- at arbitrary depth -- is covered, not just a
    fixed set of dotted paths. Non-string values pass through unchanged; the
    tree is mutated in place (mirrors the rest of the walker)."""
    if isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, str):
                value[k] = strip_ansi_and_control(v)
            else:
                _sanitize_tree(v)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            if isinstance(v, str):
                value[i] = strip_ansi_and_control(v)
            else:
                _sanitize_tree(v)
    return value


def _sanitize_free_text(event: dict) -> dict:
    """M1 log-injection defense (PLAN_C Tier 1.2): strip ANSI escapes and C0
    control chars from every OCSF free-text field a parser may have populated
    from raw log content, so a hostile hostname/username/message can't forge
    terminal output (tools/dlq_peek.py, docker logs) or inject a fake extra
    log line downstream. Complements (does not replace) the dashboard's HTML
    escaping, which covers browser DOM XSS, not terminal/log-sink injection.
    A leaf of ``"*"`` triggers a full recursive strip of that subtree (the
    ``unmapped.*`` wildcard)."""
    node = event
    for *path, leaf in (p for p in _FREE_TEXT_PATHS):
        cursor: Any = node
        for key in path:
            cursor = cursor.get(key) if isinstance(cursor, dict) else None
            if cursor is None:
                break
        if cursor is None:
            continue
        if leaf == "*":
            if isinstance(cursor, (dict, list)):
                # The wildcard must recurse into a top-level unmapped LIST as
                # well as a dict (NEWS hunt #5): before this fix a producer
                # putting an array under `unmapped` skipped the whole subtree
                # and hostile control chars/ANSI survived into downstream
                # sinks. Mirror the explicit-path handling below, which
                # recurses on any dict/list value.
                _sanitize_tree(cursor)
            continue
        if isinstance(cursor, dict) and leaf in cursor:
            v = cursor[leaf]
            if isinstance(v, (dict, list)):
                # An explicit (non-wildcard) path whose value turned out to be
                # a nested structure rather than a plain string -- e.g. a
                # future/malformed producer putting a dict under
                # api.request.data instead of the documented string. Recurse
                # the same as the "*" wildcard rather than silently passing
                # it through: strip_ansi_and_control() only sanitizes str and
                # no-ops on dict/list, so without this a nested shape at an
                # explicit path would reach downstream sinks unsanitized.
                _sanitize_tree(v)
            else:
                cursor[leaf] = strip_ansi_and_control(v)
    return event


def normalize_one(raw_payload: dict):
    """Return (event, errors). event is None if no parser / unparseable.

    Pipeline: adapt (WP-1.3: shipper shape -> parser input, by meta.shipper or
    shape sniff; no-op for unlabelled/unknown records) -> parse -> sanitize free
    text (M1) -> A5 enrich (additive, offline, fail-open) -> validate.
    Enrichment runs before validate so the enriched event is what's checked
    against Contract A, but it only ADDS optional src_endpoint.reputation/
    location -- an event validates identically whether or not a data match
    adds a field.
    """
    # ADR-012 S2: ws1 signed the record as it was received, so check sender_auth BEFORE an adapter rewrites
    # source_type / raw (review #283 finding 1); the verdict is carried to _stamp_sender.
    sender_auth = _check_sender_auth(raw_payload)
    raw_payload = adapt_record(raw_payload)
    parser = resolve(raw_payload)
    if parser is None:
        st = raw_payload.get("source_type", "")
        # Discoverability (DX): name the source so an unknown/ambiguous payload
        # reads as "set source_type", not "broken". Content-sniff is best-effort;
        # source_type is authoritative (see parsers.resolve).
        return None, [f"no parser for source_type={st!r} "
                      f"(unknown source, or content-sniff was ambiguous -- set "
                      f"source_type explicitly; see known_sources())"]
    # Defense in depth: a parser bug on hostile input must dead-letter THIS one
    # record, never raise out of normalize_one and abort the whole batch (or
    # poison-pill the daemon into 5x redelivery). Parsers should return None on
    # bad input; this catches the ones that don't.
    try:
        event = parser.parse(raw_payload)
    except Exception as exc:  # noqa: BLE001
        return None, [f"parser {type(parser).__name__} raised: {type(exc).__name__}: {exc}"]
    if event is None:
        # A declared text-line type whose parser declines this line: handle it as an unidentified syslog line
        # (content sniff, then generic_syslog) instead of dead-lettering it. Counted, and the declared type is kept
        # on the event (unmapped.declared_source_type) so an analyst can see what the source was declared as.
        fallback = resolve_declined(raw_payload, parser)
        if fallback is not None:
            fallback_parser, event = fallback
            if event is None:
                try:
                    event = fallback_parser.parse(raw_payload)
                except Exception as exc:  # noqa: BLE001
                    return None, [f"parser {type(fallback_parser).__name__} raised: {type(exc).__name__}: {exc}"]
            if event is not None:
                DECLARED_TEXT_STATS["declared_text_fallback"] += 1
                unmapped = event.get("unmapped")
                if not isinstance(unmapped, dict):
                    unmapped = event["unmapped"] = {}
                unmapped["declared_source_type"] = raw_payload.get("source_type")
    if event is None:
        return None, ["parser returned None"]
    if not _settle_time(event, raw_payload):
        return None, ["no usable time: neither the record nor meta.received_at has one"]
    event = _sanitize_free_text(event)
    _stamp_clock_skew(event, raw_payload)
    _stamp_sender(event, raw_payload, sender_auth)
    event = enrich(event)
    return event, validate(event)


def _settle_time(event: dict, raw_payload: dict) -> bool:
    """False when the record has no usable time: then no event, because a time taken from this service's clock would
    differ each time the record is parsed. A parser (a plugin one included) leaves ``NO_TIME`` when it found none."""
    if event.get("time") == NO_TIME:
        event["time"] = receipt_ms(raw_payload.get("meta"))
    return event.get("time") != NO_TIME


def _stamp_clock_skew(event: dict, raw_payload: dict) -> None:
    """Stamp ``siem.clock_skew_ms`` when the parsed record time and the receipt
    time (``meta.received_at``) disagree by more than ``_CLOCK_SKEW_FLAG_MS``.
    Absent stamp == within tolerance or not measurable (no usable receipt time).
    Parsers that take ``time`` FROM received_at can never be stamped."""
    meta = raw_payload.get("meta") if isinstance(raw_payload, dict) else None
    received = to_epoch_ms(meta.get("received_at")) if isinstance(meta, dict) else None
    t = event.get("time")
    siem = event.get("siem")
    if received is None or isinstance(t, bool) or not isinstance(t, int) or not isinstance(siem, dict):
        return
    siem["received_ms"] = received  # Q12: trusted receipt clock for FENGARDE_WINDOW_TIME_SOURCE=ingest
    skew = t - received
    if abs(skew) > _CLOCK_SKEW_FLAG_MS:
        siem["clock_skew_ms"] = skew


#: Lines of a declared text-line type that its parser declined and the fallback (``parsers.resolve_declined``)
#: normalized instead of dead-lettering. Read by the daemon's /metrics; one worker thread writes it.
DECLARED_TEXT_STATS = {"declared_text_fallback": 0}

#: ADR-012: cap on a copied ws1 sender value (a self-label can be arbitrarily long).
_SENDER_MAX_LEN = 128

#: ADR-012 S2 integrity: meta.sender_auth values dropped, by reason. ``sender_auth_rejected``: WS-2 holds a usable
#: FENGARDE_SENDER_AUTH_KEY and the ws1 signature is missing, malformed or wrong (a forgery attempt, a moved value or
#: a ws1 with another key). ``sender_auth_unkeyed``: WS-2 has no usable key, so nothing can be checked (a
#: misconfiguration: every genuine per-sender event lands here). Read by the daemon's /metrics; plain ints, one worker
#: thread writes them.
SENDER_AUTH_STATS = {"sender_auth_rejected": 0, "sender_auth_unkeyed": 0}

#: ``_check_sender_auth``'s verdict when WS-2 has no usable key (distinct from None = present but not valid).
_UNKEYED: Any = object()

#: ``_stamp_sender``'s default: verify ``raw_payload`` itself (callers that already checked pass the verdict).
_CHECK_HERE: Any = object()


def _check_sender_auth(raw_payload: Any) -> Any:
    """``(method, id)`` when ``meta.sender_auth`` carries ws1's valid signature over this payload as received;
    ``_UNKEYED`` when there is a ``sender_auth`` but WS-2 has no usable key; else None (no ``sender_auth`` at all, or
    one whose signature is missing, malformed or wrong)."""
    meta = raw_payload.get("meta") if isinstance(raw_payload, dict) else None
    if not isinstance(meta, dict) or "sender_auth" not in meta:
        return None
    key = _sender_auth_key()
    if key is None:
        return _UNKEYED
    return verified_sender_auth(key, raw_payload)


def _stamp_sender(event: dict, raw_payload: dict, sender_auth: Any = _CHECK_HERE) -> None:
    """Copy ws1 ``meta.shipper_ip`` / ``meta.source`` onto ``siem.sender``
    (ADR-012 WP 2). Read from ``meta`` ONLY, never from the record body: ws1
    stamps ``meta``, a sender cannot choose ``shipper_ip`` (the TCP peer), while
    ``source`` is a self-label kept for display (never an authorization
    decision). A key is written only when ws1 supplied a usable string, so an
    absent ``siem.sender`` means "no sender known", never an empty identity.

    ADR-012 amendment S2: ``meta.sender_auth = {method, id}`` (written by the
    ws1 HTTP listener ONLY when the request presented a per-sender credential)
    becomes ``siem.sender.auth``. Copied only when ws1's HMAC
    (``meta.sender_auth_sig`` under ``FENGARDE_SENDER_AUTH_KEY``,
    ``shared/sender_auth.py``) verifies, so a producer that writes ``raw.events``
    directly cannot set it; without the key nothing is copied (fail closed). Then
    only when both parts are usable strings and never truncated (a cut id could
    make two senders equal: dropped instead). WS-4 decides which methods count;
    this stage only carries it. ``sender_auth`` is the verdict of
    ``_check_sender_auth`` on the payload as received (``normalize_one`` checks
    before ``adapt_record`` rewrites the record ws1 signed); by default it is
    computed from ``raw_payload`` here."""
    siem = event.get("siem")
    if not isinstance(siem, dict):
        return  # no siem block at all: nothing to stamp and nothing a parser could have planted there
    # Review L1 (PR #245): ws1's meta is the ONLY source of siem.sender. A parser (a plugin one included) that put a
    # sender block on the event must not survive: otherwise a parser-made siem.sender.auth on syslog input would
    # reach ws4 and read "observed". Drop it first, then rebuild from meta.
    siem.pop("sender", None)
    meta = raw_payload.get("meta") if isinstance(raw_payload, dict) else None
    if not isinstance(meta, dict):
        return
    sender: dict = {}
    for src_key, dst_key in (("shipper_ip", "ip"), ("source", "source")):
        v = meta.get(src_key)
        if isinstance(v, str):
            v = strip_ansi_and_control(v).strip()[:_SENDER_MAX_LEN]
            if v:
                sender[dst_key] = v
    if "sender_auth" in meta:
        verified = _check_sender_auth(raw_payload) if sender_auth is _CHECK_HERE else sender_auth
        if verified is _UNKEYED:
            SENDER_AUTH_STATS["sender_auth_unkeyed"] += 1
        elif verified is None:
            SENDER_AUTH_STATS["sender_auth_rejected"] += 1
        else:
            method, sid = (strip_ansi_and_control(v).strip() for v in verified)
            if method and sid and len(method) <= _SENDER_MAX_LEN and len(sid) <= _SENDER_MAX_LEN:
                sender["auth"] = {"method": method, "id": sid}
    if sender:
        siem["sender"] = sender


def _deadletter_key(payload: dict, msg_key: Any = None) -> Any:
    """Recover the original ``raw.events`` partition key from the payload
    alone, so the daemon's ``handler`` (which only receives the payload, not
    the bus Message) and the batch ``run()`` produce IDENTICAL dead-letter
    keys (gap-hunt finding: handler() set key=None while run() passed
    msg.key -- the two parallel implementations had already diverged).

    WS-1 partitions ``raw.events`` by ``meta.ip`` (ws1-collectors/main.py
    produces with ``key=payload[\"meta\"][\"ip\"]``), WS-6 by ``meta.mac``
    (contracts/bus-topics.md) -- both live in the payload itself, so this is
    the ORIGINAL message key, not a proxy. ``msg_key`` is only a fallback
    for callers that have the real key in hand and the payload doesn't carry
    it (a synthetic producer with a key that isn't in meta)."""
    if isinstance(payload, dict):
        meta = payload.get("meta")
        if isinstance(meta, dict):
            for k in ("ip", "mac"):
                v = meta.get(k)
                if isinstance(v, str) and v:
                    return v
    return msg_key


def _deadletter_payload(payload: dict, errors: list, key: Any) -> dict:
    """Build the requeueable WS-2 dead-letter payload (gap-hunt finding:
    the old shape ``{"raw": payload, "errors": errors}`` re-wrapped the
    original ``raw.events`` payload under ``raw``, so when
    ``tools/dlq_peek.py --requeue`` re-produced the entry verbatim back to
    ``raw.events``, the consumer saw a payload with no ``source_type`` and
    mis-dead-lettered it with \"no parser\" -- even after the root cause was
    fixed -- while dlq_peek happily reported success.

    New shape: the ORIGINAL raw.events payload carried verbatim (top-level
    ``source_type``/``raw``/``meta`` unchanged, so a requeued entry re-enters
    the exact same parser path) plus additive metadata:
      - ``errors`` -- kept TOP-LEVEL (eval/detection_accuracy/evtx_eval.py
        reads ``dead[0].get(\"errors\")``; breaking that is not allowed).
      - ``deadletter`` -- stage/key/timestamp for dlq_peek inspection.
    """
    base = dict(payload) if isinstance(payload, dict) else {"raw": payload}
    base["errors"] = list(errors) if errors else []
    base["deadletter"] = {
        "stage": "ws2-normalization",
        "key": key,
        "deadlettered_at": int(_time.time() * 1000),
    }
    return base


def _process(bus, msg_key: Any, payload: dict,
             stats: dict | None = None, log=None) -> dict | None:
    """One ``raw.events`` message through the whole pipeline. THE single code
    path for both entry points -- ``run()`` (batch/tests) and the daemon
    handler (via ``make_handler``) -- so the gap-hunt divergence (dead-letter
    key set vs None, drops counted as acked with no log line) is structurally
    impossible: whatever one does, both do.

    Returns the normalized event, or ``None`` if the message was
    dead-lettered (already produced to ``raw.events.deadletter``). Dead-letters
    are counted in ``stats[\"dropped\"]`` (when stats given) and warn-logged."""
    event, errors = normalize_one(payload)
    if event is None or errors:
        dlq_key = _deadletter_key(payload, msg_key)
        bus.produce("raw.events.deadletter", key=dlq_key,
                    payload=_deadletter_payload(payload, errors, dlq_key))
        if stats is not None:
            stats["dropped"] += 1
        if log is not None:
            log.warn("deadlettered raw.events", key=dlq_key,
                     error=errors[0] if errors else "invalid event")
        return None
    key = (event.get("src_endpoint") or {}).get("ip", "0.0.0.0")
    bus.produce("normalized.events", key=key, payload=event)
    if stats is not None:
        stats["normalized"] += 1
    return event


def make_handler(bus, stats: dict | None = None, log=None):
    """Daemon entry point for shared/runner.py's ``serve`` (handler signature
    ``handler(payload: dict) -> None``). Funnels every message through
    ``_process`` -- the same code path ``run()`` uses -- so the daemon and
    the tested batch path cannot drift apart again. ``stats`` (a mutable
    ``{\"normalized\": int, \"dropped\": int}`` dict) is the daemon's explicit
    dropped/deadletter+counter, observable via serve()'s ``metrics_provider``.
    """
    def handler(payload: dict) -> None:
        _process(bus, None, payload, stats=stats, log=log)
    return handler


def run(bus) -> dict:
    stats = {"normalized": 0, "dropped": 0}
    from shared.log import get_logger  # noqa: E402
    log = get_logger("ws2-normalization")
    for msg in bus.consume("raw.events", group="cg-normalize"):
        _process(bus, msg.key, msg.payload, stats=stats, log=log)
    return stats


def main():
    from shared.prodcheck import prod_or_die  # noqa: E402
    prod_or_die("ws2-normalization", rbac=False)  # WP-3.2: prod needs the Redis bus password
    # Daemon (T0): consume raw.events via the shared runner. run() above stays the
    # batch path used by tests / the e2e harness. BOTH funnel through _process
    # (via make_handler here) so the daemon and the tested path are one code
    # path -- the 2026-08-26 gap-hunt divergence (dead-letter key set vs None,
    # drops recorded as 'acked' with no counter/log) cannot come back.
    import threading  # noqa: E402
    from shared.runner import serve, start_depth_watchdog  # noqa: E402
    from shared.log import get_logger  # noqa: E402

    # P1-3 (2026-07-21 audit): ONE Bus() per worker, not one per event. Safe
    # because runner.py's _topic_worker owns exactly one topic per thread and
    # calls this handler serially in a loop on that single thread -- there is
    # no cross-thread sharing to guard against. Constructing Bus() per event
    # on the redis backend meant a fresh redis-py client (fresh TCP connect)
    # per event, the single biggest avoidable per-event cost in this stage.
    handler_bus = Bus()
    log = get_logger("ws2-normalization")
    # Explicit dropped/dead-letter counter for the daemon path (gap-hunt
    # finding: a dead-lettered event used to return normally from the handler,
    # so the runner's /metrics counted it as 'acked' -- no 'dropped' anywhere
    # in the daemon, no log line). The handler runs on exactly one worker
    # thread (one topic), so plain int increments are safe; the /metrics
    # thread only ever READS this dict.
    daemon_stats = {"normalized": 0, "dropped": 0}
    shutdown = threading.Event()

    handler = make_handler(handler_bus, stats=daemon_stats, log=log)

    # P2.4: watch WS-2's own output topic for backpressure buildup (see
    # start_depth_watchdog's docstring for why this is signal-only, never a trim).
    warn_at = _int_env("NORMALIZED_EVENTS_DEPTH_WARN", 100000, log)
    watchdog = start_depth_watchdog(Bus(), log, shutdown, ["normalized.events"],
                                    warn_at=warn_at)
    try:
        serve({"raw.events": ("cg-normalize", handler)},
              health_port=int(os.getenv("PORT", "8002")),
              service_name="ws2-normalization", shutdown=shutdown,
              metrics_provider=lambda: {**daemon_stats, **SENDER_AUTH_STATS, **DECLARED_TEXT_STATS})
    finally:
        if watchdog is not None:
            watchdog.join(timeout=5)


if __name__ == "__main__":
    main()
