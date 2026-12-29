"""HTTP/JSON ingest collector for WS-1 (WP-1.1, 2026-11-04).

Real-input path #2: a developer with Vector, Fluent Bit, Filebeat, n8n or an
AI-agent gateway pushes JSON to FENGARDE with one config line::

    POST /v1/ingest?source_type=windows_eventlog          (body: NDJSON)
    POST /v1/ingest?source_type=sysmon&format=json-array  (body: [ {...}, ... ])
    Authorization: Bearer <FENGARDE_INGEST_TOKEN>

Each record becomes a ``raw.events`` message shaped exactly like the syslog
path (``{source_type, raw, meta}``, partition key = the request's peer IP):

    {"source_type": "windows_eventlog",
     "raw": {"EventID": 4625, "TimeCreated": "...", ...},   # the wire record
     "meta": {"received_at": <epoch_s>, "ingest_id": <hex-derived>,
              "format": "ndjson", "trace_id": ..., "tenant_id": ...}}

``raw`` is the wire record itself, so the value handed to WS-2 uses the
parser's own key convention (EventID, TimeCreated, ...) -- input ADAPTERS
for real shipper shapes are WP-1.3's job, not this listener's.

Text-line source types (``TEXT_LINE_SOURCE_TYPES``: ``generic_syslog``,
``linux_ssh``, ``cisco_asa``, ``dns_query``, ``cef``, ``ruggedcom_ros``,
``siemens_netsyslog``) are the exception: their parsers read ``raw`` as ONE
string, so a JSON object there dead-lettered every record after a 202. For these
types the record's text line becomes ``raw``:

  * a bare JSON string record (``"<38>Jan  1 ... sshd[1]: ..."``) is the line;
  * an object WS-2's shipper adapters WILL rewrite (a full journald or Docker
    json-file record, for ``generic_syslog``/``linux_ssh``; ``adapter_mirror``
    holds a drift-tested copy of their rules) is passed through unchanged, as
    before: the adapter builds the line and its header;
  * any other object is unwrapped to its first string ``message``, ``raw`` or
    ``line`` (in that order; trailing CR/LF stripped). Its other fields are
    dropped: the device identity goes in ``X-Fengarde-Source``;
  * a journald (``MESSAGE``) or Docker (``log``) object the adapters would NOT
    rewrite (no valid ``_HOSTNAME``, no container id/name or time, or a type
    outside ``generic_syslog``/``linux_ssh``) is refused: its text has no
    syslog header, so no text parser could read it;
  * a line must be ONE line of at most 64 KiB (UTF-8), the TCP/UDP frame cap:
    an embedded line feed in an unwrapped line, or a longer line, is refused,
    not split or cut. A passed-through journald ``MESSAGE`` / Docker ``log``
    is only size-capped: it may span lines (a logged traceback), and the
    adapter keeps it as one event;
  * anything else (no usable line) makes the whole request a 422 and nothing
    of it is produced, so a misconfigured shipper fails loudly instead of
    filling the dead-letter topic.

Auth: a bearer token from ``FENGARDE_INGEST_TOKEN`` is REQUIRED; the listener
refuses to start without it unless an explicit loopback-only dev switch
(``FENGARDE_INGEST_DEV_LOOPBACK``) is set, with which ws1 does not start at all
under ``FENGARDE_PROFILE=prod`` (``main.py``).  TLS is the reverse proxy's job
(docs/guides/deployment.md, Caddy section), not this listener's.

Sender identity (ADR-012 amendment S2): the shared ``FENGARDE_INGEST_TOKEN`` says
"some holder of the token", never WHICH sender, and the TCP peer (``shipper_ip``)
is a routing fact (behind a published Docker port or a NAT every sender shares
the gateway address). Neither is an identity. An operator who wants senders
identified registers one token per sender in ``sender_tokens`` (``main.py``
reads ``FENGARDE_INGEST_SENDER_TOKENS_FILE``: one ``<sender_id> <token>`` per
line). A request that presents such a token gets
``meta.sender_auth = {"method": "token", "id": <sender_id>}``; that marker,
written only here, is the only thing WS-4 accepts for scope trust ``observed``.
ws1 signs it (``meta.sender_auth_sig``, HMAC under ``FENGARDE_SENDER_AUTH_KEY``,
``shared/sender_auth.py``) and WS-2 copies it only with a valid signature, so a
producer that writes to the bus directly cannot set it. Per-sender tokens
without a usable key are refused at construction.

Client certificates (ADR-012 S2-M): constructed with ``tls_context`` (main.py's
``INGEST_MTLS_*`` listener, a second instance next to the bearer-token one),
the listener speaks HTTPS and REQUIRES a client certificate chained to the
operator's client CA (``tls_identity.build_server_context``). The handshake
runs on the connection's own thread after it took a slot. Every request is then
authenticated by that certificate alone: its subject CN is the sender
(``meta.sender_auth = {"method": "mtls", "id": <CN>}``, signed like a token
identity), a CN that is not a usable id gets 403, and no bearer token, header
or peer address is consulted. Such a listener takes no tokens and no dev switch
(refused at construction), so the two ways in never mix on one port.

Idempotent redelivery: when the client sends an ``X-Fengarde-Idempotency-Key``
header, ``ingest_id`` is derived (SHA-256 of key + line ordinal + canonical
record JSON + source_type) so redelivering the SAME batch with the SAME key
produces the SAME ids.  Without the key, ingest_id is a random uuid4 --
deliberately: a pure content hash would collapse N distinct-but-identical
records to one id (the syslog listener's FIX 21 lesson, see
syslog_udp_server.py), so the content-hash hazard is only opted into via an
explicit client promise.  The line ordinal is part of the digest so two
identical lines inside one batch stay distinct; redelivery must preserve
line order to get identical ids.  A request with a per-sender token also
hashes that sender (``[method, id]``) into the digest (review L4), so a second
sender who knows the key and the exact record cannot produce the first
sender's ``ingest_id``; shared-token and unauthenticated ids are unchanged.

Limits and failure modes (all counted; a malformed record never aborts the
batch):
  * body > INGEST_HTTP_MAX_BODY_BYTES  -> 413, refused before parsing
  * unknown source_type / format       -> 400
  * text-line type, a record with no line -> 422, nothing produced
  * malformed JSON line/element        -> counted in ``skipped``, batch continues
  * per-source rate limit (reuses the syslog path's TenantTokenBuckets,
    keyed by the device label or client IP; under a per-sender token by
    (sender, label), so one sender cannot drain another's bucket)
                                       -> 429 when any record was shed
  * bus down + spool configured        -> 202 "accepted for later delivery"
  * bus down + no spool                -> 503, dropped records counted

Response status precedence: 503 (any dropped) > 429 (any rate-limited) > 202
(spooled, nothing on the bus) > 200.  The body always carries the per-request counts:
``accepted`` (on the bus), ``spooled`` (delivered later), ``skipped``,
``dropped`` and ``rate_limited`` add up to ``received``.  A batch that is
partly on the bus and partly spooled answers 200.

The HTTP surface is authenticated (``Authorization`` bearer token), so the
lane-coverage assertion #5 (tools/check_lane_coverage.py) is satisfied by
the auth check below -- no FENGARDE-OPEN-BY-DESIGN marker needed.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs

from shared.envelope import stamp_meta
from shared import sender_auth as _sender_auth
from shared.prodcheck import prod_active
from .spool import BoundedSpool
from .tls_identity import (METHOD_MTLS, DEFAULT_HANDSHAKE_TIMEOUT_S, cert_sender_id, require_client_cert,
                           server_handshake)
from collections import OrderedDict

from .syslog_udp_server import TenantTokenBuckets, _TokenBucket
from .adapter_mirror import ws2_adapts
from .text_line_types import TEXT_LINE_SOURCE_TYPES

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8554
DEFAULT_MAX_BODY_BYTES = 1024 * 1024      # 1 MiB cap on one POST body
DEFAULT_MAX_EVENTS_PER_SEC = 2000         # per-source, same shape as syslog
DEFAULT_MAX_CONCURRENT = 16               # ThreadingHTTPServer thread guard
_READ_CHUNK = 64 * 1024
DEFAULT_MAX_SOURCES = 4096                # bound on the per-source bucket map (LRU)
# S2-N1: labels (X-Fengarde-Source) with their own per-source bucket under ONE per-sender token. Further labels from
# that sender share one overflow bucket, so rotating labels cannot multiply the sender's per-source rate without bound.
MAX_LABELS_PER_SENDER = 64
# After a bus-unavailable produce failure, how long (seconds) ingest requests skip the bus and
# spool directly (only when a spool is configured). Bounds both the per-batch stall and the extra
# time live events keep going to the spool after the bus returns (the drain loop replays them).
DEFAULT_BUS_DOWN_HOLD_S = 3.0

# How often the spool-drain thread retries replaying spooled events into the
# bus (same default as the UDP/TCP syslog loops). A bus outage makes the drain
# fail fast and retry next interval; nothing is dropped while the spool has
# room.
DEFAULT_SPOOL_DRAIN_INTERVAL_S = 5.0
# The drain rewrites the spool file after every N replayed events so a hard
# crash re-replays at most N (delivery is at-least-once; see spool.drain_into).
DEFAULT_SPOOL_CHECKPOINT_EVERY = 500
# Minimum seconds between "drain is failing" warnings (one per 5 s pass would
# flood the log during a long outage).
_DRAIN_FAIL_LOG_EVERY_S = 30.0
# PR #166 review: how often a clean drain pass re-sends `<spool>.dead` (events
# the poison heuristic parked, possibly during a bus flap).
_DEAD_REDRIVE_EVERY_S = 300.0
# A sender may label the device a batch came from (X-Fengarde-Source / ?source=). The label is only trusted as far as the
# bearer token: it keys the per-source rate limit, the bus partition and the metrics, never an authorization decision.
_SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._:@\-]{1,128}$")
#: Optional shipper self-label (X-Fengarde-Shipper / ?shipper=), e.g.
#: ``fluentbit-winevtlog``, ``winlogbeat``, ``fluentbit-journald``, ``docker-json``.
#: Stamped into meta.shipper for the WS-2 adapter stage (WP-1.3). Same
#: character class as the device label; advisory only (keys the adapter
#: selection, never an authorization decision).
_SHIPPER_ID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,64}$")

# Frozen snapshot of services/ws2-normalization/parsers/_REGISTRY keys: the
# daemon validates source_type WITHOUT importing ws2 (separate image; the
# ws2 directory name contains a hyphen and is not importable).  Gate-time
# drift is caught by test_http_json_ingest.py, which imports ws2's registry
# and FAILS when these two sets diverge -- keep them in the same PR.
REGISTERED_SOURCE_TYPES: frozenset[str] = frozenset({
    "active_directory", "cef", "cisco_asa", "cloudtrail", "db_audit",
    "dns_query", "generic_syslog", "inventory_diff", "k8s_audit", "linux_ssh",
    "m365_audit", "mail_gateway", "mcp_agent", "modbus_anomaly", "n8n_audit",
    "opcua_audit", "ruggedcom_ros", "siemens_netsyslog", "suricata_eve", "sysmon",
    "vmware_vsphere", "windows_eventlog", "zeek_json",
})

FORMATS = ("ndjson", "json-array")

#: Object fields that carry the text line of a text-line record, tried in this order (Vector and most shippers
#: use ``message``; ``raw`` and ``line`` are the plain spellings).
TEXT_LINE_FIELDS = ("message", "raw", "line")

#: journald / Docker keys: their text is a bare message with no syslog header, usable only through WS-2's adapters.
ADAPTER_ONLY_FIELDS = ("MESSAGE", "log")

#: Longest text line, in UTF-8 bytes: the same 64 KiB the syslog TCP/UDP listeners take per frame (#309 review, N1).
MAX_TEXT_LINE_BYTES = 64 * 1024

#: At most this many per-record errors are built for a 422 (the rest are only counted, #309 review N2).
MAX_REPORTED_ERRORS = 20

_NO_LINE = "has no text line (a JSON string, or an object with a string " + "/".join(TEXT_LINE_FIELDS) + ")"
_NOT_ADAPTABLE = ("is a journald/Docker record WS-2's adapters cannot rewrite (journald needs a valid _HOSTNAME, Docker a "
                  "container id or name and a time, both only for generic_syslog/linux_ssh); send the syslog line in "
                  "message/raw/line instead")


def _too_long(text: str) -> bool:
    return len(text) > MAX_TEXT_LINE_BYTES or len(text.encode("utf-8", "surrogatepass")) > MAX_TEXT_LINE_BYTES


def _one_line(value: str) -> tuple:
    line = value.rstrip("\r\n")
    if not line.strip():
        return None, "has a blank line"
    if "\n" in line:
        return None, "holds more than one line (embedded line feed); send one line per record"
    if _too_long(line):
        return None, f"has a line longer than {MAX_TEXT_LINE_BYTES} bytes"
    return line, None


def text_line_record(record, source_type: str = "generic_syslog", shipper: Optional[str] = None) -> tuple:
    """``(raw, None)`` for one record of a text-line source type, or ``(None, reason)`` when it carries no usable line.

    A string record is the line. An object WS-2's adapters will rewrite (``adapter_mirror.ws2_adapts``) is passed
    through as itself; any other object yields its first string field of ``TEXT_LINE_FIELDS``, and one with only a
    journald/Docker text field (``ADAPTER_ONLY_FIELDS``) is refused, since that text has no syslog header. A line must
    be one non-blank line of at most ``MAX_TEXT_LINE_BYTES`` (trailing CR/LF stripped)."""
    if isinstance(record, str):
        return _one_line(record)
    if not isinstance(record, dict):
        return None, _NO_LINE
    adapted = ws2_adapts(record, source_type, shipper)
    if adapted is not None:
        if _too_long(record[adapted]):
            return None, f"has a {adapted} longer than {MAX_TEXT_LINE_BYTES} bytes"
        return record, None
    for field in TEXT_LINE_FIELDS:
        value = record.get(field)
        if isinstance(value, str):
            return _one_line(value)
    if any(isinstance(record.get(f), str) for f in ADAPTER_ONLY_FIELDS):
        return None, _NOT_ADAPTABLE
    return None, _NO_LINE


def text_line_raw(record, source_type: str = "generic_syslog", shipper: Optional[str] = None):
    """``raw`` for one record of a text-line source type, or None (see ``text_line_record``)."""
    return text_line_record(record, source_type, shipper)[0]


def text_line_errors(records: list, source_type: str = "generic_syslog", shipper: Optional[str] = None) -> tuple:
    """``(errors, bad)``: messages for the first ``MAX_REPORTED_ERRORS`` records without a usable line, and how many
    records lack one in all (0 when the batch is fine). Names positions only, never record content."""
    errors: list = []
    bad = 0
    for i, r in enumerate(records):
        reason = text_line_record(r, source_type, shipper)[1]
        if reason is not None:
            bad += 1
            if len(errors) < MAX_REPORTED_ERRORS:
                errors.append(f"record {i} {reason}")
    return errors, bad


def _deterministic_ingest_id(*parts: str) -> str:
    """UUID-shaped SHA-256 digest (same shape as the syslog listener's)."""
    digest = hashlib.sha256(
        "|".join(parts).encode("utf-8", errors="replace")).hexdigest()
    return f"{digest[0:8]}-{digest[8:12]}-{digest[12:16]}-{digest[16:20]}-{digest[20:32]}"


def _canonical_json(value: dict) -> str:
    """Stable serialization for the idempotency digest (key order fixed)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


#: ADR-012 S2: the authentication method this listener stamps into ``meta.sender_auth`` for a per-sender token.
SENDER_AUTH_TOKEN = "token"
#: Swap detection (review M1, PR #245): a token is at least 32 printable ASCII characters and a sender id at most 31,
#: so a line written in the wrong order ("<token> <sender_id>") is refused instead of turning the guessable id into
#: the bearer token and stamping the real token into every event.
MIN_SENDER_TOKEN_LEN = 32
MAX_SENDER_TOKEN_LEN = 512
MAX_SENDER_ID_LEN = MIN_SENDER_TOKEN_LEN - 1
_SENDER_TOKEN_RE = re.compile(r"^[\x21-\x7e]{%d,%d}$" % (MIN_SENDER_TOKEN_LEN, MAX_SENDER_TOKEN_LEN))
_SENDER_ID_RE = re.compile(r"^[A-Za-z0-9._:@\-]{1,%d}$" % MAX_SENDER_ID_LEN)
#: Rotation: a sender id may hold this many tokens at once (old + new during a rollover, plus headroom). Bounds the
#: constant-time comparison loop.
MAX_TOKENS_PER_SENDER = 4
#: Every error below names a line or a position, NEVER a field value: a misordered line would otherwise put a token
#: into ws1's log (review M1).
_ID_RULE = f"a sender id must be 1-{MAX_SENDER_ID_LEN} characters of [A-Za-z0-9._:@-]"
_TOKEN_RULE = (f"a token must be {MIN_SENDER_TOKEN_LEN}-{MAX_SENDER_TOKEN_LEN} printable ASCII characters "
               "without spaces (e.g. openssl rand -hex 32)")


def _check_pair(where: str, sid, tok) -> None:
    if not isinstance(sid, str) or not _SENDER_ID_RE.fullmatch(sid):
        raise ValueError(f"{where}: {_ID_RULE} (is the line written as '<sender_id> <token>'?)")
    if not isinstance(tok, str) or not _SENDER_TOKEN_RE.fullmatch(tok):
        raise ValueError(f"{where}: {_TOKEN_RULE}")


def parse_sender_tokens(text: str) -> dict:
    """``FENGARDE_INGEST_SENDER_TOKENS_FILE`` contents -> ``{sender_id: (token, ...)}``.

    One ``<sender_id> <token>`` per line; blank lines and ``#`` comments are ignored. The SAME sender id may appear on
    several lines: that is token rotation (issue the new token, let the shipper switch, delete the old line, restart
    ws1); every listed token authenticates as that one sender. Each line is checked here so an error can name its
    line number; no error ever quotes a field value."""
    out: dict = {}
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"sender token file line {n}: expected '<sender_id> <token>'")
        sid, tok = parts
        _check_pair(f"sender token file line {n}", sid, tok)
        out.setdefault(sid, []).append(tok)
    return {sid: tuple(toks) for sid, toks in out.items()}


def validate_sender_tokens(sender_tokens, shared_token: Optional[str]) -> dict:
    """Check a ``{sender_id: token | [token, ...]}`` map; returns ``{sender_id: (token, ...)}`` or raises ValueError.
    A token registered to two senders (or twice), or equal to the shared token, would identify nobody, so it is
    refused; so is a sender with no token or more than ``MAX_TOKENS_PER_SENDER``. Errors name the sender's POSITION
    in the map, never an id or a token."""
    out: dict = {}
    seen: set = set()
    for i, (sid, toks) in enumerate(dict(sender_tokens or {}).items(), 1):
        where = f"sender #{i}"
        toks = (toks,) if isinstance(toks, str) else tuple(toks or ())
        if not toks or len(toks) > MAX_TOKENS_PER_SENDER:
            raise ValueError(f"{where}: needs 1..{MAX_TOKENS_PER_SENDER} tokens, got {len(toks)}")
        for j, tok in enumerate(toks, 1):
            _check_pair(f"{where} token #{j}", sid, tok)
            if tok in seen:
                raise ValueError(f"{where} token #{j}: a token is registered twice (it must name exactly one sender)")
            if shared_token and tok == shared_token:
                raise ValueError(f"{where} token #{j}: equals the shared FENGARDE_INGEST_TOKEN (it would identify "
                                 "nobody)")
            seen.add(tok)
        out[sid] = toks
    return out


def load_sender_tokens(path: str, shared_token: Optional[str] = None) -> dict:
    """Read and fully validate ``FENGARDE_INGEST_SENDER_TOKENS_FILE`` (review M2). ``utf-8-sig`` so a file written
    with a byte-order mark (Windows PowerShell 5.1 ``-Encoding utf8``) parses. Raises OSError / ValueError; the
    caller logs success only after this returns."""
    with open(path, encoding="utf-8-sig") as fh:
        return validate_sender_tokens(parse_sender_tokens(fh.read()), shared_token)


def parse_trusted_proxies(spec) -> tuple:
    """Comma-separated CIDRs/IPs -> tuple of ip_network. A bad entry raises ValueError (fail loud at startup)."""
    if not spec:
        return ()
    items = spec.split(",") if isinstance(spec, str) else spec
    return tuple(ipaddress.ip_network(str(i).strip(), strict=False) for i in items if str(i).strip())


def _in_nets(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def resolve_client_ip(peer_ip: str, xff_values: list, trusted) -> tuple:
    """Return (client_ip, proxy_ip). X-Forwarded-For counts only when the TCP peer is a trusted proxy; the client is the
    LAST untrusted hop (hops further left are client-supplied and ignored). proxy_ip is None when the header is not used."""
    if not trusted or not _in_nets(peer_ip, trusted):
        return peer_ip, None
    hops = [h.strip() for v in xff_values for h in v.split(",") if h.strip()]
    norm = None
    for hop in reversed(hops):
        try:
            a = ipaddress.ip_address(hop)
        except ValueError:
            return peer_ip, None  # garbage on the proxy side: do not guess
        # one canonical text per address (IPv6 case/zero-compression, v4-mapped) so rate-limit/partition keys match
        norm = str(getattr(a, "ipv4_mapped", None) or a)
        if not _in_nets(norm, trusted):
            return norm, peer_ip
    # every hop is a trusted address (e.g. a private-range client behind NAT): the leftmost is the originating client,
    # same as nginx real_ip_recursive; no header at all -> the peer
    return (norm, peer_ip) if norm else (peer_ip, None)


class HttpJsonCollector:
    """WS-1 HTTP/JSON ingest listener (in-process, threaded, counted).

    Mirrors SyslogUDPServer's shape: ``start()``/``stop()`` on background
    threads, aggregate counters, optional BoundedSpool fallback, per-source
    token-bucket rate limiting.
    """

    def __init__(self, bus, *, ingest_token: Optional[str],
                 dev_loopback: bool = False,
                 host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
                 topic: str = "raw.events",
                 max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
                 max_events_per_sec: float = DEFAULT_MAX_EVENTS_PER_SEC,
                 max_concurrent: int = DEFAULT_MAX_CONCURRENT,
                 max_events_per_sec_per_source: float = 0,
                 spool: Optional[BoundedSpool] = None,
                 spool_drain_interval_s: float = DEFAULT_SPOOL_DRAIN_INTERVAL_S,
                 bus_down_hold_s: float = DEFAULT_BUS_DOWN_HOLD_S,
                 extra_source_types=(),
                 trusted_proxies=(),
                 sender_tokens=None,
                 sender_auth_key: Optional[str] = None,
                 tls_context=None,
                 handshake_timeout_s: float = DEFAULT_HANDSHAKE_TIMEOUT_S,
                 max_connections_per_peer: int = 0,
                 metrics_prefix: str = "http_",
                 logger=None):
        sender_tokens = validate_sender_tokens(sender_tokens, ingest_token)
        # ADR-012 S2-M: a client-certificate listener authenticates by the certificate only. Refused here: a context
        # that does not REQUIRE a certificate, and any bearer token or the dev switch next to it (one way in per port).
        if tls_context is not None:
            require_client_cert(tls_context)
            if ingest_token or sender_tokens or dev_loopback:
                raise ValueError("a client-certificate ingest listener takes no bearer token, no per-sender tokens "
                                 "and no dev switch: the certificate is the credential")
        # ADR-012 S2 integrity: the key that signs meta.sender_auth (None -> FENGARDE_SENDER_AUTH_KEY). Without it
        # WS-2 would drop every sender_auth, so per-sender tokens without a usable key are a configuration error.
        self._sender_auth_key = _sender_auth.load_key(sender_auth_key)
        if (sender_tokens or tls_context is not None) and self._sender_auth_key is None:
            raise ValueError(
                f"per-sender ingest credentials (tokens or client certificates) need {_sender_auth.ENV_KEY} "
                f"(at least {_sender_auth.MIN_KEY_LEN} "
                f"characters, {_sender_auth.MIN_KEY_DISTINCT} of them distinct, the same value in ws1 and "
                "ws2-normalization) to sign meta.sender_auth")
        if (not ingest_token and not sender_tokens and tls_context is None
                and not (dev_loopback and _is_loopback(host))):
            # Unauthenticated ingest on a non-loopback bind is a data-injection
            # hole: refuse to construct (main.py logs and stays up for /health,
            # same posture as a failed UDP bind).
            # The dev hint stays out of prod: main.py's prod gate refuses the switch, and following the hint there
            # would stop all of ws1, syslog included.
            raise ValueError(
                "FENGARDE_INGEST_TOKEN is required for the HTTP/JSON ingest "
                "listener (refusing to start unauthenticated); set it" + ("" if prod_active() else ", or bind "
                "loopback-only with FENGARDE_INGEST_DEV_LOOPBACK=1 for local dev"))
        if max_body_bytes <= 0:
            raise ValueError("INGEST_HTTP_MAX_BODY_BYTES must be > 0")
        self.bus = bus
        self.token = ingest_token or None
        # ADR-012 S2-M: set -> HTTPS with a required client certificate; the certificate names the sender.
        self.tls_context = tls_context
        self.handshake_timeout_s = float(handshake_timeout_s)
        # Open connections one peer address may hold (0 = no per-peer cap). The client-certificate listener sets it:
        # a host that never finishes its handshake would otherwise hold every slot.
        self.max_connections_per_peer = max(0, int(max_connections_per_peer))
        self._metrics_prefix = metrics_prefix
        # ADR-012 S2: {sender_id: (token, ...)}; a request presenting one of these is authenticated AS that sender.
        self.sender_tokens = sender_tokens
        # Parser plugins register source types ws1 cannot see (separate image); the operator lists them here
        # (INGEST_HTTP_EXTRA_SOURCE_TYPES) so the edge does not 400 a type ws2 would parse.
        self.source_types = REGISTERED_SOURCE_TYPES | frozenset(
            str(s).strip() for s in extra_source_types if str(s).strip())
        self.dev_loopback = dev_loopback
        # Peers allowed to tell us the client address via X-Forwarded-For (INGEST_HTTP_TRUSTED_PROXIES). Empty = never.
        self.trusted_proxies = parse_trusted_proxies(trusted_proxies)
        self.host = host
        self.port = int(port)
        self.topic = topic
        self.max_body_bytes = int(max_body_bytes)
        self.max_concurrent = max(1, int(max_concurrent))
        self.log = logger
        self._buckets = TenantTokenBuckets(max_events_per_sec, logger=logger)
        # Per-source cap, separate from the tenant ceiling. The nested per-IP bucket inside TenantTokenBuckets runs at the
        # SAME rate as the tenant bucket, so it can never bind first; a lower per-source rate is what actually stops one
        # noisy device from using the whole tenant budget. 0 = off.
        self._source_rate = max(0.0, float(max_events_per_sec_per_source))
        self._source_buckets: "OrderedDict[str, _TokenBucket]" = OrderedDict()
        self._source_lock = threading.Lock()
        # S2-N1: the labels each per-sender token has used, first come first kept (never evicted, so rotating labels
        # cannot recycle slots); bounded by the senders in the tokens file x MAX_LABELS_PER_SENDER.
        self._sender_labels: dict[str, set[str]] = {}
        self._label_cap_logged: set[str] = set()
        self._spool = spool
        self._spool_drain_interval_s = float(spool_drain_interval_s)
        # Own stop event for the drain loop: it is the loop's sleep primitive.
        # (The previous version waited on `_running`, which stays SET while the
        # listener is up, so Event.wait() returned at once and the loop
        # busy-spun -- PR #166 review F166-1.)
        self._spool_stop = threading.Event()
        # Live "bus is down" hint (monotonic deadline). Set when a produce fails with a
        # bus-unavailable error; until it lapses, batches go straight to the spool instead of
        # paying the client's connect/retry timeout (~3.4 s each with Redis stopped) per event.
        # The drain loop, not the request path, is what probes recovery.
        self._bus_down_hold_s = max(0.0, float(bus_down_hold_s))
        self._bus_down_until = 0.0
        self._spool_pending_events = 0       # as of the last drain pass
        self.spool_drain_passes = 0
        self.spool_drain_failed_passes = 0   # passes where the bus refused events
        self._last_drain_fail_log = 0.0
        self._last_dead_redrive = 0.0
        self.dead_redrive_every_s = _DEAD_REDRIVE_EVERY_S

        # Aggregate counters (flat numeric leaves -> real Prometheus gauges).
        self.events_accepted = 0
        self.events_malformed = 0
        self.events_rate_limited = 0
        self.events_spooled = 0
        self.events_dropped = 0
        self.sender_label_overflow = 0   # records routed to a sender's overflow rate bucket (S2-N1)
        self.body_over_cap = 0
        self.requests_ok = 0
        self.requests_accepted = 0     # 202
        self.requests_limited = 0      # 429
        self.requests_rejected = 0      # 4xx
        self.text_line_rejected = 0     # text-line records without a line (their requests got 422)
        self.requests_failed = 0       # 503
        self.tls_handshake_failed = 0  # no client certificate, wrong CA, expired, revoked, not TLS (S2-M)
        self.tls_cert_rejected = 0     # verified certificate whose subject names no usable sender (403, S2-M)
        self.conn_refused_peer = 0     # closed at accept: the peer already held max_connections_per_peer

        self._server: Optional[_HttpIngestServer] = None
        self._thread: Optional[threading.Thread] = None
        self._spool_thread: Optional[threading.Thread] = None
        self._running = threading.Event()

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        if self._running.is_set():
            return
        self._server = _HttpIngestServer(
            (self.host, self.port), _IngestHandler, self,
            max_concurrent=self.max_concurrent)
        server = self._server
        # Reflect the real bound address (port 0 -> ephemeral in tests).
        # server_address is a broad stdlib union (host may be bytes for AF_UNIX,
        # an IPv6 tuple has 4 items) -- convert explicitly to (str, int).
        self.host = str(server.server_address[0])
        self.port = int(server.server_address[1])
        self._running.set()
        self._thread = threading.Thread(target=self._serve_loop,
                                        name="http-json-ingest", daemon=True)
        self._thread.start()
        if self._spool_thread is not None:
            # PR #166 review: a previous stop() whose join timed out left the
            # old drain thread alive; give it one more chance to exit before a
            # second one starts (drain_into is serialized either way).
            self._spool_thread.join(timeout=5)
            if not self._spool_thread.is_alive():
                self._spool_thread = None
            else:
                self._spool_stop.clear()  # still mid-drain: let it keep looping
        if self._spool is not None and self._spool_thread is None:
            # Review (2026-11-06): only the syslog loops replayed their spools,
            # so an HTTP spool filled during a bus outage was never drained.
            # The HTTP edge now owns a drain loop for its own spool, same
            # contract as the UDP/TCP loops (retry every interval until the
            # bus accepts, never drop while the spool has room).
            self._spool_stop.clear()
            self._spool_thread = threading.Thread(
                target=self._drain_spool_loop, name="http-json-spool-drain",
                daemon=True)
            self._spool_thread.start()
        if self.log is not None:
            self.log.info("http json ingest listening", host=self.host,
                          port=self.port, token_set=bool(self.token),
                          dev_loopback=self.dev_loopback)

    def _serve_loop(self) -> None:
        server = self._server
        if server is None:
            self._running.clear()
            return
        try:
            server.serve_forever(poll_interval=0.5)
        finally:
            self._running.clear()

    def _drain_spool_loop(self) -> None:
        """Replay this listener's spool into the bus until stop().

        Delivery is AT-LEAST-ONCE: a hard crash replays up to
        DEFAULT_SPOOL_CHECKPOINT_EVERY already-delivered events on restart
        (events keep their `meta.ingest_id`, and WS-3 indexes on it, so the
        duplicates collapse to one document; see test_http_spool_drain.py).
        A produce failure means the outage has not cleared: drain_into() stops
        early and the loop retries after `spool_drain_interval_s`. An event the
        bus keeps rejecting while later ones are accepted is moved to
        `<spool>.dead` instead of blocking the spool. Live events are produced
        directly while the bus is up, so they may overtake spooled ones: order
        is FIFO within the spool only.
        """
        while not self._spool_stop.is_set():
            spool = self._spool
            if spool is None:
                return
            failures_before = spool.produce_failures
            def produce(item):
                self.bus.produce(self.topic, key=item["key"], payload=item["event"])
            try:
                drained = spool.drain_into(
                    produce, checkpoint_every=DEFAULT_SPOOL_CHECKPOINT_EVERY,
                    skip_poison=True)
                self.spool_drain_passes += 1
                self._spool_pending_events = spool.pending_count()
                if drained and self.log is not None:
                    self.log.info("replayed spooled http events", count=drained,
                                  pending=self._spool_pending_events)
                if spool.produce_failures > failures_before:
                    self._note_drain_failure(spool)
                elif (spool.dead_letter_path.exists()
                      and time.monotonic() - self._last_dead_redrive >= self.dead_redrive_every_s):
                    # clean pass: the bus took everything we offered, so give
                    # parked events another chance (PR #166 review)
                    self._last_dead_redrive = time.monotonic()
                    redriven = spool.redrive_dead_letter(produce)
                    if redriven and self.log is not None:
                        self.log.info("re-sent dead-lettered http events", count=redriven)
            except Exception as exc:  # never let the drain loop die silently
                self.spool_drain_failed_passes += 1
                if self.log is not None:
                    self.log.warn("http spool drain failed", error=str(exc))
            self._spool_stop.wait(self._spool_drain_interval_s)

    def _note_drain_failure(self, spool: BoundedSpool) -> None:
        """A pass hit produce() errors (bus down, or still rejecting): count it
        and say so in the log, throttled. Without this a stuck spool is silent
        (PR #166 review F166-4)."""
        self.spool_drain_failed_passes += 1
        now = time.monotonic()
        if self.log is not None and now - self._last_drain_fail_log >= _DRAIN_FAIL_LOG_EVERY_S:
            self._last_drain_fail_log = now
            self.log.warn("http spool drain: bus refused spooled events, will retry",
                          pending=self._spool_pending_events,
                          pending_bytes=spool.pending_bytes(),
                          last_error=spool.last_produce_error,
                          retry_in_s=self._spool_drain_interval_s)

    def is_running(self) -> bool:
        return self._running.is_set() and bool(
            self._thread and self._thread.is_alive())

    def stop(self) -> None:
        self._running.clear()
        self._spool_stop.set()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self._spool_thread is not None:
            self._spool_thread.join(timeout=5)
            if not self._spool_thread.is_alive():  # keep the ref if join timed out
                self._spool_thread = None

    # -- batch handling -----------------------------------------------------

    def handle_batch(self, source_type: str, format_name: str,
                     records: list, errors: list, *,
                     idempotency_key: Optional[str], peer_ip: str,
                     source_id: Optional[str] = None,
                     shipper_id: Optional[str] = None,
                     proxy_ip: Optional[str] = None,
                     sender_id: Optional[str] = None,
                     sender_method: str = SENDER_AUTH_TOKEN) -> dict:
        """Process one validated batch; returns THIS request's counts.

        Never raises on a malformed record -- a JSON parse error (collected
        in ``errors``) or a non-dict record is counted in ``skipped`` and the
        batch continues (WP-1.1: "a malformed line is counted and skipped,
        never aborts the batch").

        ``sender_id`` is set ONLY by the auth check when the request presented a per-sender token (ADR-012 S2) or,
        with ``sender_method="mtls"``, a verified client certificate (S2-M); it becomes ``meta.sender_auth``. Callers
        must never derive it from a header, the body or the peer address.
        """
        if sender_id and self._sender_auth_key is None:
            raise ValueError(f"a per-sender batch needs {_sender_auth.ENV_KEY} to sign meta.sender_auth")
        tenant_id = os.getenv("TENANT_ID", "default")
        # The device label when the sender gave one, else the TCP peer (behind a published Docker port or a relay every
        # sender shares one peer address). It keys the rate limit, the bus partition and the spool entry.
        key = source_id or peer_ip
        # Review L4: under a per-sender token the per-source bucket is keyed by (sender, label). The label is
        # self-chosen, so keyed alone it would let one token holder drain another sender's bucket. Canonical JSON starts
        # with '[', which neither a label (_SOURCE_ID_RE) nor an address can, so the two key spaces never meet.
        rate_key, overflow = (self._sender_rate_key(sender_id, source_id or "", sender_method) if sender_id
                              else (key, False))
        text_line = source_type in TEXT_LINE_SOURCE_TYPES
        accepted = skipped = dropped = spooled = rate_limited = overflowed = 0
        all_errors = list(errors)
        skipped = len(all_errors)  # parse-level failures are skipped records
        for ordinal, record in enumerate(records):
            if text_line:
                # Text-line parsers read raw as ONE string (see the module docstring). The HTTP handler already
                # refused a batch with a line-less record (422); a direct caller gets it counted and skipped.
                raw_value, reason = text_line_record(record, source_type, shipper_id)
                if raw_value is None:
                    skipped += 1
                    all_errors.append(f"record {ordinal} {reason}")
                    continue
            elif not isinstance(record, dict):
                skipped += 1
                all_errors.append(f"record {ordinal} is not a JSON object")
                continue
            else:
                raw_value = record
            try:
                if idempotency_key is not None and sender_id:
                    # Review L4: the authenticated sender is part of the digest. One canonical JSON array (injective),
                    # in its own domain, so no shared-token key/record can produce it either.
                    ingest_id = _deterministic_ingest_id("sender-v1", json.dumps(
                        [sender_method, sender_id, idempotency_key, ordinal, _canonical_json(record), source_type],
                        separators=(",", ":")))
                elif idempotency_key is not None:
                    ingest_id = _deterministic_ingest_id(
                        idempotency_key, str(ordinal), _canonical_json(record),
                        source_type)
                else:
                    ingest_id = str(uuid.uuid4())
            except (TypeError, ValueError, RecursionError) as exc:
                # A record the idempotency digest cannot encode (for example one nested too deep) is skipped like a
                # malformed one, never aborts the batch (same rule as the sender_auth signature below).
                skipped += 1
                all_errors.append(f"record {ordinal} cannot be digested: {type(exc).__name__}")
                continue
            if overflow:
                # every record routed to the sender's overflow bucket, accepted or rate-limited (also by the tenant
                # ceiling): it measures label-cap pressure
                overflowed += 1
            if not self._buckets.take(tenant_id) or not self._take_source(rate_key):
                rate_limited += 1
                continue
            event = {
                "source_type": source_type,
                "raw": raw_value,
                "meta": stamp_meta({
                    "received_at": int(time.time()),
                    "ingest_id": ingest_id,
                    "format": format_name,
                    "shipper_ip": peer_ip,
                    **({"shipper_proxy_ip": proxy_ip} if proxy_ip else {}),
                    **({"source": source_id} if source_id else {}),
                    **({"shipper": shipper_id} if shipper_id else {}),
                }),
            }
            if sender_id:
                # Signed after stamp_meta: the signature covers the tenant_id and received_at the event carries.
                meta = event["meta"]
                meta["sender_auth"] = {"method": sender_method, "id": sender_id}
                try:
                    meta[_sender_auth.SIG_FIELD] = _sender_auth.sign(
                        self._sender_auth_key, sender_method, sender_id, meta, source_type, raw_value)
                except (TypeError, ValueError, RecursionError) as exc:
                    # A record that cannot be signed (also one nested too deep to encode) is skipped like a malformed
                    # one, never aborts the batch.
                    skipped += 1
                    all_errors.append(f"record {ordinal} cannot be signed: {type(exc).__name__}")
                    continue
            if (self._spool is not None
                    and time.monotonic() < self._bus_down_until):
                # Bus known down: spool at once, no per-event client timeout.
                if self._try_spool(key, event):
                    spooled += 1
                else:
                    dropped += 1
                continue
            try:
                self.bus.produce(self.topic, key=key, payload=event)
                accepted += 1
            except RecursionError as exc:
                # The payload cannot be serialised at all (a record nested close to the parse limit: the event wraps
                # it one level deeper). That says nothing about availability: treat it as a bad record, skip and count
                # it as malformed, no bus-down hold and no spool (the spool writes the same JSON and would fail too).
                skipped += 1
                all_errors.append(f"record {ordinal} cannot be serialised: {type(exc).__name__}")
            except Exception as exc:
                # A payload the bus refuses (TypeError/ValueError) says nothing about availability and is spooled
                # (the drain dead-letters it if the bus keeps refusing); anything else (connection refused,
                # timeout) means the bus is unavailable.
                if (self._spool is not None
                        and not isinstance(exc, (TypeError, ValueError))):
                    self._bus_down_until = time.monotonic() + self._bus_down_hold_s
                if self._try_spool(key, event):
                    spooled += 1
                else:
                    dropped += 1
        with _COUNTER_LOCK:
            self.events_accepted += accepted
            self.events_malformed += skipped
            self.events_rate_limited += rate_limited
            self.events_spooled += spooled
            self.events_dropped += dropped
            self.sender_label_overflow += overflowed
        return {
            "accepted": accepted,
            "skipped": skipped,
            "dropped": dropped,
            "spooled": spooled,
            "rate_limited": rate_limited,
            "errors": all_errors,
        }

    def _sender_rate_key(self, sender_id: str, label: str,
                         method: str = SENDER_AUTH_TOKEN) -> "tuple[str, bool]":
        """Per-source bucket key under a per-sender token, and whether it is the overflow key: (sender, label) for the
        sender's first MAX_LABELS_PER_SENDER labels, then one shared overflow key for that sender (S2-N1). Canonical
        JSON arrays: the overflow key has one more element, so it never equals a (sender, label) key."""
        if self._source_rate > 0:
            with self._source_lock:
                who = json.dumps([method, sender_id], separators=(",", ":"))
                labels = self._sender_labels.setdefault(who, set())
                if label not in labels:
                    if len(labels) >= MAX_LABELS_PER_SENDER:
                        if who not in self._label_cap_logged:
                            self._label_cap_logged.add(who)
                            if self.log is not None:
                                self.log.warn("http ingest: sender reached the per-sender label cap; further labels "
                                              "share one rate bucket", sender=sender_id, cap=MAX_LABELS_PER_SENDER)
                        return json.dumps([method, sender_id, "", "overflow"], separators=(",", ":")), True
                    labels.add(label)
        return json.dumps([method, sender_id, label], separators=(",", ":")), False

    def _take_source(self, key: str) -> bool:
        """Per-source token bucket (LRU-bounded map); always True when no per-source rate is configured."""
        if self._source_rate <= 0:
            return True
        with self._source_lock:
            bucket = self._source_buckets.get(key)
            if bucket is None:
                bucket = _TokenBucket(self._source_rate)
                self._source_buckets[key] = bucket
                if len(self._source_buckets) > DEFAULT_MAX_SOURCES:
                    self._source_buckets.popitem(last=False)
            else:
                self._source_buckets.move_to_end(key)
        return bucket.take()

    def _try_spool(self, peer_ip: str, event: dict) -> bool:
        if self._spool is None:
            return False
        try:
            return self._spool.append({"key": peer_ip, "event": event})
        except Exception as exc:
            if self.log is not None:
                self.log.warn("http ingest spool append failed unexpectedly",
                              src=peer_ip, error=str(exc))
            return False

    def bump(self, name: str, n: int = 1) -> None:
        """Thread-safe counter increment (handler threads share these)."""
        with _COUNTER_LOCK:
            setattr(self, name, getattr(self, name) + n)

    # -- metrics ------------------------------------------------------------

    def metrics(self) -> dict:
        """Flat ingest-edge counters for the /metrics provider (same shape
        contract as _syslog_metrics in main.py). ``metrics_prefix`` replaces the
        ``http_`` prefix, so the client-certificate listener's counters do not
        overwrite the bearer-token listener's."""
        m = {
            "http_events_accepted": self.events_accepted,
            "http_events_malformed": self.events_malformed,
            "http_events_rate_limited": self.events_rate_limited,
            "http_events_spooled": self.events_spooled,
            "http_events_dropped": self.events_dropped,
            "http_sender_label_overflow": self.sender_label_overflow,
            "http_body_over_cap": self.body_over_cap,
            "http_requests_ok": self.requests_ok,
            "http_requests_202": self.requests_accepted,
            "http_requests_429": self.requests_limited,
            "http_requests_4xx": self.requests_rejected,
            "http_requests_503": self.requests_failed,
            "http_text_line_rejected": self.text_line_rejected,
            **self._spool_metrics(),
        }
        if self.tls_context is not None:
            m["http_tls_handshake_failed"] = self.tls_handshake_failed
            m["http_tls_cert_rejected"] = self.tls_cert_rejected
        if self.max_connections_per_peer:
            m["http_conn_refused_peer"] = self.conn_refused_peer
        if self._metrics_prefix != "http_":
            m = {self._metrics_prefix + k[len("http_"):]: v for k, v in m.items()}
        return m

    def _spool_metrics(self) -> dict:
        """Spool health gauges (empty when no spool is configured). A growing
        pending_bytes with replayed flat and drain_failed_passes rising is a
        stuck spool; pending_events is counted live from the file (non-blank lines);
        dead_lettered > 0 means events were parked in <spool>.dead."""
        spool = self._spool
        if spool is None:
            return {}
        return {
            "http_spool_pending_bytes": spool.pending_bytes(),
            "http_spool_pending_events": spool.pending_count(),
            "http_spool_replayed": spool.replayed_total,
            "http_spool_drain_passes": self.spool_drain_passes,
            "http_spool_drain_failed_passes": self.spool_drain_failed_passes,
            "http_spool_dead_lettered": spool.dead_lettered,
            "http_spool_dead_letter_write_failures": spool.dead_letter_write_failures,
            "http_spool_dead_letter_redriven": spool.dead_letter_redriven,
            "http_spool_corrupt_lines_skipped": spool.corrupt_lines_skipped,
        }


class _HttpIngestServer(ThreadingHTTPServer):
    daemon_threads = True
    # socketserver listens with a backlog of 5: a burst of shippers connecting at once saw ECONNREFUSED/ECONNABORTED
    # (found as a flaky counter test). The concurrency cap, not the accept queue, should decide who is served.
    request_queue_size = 128

    def __init__(self, addr, handler, collector: HttpJsonCollector, *,
                 max_concurrent: int):
        super().__init__(addr, handler)
        self.collector = collector
        # Bound the thread-per-connection cost of ThreadingHTTPServer: a
        # slow client may hold one slot, but never unbounded workers.
        self._slots = threading.BoundedSemaphore(max_concurrent)
        self._peer_conns: dict = {}
        self._peer_lock = threading.Lock()

    def _peer_take(self, peer) -> bool:
        cap = self.collector.max_connections_per_peer
        if not cap:
            return True
        with self._peer_lock:
            n = self._peer_conns.get(peer, 0)
            if n >= cap:
                return False
            self._peer_conns[peer] = n + 1
            return True

    def _peer_release(self, peer) -> None:
        if not self.collector.max_connections_per_peer:
            return
        with self._peer_lock:
            n = self._peer_conns.get(peer, 0) - 1
            if n > 0:
                self._peer_conns[peer] = n
            else:
                self._peer_conns.pop(peer, None)

    def process_request(self, request, client_address):
        # Gap-hunt review of PR 142: ThreadingHTTPServer spawns one thread per ACCEPTED connection before any handler
        # runs, so a semaphore inside do_POST never bounded slow-header or idle connections. Take the slot here, answer
        # 503 on the accept thread when full, and release it when the connection thread ends.
        if not self._slots.acquire(blocking=False):
            self.collector.bump("requests_failed")
            if self.collector.tls_context is None:  # a TLS client cannot read a plaintext answer: just close
                try:
                    request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n"
                                    b"Connection: close\r\n\r\n")
                except OSError:
                    pass
            self.shutdown_request(request)
            return
        peer = client_address[0] if client_address else ""
        if not self._peer_take(peer):
            self._slots.release()
            self.collector.bump("conn_refused_peer")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._peer_release(peer)
            raise

    def process_request_thread(self, request, client_address):
        try:
            ctx = self.collector.tls_context
            if ctx is not None:
                # ADR-012 S2-M: the handshake runs here, on this connection's thread and inside its slot. OpenSSL
                # refuses a missing, unverifiable, expired, revoked or non-client certificate; nothing is read then.
                try:
                    request = server_handshake(request, ctx, self.collector.handshake_timeout_s)
                except (OSError, ValueError):
                    self.collector.bump("tls_handshake_failed")
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._peer_release(client_address[0] if client_address else "")
            self._slots.release()


def _batch_note(counts: dict, has_key: bool) -> str:
    """What the sender of a batch must know beyond the counts; empty when everything is on the bus or nothing was taken."""
    taken, missing = counts["accepted"] + counts["spooled"], counts["dropped"] + counts["rate_limited"]
    notes = []
    if counts["spooled"]:
        notes.append("accepted for later delivery (bus down)" if not counts["accepted"] else
                     f"{counts['spooled']} records accepted for later delivery (bus down)")
        if not missing:
            notes.append("do not resend")
    if taken and missing:
        # A key added only now gives every record another ingest_id than the first try did, so it cannot prevent the
        # duplicates; only the key of the first try can.
        notes.append(f"partial accept: {taken} of {counts['received']} records were taken; " + (
            "resend the whole batch unchanged with the same key, the taken ones are then not stored twice" if has_key else
            "a resend of the whole batch stores them again, also with a key now; send X-Fengarde-Idempotency-Key from the "
            "first try on, then a resend with the same key stores nothing twice"))
    return "; ".join(notes)


class _IngestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"    # close per request: no keep-alive ambiguity
    server_version = "FENGARDE-ingest/1.0"
    timeout = 15                     # slow client holds one slot, then drops

    @property
    def collector(self) -> HttpJsonCollector:
        server = self.server
        assert isinstance(server, _HttpIngestServer)
        return server.collector

    def log_message(self, fmt, *args):  # noqa: A003 -- stdlib hook
        logger = getattr(self.collector, "log", None)
        if logger is not None:
            logger.info("http ingest access", path=self.path,
                        status=fmt % args)

    # -- routes -------------------------------------------------------------

    def do_GET(self):  # noqa: N802
        self._send_json(405, {"error": "method not allowed; POST /v1/ingest"})

    do_PUT = do_DELETE = do_PATCH = do_GET  # noqa: N815 -- stdlib naming

    def do_POST(self):  # noqa: N802
        self._handle_post()

    def _handle_post(self) -> None:
        c = self.collector
        self._body_consumed = False
        if self.path.split("?", 1)[0] != "/v1/ingest":
            c.bump("requests_rejected")
            self._send_json(404, {"error": "not found; POST /v1/ingest"})
            return

        # --- auth (load-bearing: the negative control in test_http_json_ingest
        # --- proves the 401 surface dies when this check is removed) --------
        token = self._bearer_token()
        sender_id: Optional[str] = None
        sender_method = SENDER_AUTH_TOKEN
        if c.tls_context is not None:
            # ADR-012 S2-M: the handshake already required and verified a client certificate (no certificate, no
            # request). Its CN is the sender; the bearer header, the labels and the peer address are not consulted.
            getpeercert = getattr(self.connection, "getpeercert", None)
            sender_id, reason = cert_sender_id(getpeercert() if getpeercert is not None else None)
            if sender_id is None:
                c.bump("tls_cert_rejected")
                c.bump("requests_rejected")
                self._send_json(403, {"error": reason})
                return
            sender_method = METHOD_MTLS
        elif c.token is not None or c.sender_tokens:
            presented = (token or "").encode("utf-8", "replace")
            shared_ok = bool(token) and c.token is not None and hmac.compare_digest(
                presented, c.token.encode("utf-8", "replace"))
            # ADR-012 S2: compare against EVERY registered sender token (no early exit), so the time taken does not
            # say which sender a near-miss token belongs to.
            for sid, toks in c.sender_tokens.items():
                for tok in toks:
                    if hmac.compare_digest(presented, tok.encode("utf-8", "replace")) and token:
                        sender_id = sid
            if not shared_ok and sender_id is None:
                c.bump("requests_rejected")
                self._send_json(401, {"error": "unauthorized"})
                return
        else:  # dev_loopback mode: loopback peers only
            if not _is_loopback(self.client_address[0]):
                c.bump("requests_rejected")
                self._send_json(403, {"error": "dev switch is loopback-only"})
                return

        # --- source_type / format (query or header; conflict = 400) ----------
        parsed = self._query()
        try:
            source_type = self._param(parsed.get("source_type"),
                                      self.headers.get("X-Fengarde-Source-Type"))
            format_name = self._param(parsed.get("format"),
                                      self.headers.get("X-Fengarde-Format"),
                                      default="ndjson")
        except _BadRequest as exc:
            c.bump("requests_rejected")
            self._send_json(400, {"error": str(exc)})
            return
        try:
            source_id = self._source_id(parsed.get("source"), self.headers.get("X-Fengarde-Source"))
            shipper_id = self._shipper_id(parsed.get("shipper"), self.headers.get("X-Fengarde-Shipper"))
        except _BadRequest as exc:
            c.bump("requests_rejected")
            self._send_json(400, {"error": str(exc)})
            return
        if source_type not in c.source_types:
            c.bump("requests_rejected")
            self._send_json(
                400, {"error": f"unknown source_type {source_type!r}; "
                               f"registered: {sorted(c.source_types)}"})
            return
        if format_name not in FORMATS:
            c.bump("requests_rejected")
            self._send_json(400, {"error": f"unknown format {format_name!r}; "
                                           f"valid: {FORMATS}"})
            return

        # --- body size cap (413 before any parsing) --------------------------
        try:
            body = self._read_body()
        except _TooLarge:
            c.bump("body_over_cap")
            c.bump("requests_rejected")
            self._send_json(413, {"error": f"request body exceeds "
                                           f"{c.max_body_bytes} bytes"})
            return
        except _BadRequest as exc:
            c.bump("requests_rejected")
            self._send_json(400, {"error": str(exc)})
            return

        # --- parse (malformed records counted, never aborts) -----------------
        try:
            records, parse_errors = self._parse_body(body, format_name)
        except _BadRequest as exc:
            c.bump("requests_rejected")
            self._send_json(400, {"error": str(exc)})
            return

        # Text-line types: every record must carry its line, else the request is refused whole (422, nothing
        # produced): a shipper sending the wrong shape would otherwise get 200/202 and a dead-letter per record.
        if source_type in TEXT_LINE_SOURCE_TYPES:
            line_errors, bad = text_line_errors(records, source_type, shipper_id)
            if bad:
                c.bump("requests_rejected")
                c.bump("text_line_rejected", bad)
                self._send_json(422, {"error": f"source_type {source_type!r} takes one text line per record; "
                                               f"{bad} record(s) carry no usable line, nothing was accepted",
                                      "errors": line_errors})
                return

        idem_key = self.headers.get("X-Fengarde-Idempotency-Key") or None
        client_ip, proxy_ip = resolve_client_ip(
            self.client_address[0], self.headers.get_all("X-Forwarded-For") or [], c.trusted_proxies)
        counts = c.handle_batch(source_type, format_name, records,
                                parse_errors, idempotency_key=idem_key,
                                peer_ip=client_ip, source_id=source_id,
                                shipper_id=shipper_id, proxy_ip=proxy_ip,
                                sender_id=sender_id, sender_method=sender_method)
        payload = {
            "source_type": source_type,
            "format": format_name,
            # The five counts after it add up to `received` (blank NDJSON lines are not records).
            "received": len(records) + len(parse_errors),
            "accepted": counts["accepted"],
            "spooled": counts["spooled"],
            "skipped": counts["skipped"],
            "dropped": counts["dropped"],
            "rate_limited": counts["rate_limited"],
            "errors": counts["errors"][:20],
        }
        if note := _batch_note(payload, idem_key is not None):
            payload["note"] = note
        # Status precedence: 503 (dropped) > 429 (rate-limited) > 202 (spooled, nothing on the bus) > 200. A 2xx tells
        # a sender to forget the batch, so none is sent while records of it were not taken.
        if counts["dropped"] > 0:
            c.bump("requests_failed")
            self._send_json(503, {**payload,
                                  "error": "bus unavailable and no spool; "
                                           "records dropped"})
            return
        if counts["rate_limited"] > 0:
            c.bump("requests_limited")
            self._send_json(429, payload)
            return
        if counts["spooled"] > 0 and counts["accepted"] == 0:
            c.bump("requests_accepted")
            self._send_json(202, payload)
            return
        c.bump("requests_ok")
        self._send_json(200, payload)

    # -- helpers ------------------------------------------------------------

    def _query(self) -> dict:
        if "?" not in self.path:
            return {}
        out = {}
        for k, vals in parse_qs(self.path.split("?", 1)[1],
                                keep_blank_values=False).items():
            out[k] = vals[0] if vals else ""
        return out

    def _source_id(self, query_val, header_val):
        """Optional device label from ?source= or X-Fengarde-Source (None when absent; conflict or bad characters = 400)."""
        if query_val and header_val and query_val != header_val:
            raise _BadRequest("conflicting source between query parameter and header")
        value = (query_val or header_val or "").strip()
        if not value:
            return None
        if not _SOURCE_ID_RE.match(value):
            raise _BadRequest("source must be 1-128 characters of [A-Za-z0-9._:@-]")
        return value

    def _shipper_id(self, query_val, header_val):
        """Optional shipper self-label from ?shipper= or X-Fengarde-Shipper
        (None when absent; conflict or bad characters = 400). Advisory only —
        it selects the WS-2 adapter, never an authorization decision."""
        if query_val and header_val and query_val != header_val:
            raise _BadRequest("conflicting shipper between query parameter and header")
        value = (query_val or header_val or "").strip()
        if not value:
            return None
        if not _SHIPPER_ID_RE.match(value):
            raise _BadRequest("shipper must be 1-64 characters of [A-Za-z0-9._:-]")
        return value

    def _param(self, query_val, header_val, *, default=None):
        if query_val and header_val and query_val != header_val:
            raise _BadRequest("conflicting value between query parameter and "
                              "header")
        value = query_val or header_val or default
        if value is None or not str(value).strip():
            raise _BadRequest("missing required parameter")
        return str(value).strip()

    def _bearer_token(self) -> Optional[str]:
        scheme, _, rest = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer":      # RFC 9110: the auth scheme is case-insensitive
            return None
        return rest.strip() or None

    def _read_body(self) -> bytes:
        c = self.collector
        self._body_consumed = True
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            return self._read_chunked()
        raw_length = self.headers.get("Content-Length")
        if raw_length is not None:
            try:
                length = int(raw_length)
            except ValueError:
                raise _BadRequest("invalid Content-Length") from None
            if length < 0:
                raise _BadRequest("invalid Content-Length")
            if length > c.max_body_bytes:
                raise _TooLarge()
            return self.rfile.read(length) if length else b""
        # No Content-Length (chunked/close-delimited): read incrementally,
        # enforcing the cap mid-transfer.
        body = b""
        while True:
            chunk = self.rfile.read(_READ_CHUNK)
            if not chunk:
                break
            body += chunk
            if len(body) > c.max_body_bytes:
                raise _TooLarge()
        return body

    def _read_chunked(self) -> bytes:
        """Decode a Transfer-Encoding: chunked body, enforcing the size cap before buffering each chunk."""
        c = self.collector
        body = bytearray()
        while True:
            line = self.rfile.readline(1024)
            if not line.endswith(b"\n"):
                raise _BadRequest("malformed chunked encoding")
            try:
                size = int(line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                raise _BadRequest("malformed chunk size") from None
            if size < 0:
                raise _BadRequest("malformed chunk size")
            if size == 0:
                while True:                      # discard trailers up to the blank line
                    trailer = self.rfile.readline(1024)
                    if trailer in (b"\r\n", b"\n", b""):
                        return bytes(body)
            if len(body) + size > c.max_body_bytes:
                raise _TooLarge()
            chunk = self.rfile.read(size)
            if len(chunk) != size or self.rfile.read(2) != b"\r\n":
                raise _BadRequest("truncated chunk")
            body += chunk

    def _parse_body(self, body: bytes, format_name: str):
        text = body.decode("utf-8", errors="replace")
        if format_name == "json-array":
            try:
                root = json.loads(text)
            except json.JSONDecodeError as exc:
                raise _BadRequest(f"body is not a JSON array: {exc.msg}") from None
            except (ValueError, RecursionError) as exc:      # >4300-digit int, absurd nesting
                raise _BadRequest(f"body is not parseable JSON ({type(exc).__name__})") from None
            if not isinstance(root, list):
                raise _BadRequest("format=json-array expects a JSON array root")
            return root, []
        # NDJSON (default): a line that fails JSON is counted, not fatal.
        records, errors = [], []
        # NDJSON separates records on \n only; str.splitlines() would also cut at U+2028/U+0085/\x1c-\x1e, all legal
        # unescaped inside a JSON string.
        for lineno, line in enumerate(text.split("\n"), start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                errors.append(f"line {lineno}: {exc.msg}")
            except (ValueError, RecursionError) as exc:      # >4300-digit int, absurd nesting: skip the line, keep the batch
                errors.append(f"line {lineno}: unparseable ({type(exc).__name__})")
        return records, errors

    def _send_json(self, status: int, payload: dict) -> None:
        if status >= 400 and not getattr(self, "_body_consumed", True):
            # Answering before the request body was read and then closing makes the kernel send RST, which on some
            # platforms discards the response the client has not read yet (client sees ConnectionAborted instead of 401).
            # Swallow a small declared body first; bigger ones are not worth reading.
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if 0 < n <= 65536:
                    self.rfile.read(n)
            except (ValueError, OSError):
                pass
            self._body_consumed = True
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # client went away; counters were recorded before this


# Module scope so concurrent handler threads serialize only the counter block
# (handle_batch aggregates a batch, then bumps once -- one lock per batch).
_COUNTER_LOCK = threading.Lock()


class _BadRequest(Exception):
    pass


class _TooLarge(Exception):
    pass
