"""Extra syslog listeners with a declared ``source_type`` per port.

The main syslog ports (5514/udp, 5515/tcp) stamp every line ``generic_syslog``:
ws1 cannot know the product, so WS-2 content-sniffs the line. Some products
have lines no safe sniff can claim (plain SCALANCE sentences carry no product
marker). For those the operator gives the device a port of its own and says
what arrives there::

    SYSLOG_EXTRA_LISTENERS="5516/udp=siemens_netsyslog,5517/tcp=linux_ssh"

Every line received on 5516/udp is then stamped ``siemens_netsyslog``.

Why by port and not by peer address: behind a relay (rsyslog, syslog-ng, a
Fluent Bit forwarder, a NAT or a published Docker port) every line arrives from
the relay's address, so a per-IP map would label all of them alike. A port is
something the operator configures on the device or the relay, per product.

Rules:

* Grammar: comma-separated ``PORT/PROTO=SOURCE_TYPE``; PORT 1-65535, PROTO
  ``udp`` or ``tcp``. Blanks around an entry are ignored; an empty entry, a
  repeated ``PORT/PROTO`` or a port the main listeners already use is refused.
* Only text-line types (``TEXT_LINE_SOURCE_TYPES``) may be declared: a JSON
  parser on a syslog port would dead-letter every line.
* At most ``MAX_EXTRA_LISTENERS`` entries (each is a socket and threads).
* A refused spec or a failed bind is never silent: ``main.py`` logs it and the
  listener counts as down on ``/health`` (503).

The extra listeners share the main UDP listener's ``SyslogDispatcher``: one
set of token buckets (tenant, then peer IP), one spool (drained by its owner),
one set of counters and per-source metrics. Declared events are also counted per
type (``SyslogDispatcher.declared_produced``).

WS-2 treats a declared type as authoritative. When that parser declines a line
(a relay mixes in another product's line, or a firmware message the parser
does not model), WS-2 handles it as an unidentified syslog line (content sniff,
then ``generic_syslog``) instead of dead-lettering it, and counts the fallback
(``declared_text_fallback``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional

from .syslog_dispatch import SyslogDispatcher
from .syslog_tcp_server import SyslogTCPServer
from .syslog_udp_server import SyslogUDPServer
from .text_line_types import TEXT_LINE_SOURCE_TYPES

ENV_VAR = "SYSLOG_EXTRA_LISTENERS"
MAX_EXTRA_LISTENERS = 16
PROTOCOLS = ("udp", "tcp")

_ENTRY_RE = re.compile(r"(?P<port>[0-9]{1,5})/(?P<proto>[A-Za-z]+)=(?P<type>[A-Za-z0-9_]{1,64})")


@dataclass(frozen=True)
class ListenerSpec:
    """One declared listener: every line on ``port``/``proto`` is stamped ``source_type``."""

    port: int
    proto: str
    source_type: str

    @property
    def label(self) -> str:
        return f"{self.port}/{self.proto}"


def parse_extra_listeners(spec: Optional[str], *,
                          allowed: Iterable[str] = TEXT_LINE_SOURCE_TYPES,
                          reserved: Iterable[tuple[int, str]] = ()) -> tuple[ListenerSpec, ...]:
    """``SYSLOG_EXTRA_LISTENERS`` -> listener specs; ``ValueError`` names the first bad entry.

    ``reserved`` holds the ``(port, proto)`` pairs the main listeners bind, so an extra listener cannot shadow them.
    Unset or blank -> no extra listeners."""
    if spec is None or not spec.strip():
        return ()
    allowed_set = frozenset(allowed)
    taken = {(int(p), str(proto).lower()) for p, proto in reserved}
    out: list[ListenerSpec] = []
    seen: set[tuple[int, str]] = set()
    for index, item in enumerate(spec.split(","), start=1):
        entry = item.strip()
        where = f"{ENV_VAR} entry {index}"
        if not entry:
            raise ValueError(f"{where} is empty (expected PORT/PROTO=SOURCE_TYPE, e.g. 5516/udp=linux_ssh)")
        m = _ENTRY_RE.fullmatch(entry)
        if m is None:
            raise ValueError(f"{where} {entry!r} is not PORT/PROTO=SOURCE_TYPE (e.g. 5516/udp=linux_ssh)")
        port = int(m.group("port"))
        proto = m.group("proto").lower()
        source_type = m.group("type")
        if not 1 <= port <= 65535:
            raise ValueError(f"{where} {entry!r}: port must be 1-65535")
        if proto not in PROTOCOLS:
            raise ValueError(f"{where} {entry!r}: protocol must be one of {PROTOCOLS}")
        if source_type not in allowed_set:
            raise ValueError(f"{where} {entry!r}: {source_type!r} is not a text-line source type; "
                             f"allowed: {sorted(allowed_set)}")
        key = (port, proto)
        if key in taken:
            raise ValueError(f"{where} {entry!r}: {port}/{proto} is already used by a main ws1 listener")
        if key in seen:
            raise ValueError(f"{where} {entry!r}: {port}/{proto} is declared twice")
        seen.add(key)
        out.append(ListenerSpec(port=port, proto=proto, source_type=source_type))
    if len(out) > MAX_EXTRA_LISTENERS:
        raise ValueError(f"{ENV_VAR} declares {len(out)} listeners; the limit is {MAX_EXTRA_LISTENERS}")
    return tuple(out)


def build_listener(bus, spec: ListenerSpec, *, dispatcher: Optional[SyslogDispatcher],
                   udp_kwargs: Optional[dict] = None, tcp_kwargs: Optional[dict] = None,
                   logger=None):
    """Construct (bind) one extra listener; not started. Raises ``OSError`` / ``ValueError`` like the main ones."""
    if spec.proto == "udp":
        return SyslogUDPServer(bus, port=spec.port, dispatcher=dispatcher, source_type=spec.source_type,
                               logger=logger, **(udp_kwargs or {}))
    return SyslogTCPServer(bus, port=spec.port, dispatcher=dispatcher, source_type=spec.source_type,
                           logger=logger, **(tcp_kwargs or {}))
