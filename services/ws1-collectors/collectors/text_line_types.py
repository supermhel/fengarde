"""Source types whose WS-2 parser reads ``raw`` as ONE text line (a string).

ws1 cannot import ws2 (separate image; ADR-004: services meet only on the bus),
so this is a frozen snapshot, kept honest by ``test_port_source_type.py``: it
imports ws2's registry and FAILS when this set differs from
``parsers.TEXT_LINE_SOURCE_TYPES`` (the parsers that set ``TEXT_LINE = True``).
Change both in the same PR.

Two ws1 edges use it:

* ``SYSLOG_EXTRA_LISTENERS`` (``extra_listeners.py``): the only types an
  operator may declare for a syslog port. A JSON parser declared for a syslog
  port would dead-letter every line, so it is refused at startup.
* ``POST /v1/ingest`` (``http_json_collector.py``): for these types a record's
  text line (a bare JSON string, or one of ``message`` / ``raw`` / ``line``)
  becomes ``raw``, because the text parsers read ``raw`` as a string.

Every type here is also an HTTP source type (``REGISTERED_SOURCE_TYPES``);
``test_port_source_type.py`` checks that too, so a text parser cannot be
reachable over a syslog port and refused over HTTP without anyone noticing.
"""
from __future__ import annotations

TEXT_LINE_SOURCE_TYPES: frozenset[str] = frozenset({
    "cef", "cisco_asa", "dns_query", "generic_syslog", "linux_ssh", "ruggedcom_ros", "siemens_netsyslog",
})
