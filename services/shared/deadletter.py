"""The shapes of a `<topic>.deadletter` entry, and the way back out of one.

Who writes what:

=====================  ======================================================
the runner             ``{topic, group, id, delivery_count, payload}``: a message
                       that failed more often than the redelivery cap allows
tenant gate, WS-10     ``{topic, group, reason, payload}``: refused; the group
                       that wrote it opens it itself and judges it again
the Redis bus          ``{topic, group, id, parse_error, raw}``: the entry held no
                       JSON, so there is no message to bring back
WS-2                   the original `raw.events` payload plus ``errors`` and
                       ``deadletter`` (no wrapper; it can be processed as it is)
=====================  ======================================================

`tools/dlq_peek.py --requeue` puts a wrapper back on its topic **as a wrapper**,
and :func:`open_requeued`, called by the runner before anything else, opens it
for the one group it names. Not unwrapping in the tool has a reason: the topic
goes to every consumer group, and the others have already processed the message.
A second delivery is not harmless there (cg-webhook would send the webhook
again; WS-4 would score the event in a window that has moved on and could raise
or re-score alerts; WS-8 and WS-9 would take it in once more).

It opens no way past a check. The handler gets the inner message and applies
every check it applies to any message (tenant allow-list, sender signature,
schema). The shape is only recognised at the top level of a bus message, which
no open intake lets a sender control: WS-1 builds it, sender data sits under
``raw``. Who can write to the bus directly could send the inner message itself.
"""
from __future__ import annotations

from typing import Any

FAILED_KEYS = frozenset({"topic", "group", "id", "delivery_count", "payload"})
REFUSED_KEYS = frozenset({"topic", "group", "reason", "payload"})
UNREADABLE_KEYS = frozenset({"topic", "group", "id", "parse_error", "raw"})
WS2_STAGE = "ws2-normalization"
#: :func:`open_requeued`'s answer for a message that is addressed to another group.
NOT_FOR_THIS_GROUP = object()


def failed_entry(topic: str, group: str, msg_id: str, delivery_count: int, payload: Any) -> dict:
    """The runner's dead letter for a message past the redelivery cap."""
    return {"topic": topic, "group": group, "id": msg_id, "delivery_count": delivery_count, "payload": payload}


def is_ws2_entry(payload: Any) -> bool:
    note = payload.get("deadletter") if isinstance(payload, dict) else None
    return isinstance(note, dict) and note.get("stage") == WS2_STAGE and "errors" in payload


def is_unreadable(topic: str, payload: Any) -> bool:
    return isinstance(payload, dict) and payload.keys() == UNREADABLE_KEYS and payload.get("topic") == topic


def _is_wrapper(topic: str, payload: Any) -> bool:
    return (isinstance(payload, dict) and payload.get("topic") == topic and isinstance(payload.get("group"), str)
            and (payload.keys() == FAILED_KEYS or payload.keys() == REFUSED_KEYS))


def innermost(topic: str, payload: Any) -> dict | None:
    """The wrapper directly around the message, or None when there is none.

    Entries can be wrapped more than once: until 2026-12 the tool put wrappers
    back that nobody opened, and a consumer that failed on one had it wrapped
    again (or, in WS-2, annotated). The innermost wrapper names the group that
    failed on the message itself; the outer ones only failed on a wrapper."""
    found = None
    while True:
        if is_ws2_entry(payload):
            bare = {k: v for k, v in payload.items() if k not in ("errors", "deadletter")}
            payload = bare if _is_wrapper(topic, bare) else payload
        if not _is_wrapper(topic, payload):
            return found
        found = payload
        payload = payload["payload"]


def open_requeued(topic: str, group: str, payload: Any) -> Any:
    """What ``group`` is to process for ``payload``: the payload itself when it is
    no wrapper, the message inside when this group had failed on it, or
    :data:`NOT_FOR_THIS_GROUP` (acknowledge, do nothing). A refused entry of this
    group is handed on closed: the gate, and WS-10, open and count it."""
    entry = innermost(topic, payload)
    if entry is None:
        return payload
    if entry["group"] != group:
        return NOT_FOR_THIS_GROUP
    return entry["payload"] if entry.keys() == FAILED_KEYS else entry
