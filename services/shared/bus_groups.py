"""Which consumer groups read which topic (Contract B).

``trim_acked`` (``shared/bus.py``) deletes what every reader has finished with. The
groups registered on a stream are not enough to know that: a service that has not
started yet has no group there, and what is deleted before it registers is lost to it
without a trace. So the clean-up waits until every group listed here is registered.

The table is the one in ``contracts/bus-topics.md`` ("Consumer groups the clean-up
waits for"); ``test_bus_trim_acked.py`` compares the two, and checks that every group
name used in service code is known here. A topic that is not listed (a test's own, a
dead-letter stream) has no expected group.
"""
from __future__ import annotations

import os
from typing import Iterable

EXPECTED_GROUPS: "dict[str, tuple[str, ...]]" = {
    "raw.events": ("cg-normalize",),
    "normalized.events": ("cg-index", "cg-detect"),
    "scored.events": ("cg-index",),
    "ai.requests": ("cg-ai",),
    "ai.results": ("cg-index",),
    "alerts": ("cg-index", "cg-correlate", "cg-entity"),
    "incidents": ("cg-index",),
    "entity.updates": ("cg-index", "cg-entity-self"),
    "incident.members": ("cg-index",),
    "incident.graph": ("cg-index",),
    "assets.updates": ("cg-inventory",),
    "seal.leaves": ("cg-seal",),
    "seal.checkpoints": ("cg-index",),
    "seal.catchup": ("cg-seal-catchup",),
    "seal.receipts": ("cg-index",),
}

#: Groups that only some installations run. The service that starts one says so to the
#: clean-up itself (``also_expected``): WS-3 does when webhooks are configured.
OPTIONAL_GROUPS = ("cg-webhook",)

#: Comma-separated groups this installation does not run on purpose. The clean-up
#: neither waits for them nor keeps anything for them, even if they are registered
#: from an earlier run: what they have not read is deleted. Without it, the topics of
#: a service that is switched off are kept (and the clean-up warns).
OFF_ENV = "BUS_GROUPS_OFF"


def declared_off() -> "set[str]":
    return {g.strip() for g in os.getenv(OFF_ENV, "").split(",") if g.strip()}


def unknown_off() -> "list[str]":
    """Names in ``BUS_GROUPS_OFF`` that no topic knows (a typing mistake has no effect)."""
    known = {g for groups in EXPECTED_GROUPS.values() for g in groups} | set(OPTIONAL_GROUPS)
    return sorted(declared_off() - known)


def expected_groups(topic: str, also_expected: Iterable[str] = ()) -> "tuple[str, ...]":
    return (*EXPECTED_GROUPS.get(topic, ()), *also_expected)


def all_off(topic: str, also_expected: Iterable[str] = ()) -> bool:
    """True when ``topic`` has expected groups and every one of them is declared off."""
    expected = expected_groups(topic, also_expected)
    return bool(expected) and set(expected) <= declared_off()


def missing_groups(topic: str, registered: Iterable[str], also_expected: Iterable[str] = ()) -> "list[str]":
    """Expected groups of ``topic`` that are neither registered nor declared off."""
    skip = set(registered) | declared_off()
    return [g for g in expected_groups(topic, also_expected) if g not in skip]
