"""May a message that is tried again still be written?

On some topics a message replaces the record an earlier one wrote (an incident as
it grows, an alert, an entity). A message that had to wait, because the store
refused it, can be tried again after a newer version of its record was written.
Writing it then would put the old version back.

:class:`RecordVersions` reads the topic itself: a message is *replaced* when a
newer one for the same record has been processed. With one consumer in the group
an older version is therefore only written while every newer one still waits, and
those are written after it; so the version that stays is the newest one the store
accepted. (A newer one that has not even been read yet does not count either: it
may turn out to be unwritable.) Nothing has to be remembered: it holds after a restart, too. What it
does not cover: a second consumer of the group that is writing a newer version at
that very moment.

A newer message that ended in the dead letters was not written and does not count.
One that was requeued from there (shared/deadletter.py) counts with its original
place in the topic, not with the place it was put back at.
"""
from __future__ import annotations

from typing import Any, Callable, Hashable

from shared.bus import id_order
from shared.deadletter import FAILED_KEYS, NOT_FOR_THIS_GROUP, innermost, open_requeued


class RecordVersions:
    """For one worker. ``record_of(payload)`` names the record a message replaces,
    or None. Holds an index of the topic from the oldest waiting message on, which
    :meth:`clear` drops when nothing waits any more."""

    def __init__(self, bus, topic: str, group: str, record_of: Callable[[Any], Hashable | None]) -> None:
        self.bus, self.topic, self.group = bus, topic, group
        self.record_of = record_of
        self.clear()

    def clear(self) -> None:
        self._start: str | None = None
        self._last: dict[str, str] = {}                                 # topic -> last entry read
        self._open: dict[Hashable, list[tuple[tuple, str]]] = {}        # record -> [(version, message id)]
        self._done: dict[Hashable, tuple] = {}                          # record -> newest version processed
        self._dead: set[str] = set()                                    # messages that were dead-lettered
        self.new_pass()

    def new_pass(self) -> None:
        """Look again at what has been processed. Once per pass is enough: the runner
        acknowledges at the end of one."""
        self._checked: set[Hashable] = set()

    def replaced(self, msg) -> bool:
        """Has a newer message for ``msg``'s record been processed?"""
        record, version = self._read(msg)
        if record is None:
            return False
        if self._start is None or id_order(msg.id) < id_order(self._start):
            self.clear()
            self._start = msg.id
        if record not in self._checked:
            self._look(record)
        return self._done.get(record, ()) > version

    def _look(self, record: Hashable) -> None:
        for msg in self._unread(self.topic):
            its_record, version = self._read(msg)
            if its_record is not None:
                self._open.setdefault(its_record, []).append((version, msg.id))
        for msg in self._unread(f"{self.topic}.deadletter"):
            if isinstance(msg.payload, dict) and msg.payload.keys() == FAILED_KEYS \
                    and msg.payload["group"] == self.group:
                self._dead.add(str(msg.payload["id"]))
        versions = self._open.get(record, [])
        waiting = self.bus.unprocessed(self.topic, self.group, [mid for _v, mid in versions])
        done = [v for v, mid in versions if mid not in waiting and mid not in self._dead]
        self._done[record] = max([*done, self._done.get(record, ())])
        self._open[record] = [(v, mid) for v, mid in versions if mid in waiting]
        self._checked.add(record)

    def _unread(self, topic: str):
        last = self._last.get(topic)
        for msg in self.bus.history(topic, last or self._start):
            if msg.id != last:
                self._last[topic] = msg.id
                yield msg

    def _read(self, msg) -> tuple[Hashable | None, tuple]:
        payload = open_requeued(self.topic, self.group, msg.payload)
        if payload is NOT_FOR_THIS_GROUP:
            return None, ()
        version = id_order(msg.id)
        if payload is not msg.payload:
            entry = innermost(self.topic, msg.payload)
            try:
                version = id_order(entry["id"])         # type: ignore[index]
            except (KeyError, TypeError, ValueError):   # an entry without a usable id: its place now
                pass
        return self.record_of(payload), version
