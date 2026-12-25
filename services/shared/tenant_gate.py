"""The tenant allow-list applied to bus consumers (ws3-indexer, ws4-detection,
ws6-inventory).

The list, its variables and their order are `shared.tenant_allowlist`'s. Two
things differ from ws10-sealer:

* **Enforced only when a list is configured** (`FENGARDE_TENANTS`, or the list
  file). The built-in default (`default` plus `TENANT_ID`) enforces nothing
  here, so an install without a list keeps processing every tenant after an
  update. One warning is logged and `tenant_allow_list_enforced` is 0.
  `TENANT_ID` therefore has no effect in this module.
* **The list is kept in memory only** (these services have no seal store). While
  a service runs, a file that is gone or unusable keeps the previous list.
  After a restart: `FENGARDE_TENANTS_FILE` naming a missing or unusable file
  refuses the start (the messages wait on the bus), and so does an unusable
  file at the default path; a file at the default path that is simply gone
  leaves enforcement off.

While a list is enforced, a message is judged by ``tenant or "default"``, as the
services resolve it, and anything the list does not name is refused: a missing
tenant is `default`, a malformed or non-string value is never listed. A refused
message goes to `<topic>.deadletter` in ws10's shape (`{topic, group, reason,
payload}`). It is dropped and counted instead when that entry would be larger
than `MAX_ENTRY_BYTES`, or the stream already holds
`FENGARDE_TENANT_DEADLETTER_MAX` entries. Nothing is kept per tenant id.
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Callable, Mapping

from shared.log import get_logger
from shared.tenant_allowlist import ENV_FILE, ENV_LIST, TenantAllowList, TenantListError

REASON = "tenant_id is not on the deployment's tenant allow-list"   # ws10-sealer's text
LOG_PER_MIN = 10          # error lines a minute for unlisted tenants
REFRESH_S = 5.0           # how often the list file is looked at, at most
ENV_MAX = "FENGARDE_TENANT_DEADLETTER_MAX"
# Entries per dead-letter stream, and the serialized size one refused message may have in it. A refused SSH
# event is about 850 bytes an entry (a full stream about 8.5 MB); at the size limit a full stream is about
# 164 MB of the homelab overlay's 768 MB of Redis.
DEFAULT_MAX = 10_000
MAX_ENTRY_BYTES = 16 * 1024
UNTENANTED = object()     # a `tenant_of` answer: this message is not judged
RECHECK_S = 5.0           # a stream's length is asked from the bus at most this often ...
RECHECK_WRITES = 500      # ... and again after this many entries of our own
_WRAPPER_KEYS = frozenset({"topic", "group", "reason", "payload"})


class TenantGate:
    """One per service; shared by its consumer threads."""

    def __init__(self, service: str, env: Mapping[str, str] | None = None, *,
                 refresh_s: float = REFRESH_S, clock: Callable[[], float] = time.monotonic,
                 log: Any = None):
        """Raises :class:`TenantListError` when a configured list is unusable."""
        source = os.environ if env is None else env
        # With the variable set, the default list can never be in use (a missing file refuses the
        # start), so the source name "default" then means a file of that name.
        self._file_configured = bool(source.get(ENV_FILE))
        # TENANT_ID is left out: it only feeds the built-in default, which is not
        # enforced here, so a malformed value must not stop the service.
        self.tenants = TenantAllowList({k: source[k] for k in (ENV_LIST, ENV_FILE) if k in source})
        self.refresh_s = refresh_s
        self.clock = clock
        self.log = log if log is not None else get_logger(service)
        self._lock = threading.Lock()
        self._next_refresh = clock() + refresh_s
        # [window start, lines in it], one for written and one for dropped messages
        self._log_windows = {True: [clock(), 0], False: [clock(), 0]}
        self.deadlettered = 0
        self.dropped = 0              # the stream was full
        self.dropped_oversize = 0     # larger than MAX_ENTRY_BYTES
        self.list_errors = 0
        # dead-letter stream -> [length as last known, when asked, own writes since]; one per gated topic
        self._streams: dict[str, list] = {}
        raw = str(source.get(ENV_MAX, "")).strip()
        self.max_entries = int(raw) if raw.isascii() and raw.isdigit() else DEFAULT_MAX
        if raw and not (raw.isascii() and raw.isdigit()):
            self.log.warn(f"{ENV_MAX} is not a whole number; using {DEFAULT_MAX}")
        if self.enforcing:
            self.log.info("tenant allow-list enforced", source=self.tenants.source,
                          tenants=len(self.tenants.tenants))
        else:
            self.log.warn("no tenant allow-list is configured: enforcement is OFF and every tenant is processed "
                          "(set FENGARDE_TENANTS, or FENGARDE_TENANTS_FILE, or create allowed-tenants.txt)")

    @property
    def enforcing(self) -> bool:
        return self._file_configured or self.tenants.source != "default"

    def _refresh(self) -> None:
        """Caller holds the lock."""
        now = self.clock()
        if now < self._next_refresh:
            return
        self._next_refresh = now + self.refresh_s
        try:
            if self.tenants.refresh():
                self.log.info("tenant allow-list changed", source=self.tenants.source,
                              tenants=len(self.tenants.tenants), enforced=self.enforcing)
        except TenantListError as exc:
            self.list_errors += 1
            self.log.error("the tenant allow-list file is not usable; keeping what was in effect",
                           error=str(exc), enforced=self.enforcing)

    def allows(self, tenant: Any) -> bool:
        """True without an enforced list. Enforced: ``tenant or "default"`` must
        be on it."""
        with self._lock:
            self._refresh()
            if not self.enforcing:
                return True
            tenant = tenant or "default"
            return isinstance(tenant, str) and self.tenants.allows(tenant)

    def admit(self, bus: Any, topic: str, group: str, payload: Any,
              tenant_of: Callable[[Any], Any], key: str | None = None) -> Any:
        """The payload to process, or None when there is nothing left to do (the
        message is to be acked). Raises when the dead-letter write fails, so the
        message stays unacked.

        An entry of this list's dead-letter shape, re-produced to its topic by
        `tools/dlq_peek.py --requeue`, is unwrapped (one level) by the group that
        wrote it and skipped by every other group that runs this gate."""
        if (isinstance(payload, dict) and set(payload) == _WRAPPER_KEYS
                and payload.get("reason") == REASON and payload.get("topic") == topic
                and isinstance(payload.get("payload"), dict)):
            if payload.get("group") != group:
                return None
            payload = payload["payload"]
        tenant = tenant_of(payload)
        if tenant is UNTENANTED or self.allows(tenant):
            return payload
        tenant = tenant or "default"
        # the key and the log line must cope with anything JSON can hold
        if isinstance(tenant, str):
            name = tenant[:128] if tenant[:128].isascii() else ascii(tenant[:128])[:128]
        else:
            name = f"<{type(tenant).__name__}>"
        stream = f"{topic}.deadletter"
        entry = {"topic": topic, "group": group, "reason": REASON, "payload": payload}
        lost = None
        if len(json.dumps(entry)) > MAX_ENTRY_BYTES:        # the bytes the bus would store
            lost = f"it is larger than {MAX_ENTRY_BYTES} bytes"
        elif not self._room(bus, stream):
            lost = f"the dead-letter stream is full ({ENV_MAX})"
        else:
            bus.produce(stream, key=name, payload=entry)
        self._count(topic, name, lost, oversize=lost is not None and lost.startswith("it is larger"))
        return None

    def _room(self, bus: Any, stream: str) -> bool:
        """Whether `stream` may take one more entry. The length is kept here and
        asked from the bus only now and then, so other writers can overshoot the
        limit by what they add in between. Raises when the bus cannot say."""
        with self._lock:
            now = self.clock()
            state = self._streams.get(stream)
            if state is None or now - state[1] >= RECHECK_S or state[2] >= RECHECK_WRITES:
                state = self._streams[stream] = [bus.depth(stream), now, 0]
            if state[0] >= self.max_entries:
                return False
            state[0] += 1
            state[2] += 1
            return True

    def _count(self, topic: str, tenant: str, lost: str | None, oversize: bool) -> None:
        with self._lock:
            if lost is None:
                self.deadlettered += 1
            elif oversize:
                self.dropped_oversize += 1
            else:
                self.dropped += 1
            window = self._log_windows[lost is None]
            now = self.clock()
            if now - window[0] >= 60.0:
                window[:] = [now, 0]
            if window[1] >= LOG_PER_MIN:
                return
            window[1] += 1
            self.log.error(
                "message of a tenant not on the allow-list dead-lettered; add the tenant to the allow-list "
                "(FENGARDE_TENANTS or allowed-tenants.txt) and requeue" if lost is None else
                f"message of a tenant not on the allow-list DROPPED, it cannot be requeued: {lost}",
                topic=topic, tenant=ascii(tenant[:64]), total=self.deadlettered,
                dropped=self.dropped + self.dropped_oversize, allow_list=self.tenants.source)

    def metrics(self) -> dict:
        with self._lock:
            self._refresh()
            return {"tenant_allow_list_enforced": int(self.enforcing),
                    "tenants_allowed": len(self.tenants.tenants) if self.enforcing else 0,
                    "unknown_tenant_deadlettered": self.deadlettered,
                    "unknown_tenant_dropped": self.dropped,
                    "unknown_tenant_dropped_oversize": self.dropped_oversize,
                    "tenant_list_errors": self.list_errors,
                    "tenant_list_stale": int(self.tenants.stale is not None)}
