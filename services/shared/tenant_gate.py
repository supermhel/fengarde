"""The tenant allow-list applied to bus consumers (ws3-indexer, ws4-detection).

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

A message of an unlisted tenant goes to `<topic>.deadletter` in ws10's shape
(`{topic, group, reason, payload}`). Nothing is kept per tenant id.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable, Mapping

from shared.envelope import valid_tenant_id
from shared.log import get_logger
from shared.tenant_allowlist import ENV_FILE, ENV_LIST, TenantAllowList, TenantListError

REASON = "tenant_id is not on the deployment's tenant allow-list"   # ws10-sealer's text
LOG_PER_MIN = 10          # error lines a minute for unlisted tenants
REFRESH_S = 5.0           # how often the list file is looked at, at most
_WRAPPER_KEYS = frozenset({"topic", "group", "reason", "payload"})


class TenantGate:
    """One per service; shared by its consumer threads."""

    def __init__(self, service: str, env: Mapping[str, str] | None = None, *,
                 refresh_s: float = REFRESH_S, clock: Callable[[], float] = time.monotonic,
                 log: Any = None):
        """Raises :class:`TenantListError` when a configured list is unusable."""
        source = os.environ if env is None else env
        # TENANT_ID is left out: it only feeds the built-in default, which is not
        # enforced here, so a malformed value must not stop the service.
        self.tenants = TenantAllowList({k: source[k] for k in (ENV_LIST, ENV_FILE) if k in source})
        self.refresh_s = refresh_s
        self.clock = clock
        self.log = log if log is not None else get_logger(service)
        self._lock = threading.Lock()
        self._next_refresh = clock() + refresh_s
        self._log_window: tuple[float, int] = (clock(), 0)
        self.deadlettered = 0
        self.list_errors = 0
        if self.enforcing:
            self.log.info("tenant allow-list enforced", source=self.tenants.source,
                          tenants=len(self.tenants.tenants))
        else:
            self.log.warn("no tenant allow-list is configured: enforcement is OFF and every tenant is processed "
                          "(set FENGARDE_TENANTS, or FENGARDE_TENANTS_FILE, or create allowed-tenants.txt)")

    @property
    def enforcing(self) -> bool:
        return self.tenants.source != "default"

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
        """False only for a well-formed tenant id that an enforced list does not
        name. A missing or malformed value is the caller's to handle as before."""
        with self._lock:
            self._refresh()
            if not self.enforcing or not isinstance(tenant, str):
                return True
            if tenant != "default" and not valid_tenant_id(tenant):
                return True
            return self.tenants.allows(tenant)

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
        if self.allows(tenant):
            return payload
        bus.produce(f"{topic}.deadletter", key=tenant[:128],
                    payload={"topic": topic, "group": group, "reason": REASON, "payload": payload})
        self._count(topic, tenant)
        return None

    def _count(self, topic: str, tenant: str) -> None:
        with self._lock:
            self.deadlettered += 1
            now = self.clock()
            start, lines = self._log_window
            if now - start >= 60.0:
                start, lines = now, 0
            if lines < LOG_PER_MIN:
                self.log.error("message of a tenant not on the allow-list dead-lettered; add the tenant to the "
                               "allow-list (FENGARDE_TENANTS or allowed-tenants.txt) and requeue",
                               topic=topic, tenant=ascii(tenant[:64]), total=self.deadlettered,
                               allow_list=self.tenants.source)
                lines += 1
            self._log_window = (start, lines)

    def metrics(self) -> dict:
        with self._lock:
            self._refresh()
            return {"tenant_allow_list_enforced": int(self.enforcing),
                    "tenants_allowed": len(self.tenants.tenants) if self.enforcing else 0,
                    "unknown_tenant_deadlettered": self.deadlettered,
                    "tenant_list_errors": self.list_errors,
                    "tenant_list_stale": int(self.tenants.stale is not None)}
