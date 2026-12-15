"""The deployment's tenants: one allow-list the services share (owner decision
2026-12-15, ADR-013 follow-up: an allow-list, not a numeric tenant cap).

Source, first match wins:

1. ``FENGARDE_TENANTS``: comma-separated tenant ids, an override for a single
   host or a test.
2. The file ``FENGARDE_TENANTS_FILE``, by default ``allowed-tenants.txt`` in
   ``contracts/tenants/`` (the directory of the per-tenant rule files, the
   ``tenants-config`` volume in Compose): one tenant id per line, ``#``
   starts a comment.
3. Neither: ``default`` plus ``TENANT_ID`` when it is set (the tenant the
   collectors stamp), so the zero-config demo and a single renamed tenant work
   without a file.

The per-tenant rule files (``<tenant>.yml``) are not the list: a tenant with
no rule file gets every global rule, so their presence cannot mean "known
tenant" (contracts/tenants/README.md).

Every id must pass ``shared.envelope.valid_tenant_id``. A bad entry, or a file
or variable that names no tenant, is an error (:class:`TenantListError`), never
a silently smaller or larger list. Today ws10-sealer reads it (unknown tenants
are dead-lettered before any log is opened); ws3 and ws4 can read the same
list later.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Mapping

from shared.envelope import valid_tenant_id

ENV_LIST = "FENGARDE_TENANTS"                # comma-separated; set but naming nobody = unset
ENV_FILE = "FENGARDE_TENANTS_FILE"
FILE_NAME = "allowed-tenants.txt"
DEFAULT_TENANT = "default"
MAX_TENANTS = 10_000                       # a list is read whole; this bounds a broken file
MAX_FILE_BYTES = 1024 * 1024


class TenantListError(ValueError):
    """The tenant list cannot be used; the message says where and why."""


def default_file() -> Path:
    """`contracts/tenants/allowed-tenants.txt` beside the services: the repo
    layout (services/shared -> repo root) or the image layout (/app/shared
    -> /app)."""
    here = Path(__file__).resolve().parent
    for base in (here.parent.parent, here.parent):
        cand = base / "contracts" / "tenants"
        if cand.is_dir():
            return cand / FILE_NAME
    return here.parent.parent / "contracts" / "tenants" / FILE_NAME


def _check(ids: list[str], where: str) -> frozenset[str]:
    bad = [t for t in ids if not valid_tenant_id(t)]
    if bad:
        raise TenantListError(f"{where}: not a valid tenant id: {bad[0][:64]!r}"
                              f"{f' (and {len(bad) - 1} more)' if len(bad) > 1 else ''}")
    if not ids:
        raise TenantListError(f"{where} names no tenant")
    if len(set(ids)) > MAX_TENANTS:
        raise TenantListError(f"{where} names more than {MAX_TENANTS} tenants")
    return frozenset(ids)


def parse_file(text: str, where: str) -> frozenset[str]:
    ids = []
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip()
        if entry:
            ids.append(entry)
    return _check(ids, where)


def _read(path: Path) -> bytes:
    """The file's bytes; FileNotFoundError passes through, anything else
    unusable is a TenantListError."""
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_BYTES + 1)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise TenantListError(f"{path}: unreadable ({exc})") from None
    if len(data) > MAX_FILE_BYTES:
        raise TenantListError(f"{path} is larger than {MAX_FILE_BYTES} bytes")
    return data


class TenantAllowList:
    """The allowed tenant ids, re-read when the file changes (:meth:`refresh`)."""

    def __init__(self, env: Mapping[str, str] | None = None):
        self._env = dict(os.environ if env is None else env)
        self._stamp: str | None = None
        self.path: Path | None = None
        self.stale: str | None = None        # why the file in place is not the list in use (None: it is)
        self.tenants, self.source = self._load()

    def _load(self) -> tuple[frozenset[str], str]:
        listed = [t.strip() for t in self._env.get(ENV_LIST, "").split(",") if t.strip()]
        if listed:                                   # set but naming nobody counts as unset
            self.path = None
            return _check(listed, ENV_LIST), ENV_LIST
        configured = bool(self._env.get(ENV_FILE))
        path = Path(self._env.get(ENV_FILE) or default_file())
        self.path = path
        try:
            data = _read(path)
        except FileNotFoundError:
            if configured:
                raise TenantListError(f"{ENV_FILE} names {path}, which does not exist "
                                      f"(unset {ENV_FILE} to use the built-in default)") from None
            self._stamp = None
            ids = [DEFAULT_TENANT]
            extra = self._env.get("TENANT_ID", "").strip()
            if extra and extra != DEFAULT_TENANT:
                ids.append(extra)
            return _check(ids, "the built-in default (default, TENANT_ID)"), "default"
        self._stamp = hashlib.sha256(data).hexdigest()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise TenantListError(f"{path}: unreadable ({exc})") from None
        return parse_file(text, str(path)), str(path)

    def allows(self, tenant_id: str) -> bool:
        return tenant_id in self.tenants

    def refresh(self) -> bool:
        """Re-read the file if it appeared or its content changed (compared by
        hash, so a same-size edit within the mtime granularity is seen);
        returns True if the list changed. Raises TenantListError and keeps
        the old list when the new file is not usable, and when a file that
        was loaded has gone away: the built-in default applies only when no
        file was ever read, never as a silently smaller list."""
        if self.source == ENV_LIST or self.path is None:
            return False
        try:
            stamp: str | None = hashlib.sha256(_read(self.path)).hexdigest()
        except FileNotFoundError:
            stamp = None
        except TenantListError:
            stamp = "unreadable"
        if stamp == self._stamp:
            return False
        if stamp is None and self.source != "default":
            self._stamp = None               # report it once; the file coming back is a change again
            self.stale = f"{self.path} is gone"
            raise TenantListError(f"{self.path} is gone; keeping the previous list of {len(self.tenants)} "
                                  "tenants (restore the file)")
        try:
            tenants, source = self._load()
        except TenantListError as exc:
            self._stamp = stamp              # report a bad file once, not on every tick
            self.stale = str(exc)
            raise
        changed = tenants != self.tenants
        self.tenants, self.source, self.stale = tenants, source, None
        return changed
