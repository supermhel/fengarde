"""WS-10 sealer core (ADR-013 WP-2a): per-tenant logs, the checkpoint policy,
and signing through a key map. No bus wiring: which topics feed it and what it
publishes is WP-2b, after the owner accepts ADR-013's derived points.

- One signing key per deployment (owner answer 2). The tenant -> key map has a
  single default entry today; a per-tenant entry later needs no format change,
  because every checkpoint names its `key_id`.
- A checkpoint is cut every `CHECKPOINT_EVERY_MS` (60 s) or every
  `CHECKPOINT_EVERY_LEAVES` (10,000) new leaves, whichever comes first, and
  only when a tenant has new leaves (ADR-013 decision 2).
- The clock is passed in (`now_ms`), never read here, so policy and tests are
  deterministic.
- With a second copy of the tail records (`copy`, ADR-013 Amendment 4) a start
  compares every log with both places before it changes anything, and each new
  record goes to the copy's writer (`tail_copy.py`).
"""
from __future__ import annotations

import threading
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, NamedTuple, Protocol

from shared import seal_state, sealing
from shared.tail_record import RecordRefused

import insecure_test_signer
import log_store
import tail_copy
import tail_file

CHECKPOINT_EVERY_MS = 60_000
CHECKPOINT_EVERY_LEAVES = 10_000
MAX_VERDICTS = 100                # logs that one message names


class Signer(Protocol):
    """Holds one private key. `key_id` is `shared.sealing.key_id(public key)`."""

    key_id: str

    def sign(self, body: bytes) -> bytes: ...


class KeyMap:
    """tenant -> signer, and key_id -> verify. One deployment key today."""

    def __init__(self, default: Signer, verify: log_store.VerifyFn, per_tenant: dict[str, Signer] | None = None):
        self.default = default
        self.per_tenant = dict(per_tenant or {})
        self.verify = verify

    def signer_for(self, tenant_id: str) -> Signer:
        return self.per_tenant.get(tenant_id, self.default)

    def knows(self, key_id: str) -> bool:
        """Whether a signature with this key can be checked: the key of a signer, or
        one that the object behind `verify` holds (`TrustedKeys`)."""
        if key_id in {s.key_id for s in (self.default, *self.per_tenant.values())}:
            return True
        contains = getattr(getattr(self.verify, "__self__", None), "__contains__", None)
        return contains is not None and bool(contains(key_id))


class TickResult(NamedTuple):
    """What one `Sealer.tick` did: the checkpoints it wrote, and the error of
    each tenant that failed (tenant id -> exception)."""

    checkpoints: list[dict]
    errors: dict[str, Exception]


class TestSignerRefused(RuntimeError):
    """The sealer was given a test-only signer without the explicit test flag."""


class NotVouched(RuntimeError):
    """A checkpoint was asked for on a log that was opened fast and has not
    passed its full verify yet (`TenantLog.vouched`)."""


def _is_test_signer(signer: object) -> bool:
    return isinstance(signer, insecure_test_signer.InsecureTestSigner) or bool(getattr(signer, "test_only", False))


class Sealer:
    """The deployment's sealer: one `TenantLog` per tenant under `root`.

    Startup: every tenant log already under `root` is opened and verified at
    construction (`open_all`), and if any one fails the constructor raises, so
    the sealer does not start on a log it cannot vouch for. Leaves recovered
    without a covering checkpoint are due at once, so the next `tick` covers
    them even if that tenant stays quiet.

    Deferred verify (`defer_verify=True`, the service; owner decision
    2026-12-15): `open_all` opens each log fast instead (`TenantLog`, fast
    open), so the sealer takes leaves at once. A log opened that way is not
    vouched for: `tick` skips it and `checkpoint` refuses it until the
    service's background verify has passed (`TenantLog.verify_files`). A new
    tenant and a `reopen` always open in full.

    Test-signer guard: a signer marked test-only (`InsecureTestSigner`, or any
    signer with `test_only = True`) is refused unless `allow_test_signer=True`
    (the bool) is passed. It is a deny-list on that marker, not proof that a
    signer is real: the production allow-list (`Ed25519Signer` only, and
    `TrustedKeys.verify` as the verify function) is WP-2b's `main.py`."""

    def __init__(self, root: Path, keys: KeyMap, *, every_ms: int = CHECKPOINT_EVERY_MS,
                 every_leaves: int = CHECKPOINT_EVERY_LEAVES, allow_test_signer: bool = False,
                 defer_verify: bool = False, copy: Path | None = None, copy_threaded: bool = True):
        if every_ms <= 0 or every_leaves <= 0:
            raise ValueError("checkpoint intervals must be positive")
        test_signers = [s for s in [keys.default, *keys.per_tenant.values()] if _is_test_signer(s)]
        if test_signers and allow_test_signer is not True:
            raise TestSignerRefused(
                f"refusing to seal with a test-only signer ({insecure_test_signer.LABEL}); "
                "pass allow_test_signer=True in tests only")
        self.allow_test_signer = allow_test_signer is True
        self.root = Path(root)
        self.keys = keys
        self.every_ms = every_ms
        self.every_leaves = every_leaves
        self.defer_verify = defer_verify is True
        self.store_kind = log_store.STORE_KIND
        self.warning = log_store.WARNING
        self._logs: dict[str, log_store.TenantLog] = {}
        # tenant -> what its log held when `reopen` dropped it, until it is open again
        self._held: dict[str, log_store.Kept] = {}
        # tenant -> time of the first leaf not yet covered by a checkpoint
        self._pending_since: dict[str, int] = {}
        # tenant -> time of the first catch-up line not yet applied (ADR-013 Amendment 1)
        self._catchup_since: dict[str, int] = {}
        # Held by whoever uses the logs: the service's two threads, and the copy's writer while it compares.
        self.lock = threading.Lock()
        self.copy = Path(copy) if copy is not None else None
        self._copy_threaded = copy_threaded
        self._writer: tail_copy.CopyWriter | None = None
        self.copy_notes: list[tuple[str, str]] = []      # tenant -> how its two records differed at the start
        try:
            self.open_all()
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        """Close the file each open log keeps open (`tail.sig`), and the copy's."""
        for log in self._logs.values():
            log.close()
        if self._writer is not None:
            self._writer.close()

    def open_all(self) -> list[str]:
        """Open and verify every tenant log under `root`; returns the tenant ids.
        Raises `log_store.LogIntegrityError` if any log fails, so the caller
        must not start consuming. An entry that looks like a tenant directory
        but is not one (upper-case hex, or a file) is refused too: on a
        case-sensitive file system that tenant would otherwise get a fresh,
        empty log. Every other entry is listed in `skipped_entries`.

        The store's marker (ADR-013 Amendment 3, `tail_file.MARKER`) is checked
        before any log is opened, and written for a new store.

        With a copy (Amendment 4, A3) the order is: its place, all of it, the
        marker, each log, then the marker `ready`, then the store's `copy.mark`."""
        self.skipped_entries: list[str] = []
        self.root.mkdir(parents=True, exist_ok=True)
        in_copy: dict[str, list[bytes] | None] = {}
        same_device = False
        if self.copy is not None:
            same_device = tail_copy.check_place(self.root, self.copy)
            in_copy = tail_copy.read_all(self.copy, tail_copy.ANSWER_S)
        elif tail_copy.store_has_mark(self.root):
            raise tail_copy.CopyNotAvailable(
                f"{self.root / tail_copy.MARK} says that this store has a second copy, but SEAL_COPY_DIR is not set "
                "(INTERFACE.md, The second copy)", "Put the setting back and start again")
        found = []
        for d in sorted(self.root.iterdir()):
            if d.name in (tail_file.MARKER, tail_copy.MARK):
                continue
            if not log_store.is_tenant_dir_name(d.name):
                if log_store.is_tenant_dir_name(d.name.lower()):
                    raise log_store.LogIntegrityError(
                        f"{d} looks like a tenant directory but its name is not lower-case hex")
                self.skipped_entries.append(d.name)
                continue
            if not d.is_dir():
                raise log_store.LogIntegrityError(f"{d} has a tenant directory's name but is not a directory")
            tid = log_store.read_tenant_id(d)
            if tid is not None:
                found.append(tid)
        if self.copy is not None:
            return self._open_with_copy(self.copy, found, in_copy, same_device)
        tail_file.check_open_files(len(found))
        self._check_marker(found)
        for tid in found:
            if tid not in self._logs:
                self._open(tid, fast=self.defer_verify)
        return found

    # --- a start with a second copy (ADR-013 Amendment 4, A3) -----------------------
    def _open_with_copy(self, copy: Path, found: list[str], in_copy: dict[str, list[bytes] | None],
                        same_device: bool) -> list[str]:
        """Every log that is in the store or in the copy. All but one are compared
        without a write first, so that a refused start leaves both places as they
        were: A3 says so of the refused log only, but the others would be repaired
        and written by then. The last one needs no such pass, because its own open
        writes nothing before it has passed."""
        bad: dict[str, str] = {}
        for name in sorted(set(in_copy) - {log_store.tenant_dir(self.root, t).name for t in found}):
            slots = in_copy[name]
            if slots is None:
                continue
            try:
                found.append(tail_copy.tenant_of(name, slots))
            except log_store.CopyMismatch as exc:
                bad[name] = str(exc)
        tail_file.check_open_files(len(found), places=2)
        exact = self._marker_with_copy(found, any(in_copy.values()))
        pairs: dict[str, tail_copy.Pair] = {}
        todo = [t for t in found if t not in self._logs]

        def compared(tenant: str, **kw: Any) -> log_store.TenantLog | None:
            """The log, opened (`dry` or not), or None with the verdict in `bad`."""
            try:
                return tail_copy.open_compared(self._log, self.root, tenant, pairs[tenant], exact=exact,
                                               fast=self.defer_verify, **kw)
            except log_store.CopyMismatch as exc:
                bad[tenant] = str(exc)
            except log_store.LogIntegrityError as exc:
                raise self._inexact(exc) if exact else exc
            return None
        for t in todo:
            try:
                name = log_store.tenant_dir(self.root, t).name
                pairs[t] = tail_copy.compare(self.root, t, in_copy.get(name), self.keys)
            except log_store.CopyMismatch as exc:
                bad[t] = str(exc)
        for t in todo[1:] + todo[:1]:
            if t in pairs and (t != todo[0] or bad):
                compared(t, dry=True)
        if not bad:
            if self._writer is None:
                self._writer = tail_copy.CopyWriter(copy, self._copy_not_earlier, threaded=self._copy_threaded)
                self._writer.same_device = same_device
            for t in todo:
                if (in_the_copy := pairs[t].copy) is not None:
                    self._writer.compared(t, in_the_copy)
                log = compared(t)
                if log is None:
                    break                        # the first one: nothing was written yet
                self._logs[t] = log
                self.copy_wait([t])
                if note := pairs[t].note():
                    self.copy_notes.append((t, note))
        if bad:
            shown = list(bad.values())[:MAX_VERDICTS]
            more = f"; and {len(bad) - len(shown)} more" if len(bad) > len(shown) else ""
            raise log_store.CopyMismatch(f"{log_store.COPY_VERDICT}: {'; '.join(shown)}{more}")
        if tail_file.read_marker(self.root) is None:
            tail_file.write_marker(self.root, tail_file.READY)
        if not tail_copy.store_has_mark(self.root):
            tail_copy.write_mark(self.root)
        return found

    def _marker_with_copy(self, tenants: list[str], records_in_copy: bool) -> bool:
        """Rows 6 to 8, only read here: whether every log must hold exactly what the
        record that counts says."""
        if self._marker_ready():
            return False
        dirs = [log_store.tenant_dir(self.root, t) for t in tenants]
        if records_in_copy or any(tail_file.exists(d) for d in dirs):
            return True
        self._no_entries(dirs)
        return False

    def _copy_not_earlier(self, tenant_id: str, found: seal_state.Found) -> str | None:
        """For the copy's writer, in its thread: why a record it found there is not an
        earlier state of the open log. Takes the lock, so nobody may wait for the
        writer while holding it. An `OSError`: ask again later."""
        with self.lock:
            log = self._logs.get(tenant_id)
            if log is None or log.poisoned:
                raise OSError(f"the log of tenant {tenant_id!r} waits to be opened again, so the copy cannot be compared")
            try:
                seal_state.newest([found.raw], tenant_id, self.store_kind, self.keys.verify)
            except RecordRefused as exc:
                return str(exc)
            return log.why_not_earlier(found.record.held)

    def copy_wait(self, tenants: Iterable[str], spent_s: float = 0.0) -> float:
        """Wait until the copy has the newest record of these tenants, or they are
        behind. Before anything about them goes to the bus, and never with the
        lock held. Returns how long it took; `spent_s` is what the same batch has
        waited before, because the limit is one for all of it."""
        return self._writer.wait(tenants, spent_s) if self._writer is not None else 0.0

    def copy_info(self) -> dict[str, Any]:
        """The state of the copy; empty without the setting."""
        return self._writer.info() if self._writer is not None else {}

    def copy_remind(self) -> None:
        if self._writer is not None:
            self._writer.remind()

    def _check_marker(self, tenants: list[str]) -> None:
        """Whether this store's logs may be opened (ADR-013 Amendment 3, Part 3)."""
        if self._marker_ready():
            return
        dirs = [log_store.tenant_dir(self.root, t) for t in tenants]
        if any(tail_file.exists(d) for d in dirs):
            for t in tenants:
                try:
                    self._log(t, fast=self.defer_verify, dry=True, exact=True)
                except log_store.LogIntegrityError as exc:
                    raise self._inexact(exc) from None
        else:
            self._no_entries(dirs)
        tail_file.write_marker(self.root, tail_file.READY)

    def _marker_ready(self) -> bool:
        """True for `ready`, False without a marker; anything else is refused."""
        state = tail_file.read_marker(self.root)
        where = self.root / tail_file.MARKER
        if state == tail_file.READY:
            return True
        if state == tail_file.ACCEPTING:
            raise log_store.LogIntegrityError(
                f"{where} says that `main.py --accept-unsigned` did not finish on this store. Run it again only if you "
                "started it yourself (INTERFACE.md, The signed tail)")
        if state is not None:
            raise log_store.LogIntegrityError(f"{where} is not the marker WS-10 writes there")
        return False

    def _inexact(self, exc: log_store.LogIntegrityError) -> log_store.LogIntegrityError:
        return log_store.LogIntegrityError(
            f"{self.root / tail_file.MARKER} is missing although logs have tail records, and not every log holds exactly "
            f"what its record says: an older WS-10 may have run on this store ({exc})")

    @staticmethod
    def _no_entries(dirs: Sequence[Path]) -> None:
        if any(log_store.entries(d) for d in dirs):
            raise log_store.LogIntegrityError(
                "the store holds logs without a signed tail record. Either WS-10 was upgraded and this store needs "
                "`main.py --accept-unsigned` once, or the records were removed: only you know which (INTERFACE.md, "
                "The signed tail)")

    def _signer(self, tenant_id: str) -> Signer:
        """The signer for a tenant's checkpoints and tail records, behind the
        test-signer guard (`keys` can be swapped after __init__)."""
        signer = self.keys.signer_for(tenant_id)
        if _is_test_signer(signer) and not self.allow_test_signer:
            raise TestSignerRefused(f"refusing to sign with a test-only signer ({insecure_test_signer.LABEL})")
        return signer

    def _log(self, tenant_id: str, **kw: Any) -> log_store.TenantLog:
        writer = self._writer
        if writer is not None:
            kw["on_record"] = lambda raw: writer.submit(tenant_id, raw)
        return log_store.TenantLog(self.root, tenant_id, self.keys.verify, lambda: self._signer(tenant_id), **kw)

    def _open(self, tenant_id: str, *, fast: bool = False) -> log_store.TenantLog:
        """Open a log from disk. One dropped by `reopen` must still hold what
        it held then, also when the open after it failed and is tried again."""
        log = self._log(tenant_id, fast=fast, kept=self._held.get(tenant_id))
        self._logs[tenant_id] = log
        self._held.pop(tenant_id, None)
        return log

    def tenant(self, tenant_id: str) -> log_store.TenantLog:
        """The tenant's open log. Without one, this creates it: every log under
        `root` was opened at construction, so one that lies there now is
        refused (`log_store.refuse_existing_log`). A log dropped by `reopen`
        (`_held`) is opened again."""
        log = self._logs.get(tenant_id)
        if log is not None:
            return log
        if tenant_id not in self._held:
            tail_file.check_open_files(len({*self._logs, *self._held}) + 1,     # those that wait for a reopen too
                                       places=2 if self._writer is not None else 1)
            log_store.refuse_existing_log(self.root, tenant_id, self.keys.verify)
        return self._open(tenant_id)

    def open_log(self, tenant_id: str) -> log_store.TenantLog | None:
        """The tenant's open log, or None; never opens one."""
        return self._logs.get(tenant_id)

    def tenants(self) -> list[str]:
        """The tenant ids of every open log, sorted."""
        return sorted(self._logs)

    def awaiting_reopen(self) -> list[str]:
        """The tenants `reopen` dropped whose log is not open again, sorted.
        Safe to read without the service lock."""
        return sorted(t for t in list(self._held) if t not in self._logs)

    def reopen(self, tenant_id: str) -> log_store.TenantLog:
        """Drop a tenant's in-memory log and open it again from disk, which
        re-reads and re-verifies it: the only way past `LogPoisoned`. Raises
        `log_store.LogIntegrityError` if the stored log no longer verifies, and
        `log_store.LogChanged` (one of them) if it no longer holds what the
        dropped log had fsynced; the tenant then has no open log, and the next
        use tries again, with the same comparison."""
        old = self._logs.get(tenant_id)
        if old is not None:                      # noted before it is dropped: `awaiting_reopen` never misses it
            self._held[tenant_id] = old.kept()
            del self._logs[tenant_id]
            old.close()
        self._pending_since.pop(tenant_id, None)
        self._catchup_since.pop(tenant_id, None)
        return self.tenant(tenant_id)

    def append(self, tenant_id: str, leaf_inputs: list[bytes], now_ms: int) -> list[int]:
        """Append leaves by their inputs (from `shared.sealing.raw_leaf_input`
        or `doc_leaf_input`); returns their leaf indexes."""
        log = self.tenant(tenant_id)
        indexes = log.append([sealing.leaf_hash(x) for x in leaf_inputs], inputs=list(leaf_inputs))
        if indexes and self.pending(tenant_id) == len(indexes):
            self._pending_since[tenant_id] = now_ms
        return indexes

    def pending(self, tenant_id: str) -> int:
        """Leaves not yet covered by a checkpoint."""
        log = self.tenant(tenant_id)
        last = log.last_checkpoint
        return log.size - (last["tree_size"] if last else 0)

    def add_catchup(self, tenant_id: str, records: list[tuple[int, bytes]], now_ms: int) -> list[str]:
        """The gap-free catch-up into an open tenant log (`TenantLog.add_catchup`).
        The lines it accepts are applied by the next checkpoint, due one
        interval after the first of them, like new leaves."""
        log = self.tenant(tenant_id)
        out = log.add_catchup(records)
        if "accepted" in out:
            self._catchup_since.setdefault(tenant_id, now_ms)
        return out

    def due(self, tenant_id: str, now_ms: int) -> bool:
        n = self.pending(tenant_id)
        if n == 0:
            log = self.tenant(tenant_id)
            if not log.catchup_unapplied():
                return False
            since = self._catchup_since.get(tenant_id)
            return since is None or now_ms - since >= self.every_ms
        if n >= self.every_leaves:
            return True
        # Leaves recovered from disk after a restart have no in-memory start
        # time: they count as due at once, so they are covered promptly.
        since = self._pending_since.get(tenant_id)
        return since is None or now_ms - since >= self.every_ms

    def checkpoint(self, tenant_id: str, now_ms: int, kind: str = "regular") -> dict:
        """Sign and persist a checkpoint over the leaves appended so far, at most
        `seal_index.MAX_CHECKPOINT_LEAVES` new ones. What it leaves is due at once."""
        log = self.tenant(tenant_id)
        if not log.vouched:
            raise NotVouched(f"tenant {tenant_id!r}: the log was opened fast and its full verify has not passed; "
                             "no checkpoint is signed before it does")
        last = log.last_checkpoint
        # A checkpoint never goes back in time, even if the host clock does.
        time_ms = max(now_ms, last["time_ms"]) if last else now_ms
        signer = self._signer(tenant_id)
        prep = log.prepare_checkpoint()
        if prep is None:
            size, root = log.size, log.log.root()
        else:
            assert prep.root is not None
            size, root = prep.tree_size, prep.root
        fields = dict(tenant_id=tenant_id, kind=kind, store=self.store_kind, tree_size=size,
                      root_hash=root.hex(), time_ms=time_ms, key_id=signer.key_id)
        if prep is None:
            body = sealing.checkpoint_body(**fields)
        else:   # ADR-013 Amendment 1: the per-document map under the signature
            body = sealing.checkpoint_body_v2(**fields, map_root=prep.delta.root_hash.hex(),
                                              map_size=prep.delta.size, map_from=prep.map_from)
        rec = log.write_checkpoint(body, signer.sign(body), prep)
        self._pending_since.pop(tenant_id, None)
        self._catchup_since.pop(tenant_id, None)
        return rec

    def backlog(self, tenant_id: str) -> bool:
        """A checkpoint left enough for a full one, or catch-up lines."""
        return self.pending(tenant_id) >= self.every_leaves or self.tenant(tenant_id).catchup_unapplied()

    def tick(self, now_ms: int) -> TickResult:
        """Cut every checkpoint that is due. Each tenant runs on its own: one
        that fails (a poisoned log, an I/O error, a refused write) is reported
        in `errors` and does not stop the tenants after it, and every
        checkpoint written in this tick is returned in `checkpoints`. A log
        not vouched for yet is skipped (it is not an error)."""
        result = TickResult([], {})
        for t in sorted(self._logs):
            if not self._logs[t].vouched:
                continue
            try:
                if self.due(t, now_ms):
                    result.checkpoints.append(self.checkpoint(t, now_ms))
            except Exception as exc:  # noqa: BLE001 -- reported per tenant, never swallowed
                result.errors[t] = exc
        return result
