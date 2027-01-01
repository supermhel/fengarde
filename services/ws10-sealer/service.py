"""WS-10 sealer service: the bus side of the per-tenant logs (ADR-013 WP-2).

Consumes `seal.leaves` (group `cg-seal`) and produces `seal.receipts` and
`seal.checkpoints` (contracts/bus-topics.md, "Evidence sealing"). `raw.events`
is not consumed yet: raw leaves are WP-5. WS-3 produces `seal.leaves` (WP-3).

What it keeps in memory on purpose is bounded per tenant: the tree and the checkpoints stay on disk
(`tile_store`, `log_store.CheckpointIndex`), and the dedupe map holds at most
`dedupe_window` entries. A tick publishes at most `PUBLISH_MAX_PER_TICK`
checkpoints per tenant, read from the file as it goes, so a lost watermark
republishes the backlog over several ticks instead of loading it at once. The memory
for one checkpoint grows with its leaves, at most 10,000 of them (INTERFACE.md, "Capacity").

Delivery is at-least-once. The rules (the WP-2a design note, PR #264):

- **Dedupe on the leaf hash.** A leaf input is deterministic in its message, so a
  redelivered message gives the same 32-byte hash. Each tenant keeps a bounded
  map of its last `dedupe_window` leaf hashes -> leaf index, rebuilt from
  `leaves.bin` at startup and after a reopen. Duplicates inside one batch are
  dropped too. A duplicate older than the window appends a second, identical
  leaf (it cannot be told apart from a new arrival); its receipt names the new
  index, and both indexes prove the same content.
- **Ack only after fsync and the tail record.** Per batch and tenant: append, then
  `TenantLog.sync()` (fsync, then the signed tail record, ADR-013 Amendment 3),
  then publish the receipts, and only then does the handler return success, so
  the runner acks. A failure anywhere leaves the tenant's messages unacked.
- **The dedupe map holds only fsynced leaves.** A failed fsync cuts
  `leaves.bin` back to its fsynced leaves before the reopen (log_store), so
  the redelivery appends its leaf again and fsyncs it before its receipt goes
  out. As a second guard, a batch whose duplicates point at a leaf past
  `TenantLog.durable_size` runs `sync()` before publishing.
- **Receipts are published when the leaves are durable**, not when a checkpoint
  is cut. A redelivered message hits the dedupe map and publishes its receipt
  again, so a crash between fsync and publish loses no receipt. `tree_size` in
  a receipt is the log size right after the append: a leaf is covered by the
  first checkpoint whose `tree_size` is greater than its `leaf_index`.
- **Checkpoints** are cut by `tick()` (a timer thread in `main.py`) through
  `Sealer.tick`, one tenant at a time. Each tenant's checkpoints are published
  in order, and a failed publish stops that tenant's run until the next tick,
  so none is skipped. How many are published is kept per tenant in the
  store's `published` file, so a restart or a reopen publishes exactly the
  ones not yet out; a missing file republishes them all (ws3 is idempotent on
  `(tenant_id, tree_size)`).
- **Bad input never blocks a log.** A message that fails validation is
  produced to `seal.leaves.deadletter` with the reason, counted and acked.
- **Only allowed tenants get a log** (owner decision 2026-12-15). A valid
  message for a tenant not on the deployment's allow-list
  (`shared.tenant_allowlist`) is dead-lettered the same way before anything
  is opened or stored for it, counted in `unknown_tenant_deadlettered`, and
  logged at error level (at most `UNKNOWN_LOG_PER_MIN` lines a minute, the
  rest counted), so a flood of made-up tenant ids costs no memory and no disk.
- **Deferred signing** (owner decision 2026-12-15). With a sealer opened
  `defer_verify=True`, logs are opened fast and take, fsync and ack leaves at
  once, while `verify_all()` (a thread in `main.py`) recomputes each log from
  `leaves.bin` without the lock. Until a log passes, nothing is signed or
  published for it. A log whose leaves or checkpoints do not verify is halted
  and gets a `HALT`; one where only `nodes.bin` differs is reopened in
  full, which rebuilds it, as at a full start. `verify_all(periodic=True)`
  re-checks every log at low priority and halts on any mismatch.
- **A checkpoint never signs over a leaf, input or map record changed under the
  open log** (ADR-013 Amendment 1). The cut checks what it reads back: leaves
  against the tree in memory, input lines against the leaves and the positions
  in memory, records of `map.bin` up to the last signed map root
  (`seal_index.DocIndex.prepare`). A mismatch signs nothing and halts the log as
  a failed verify does: `HALT`, `verify_failures`.
- **A bad log stops itself, not the others.** A log that does not verify, at the
  start or later, is halted (`Sealer.halt`): nothing is appended, signed,
  published or begun for that tenant until the files are repaired and the
  service is started again. A log that cannot be read at the start is not
  opened, and is tried again by the verify thread. The messages of both wait on
  the bus (`sealer.LogStopped`), then go to the dead letters, from which they
  can be put back. An error line names the tenant, the reason and what to do, at
  once and every hour; `/health` and `/metrics` count such logs. When not one log
  is left, or for what is no matter of one log (the signer fails, the verify
  thread ends), the service stops: `on_fatal`.
- **A poisoned log** (`LogPoisoned`: a failed write that could not be undone, a
  failed fsync) fails that tenant's messages and is reopened at once, which
  re-reads and re-verifies it. If that or the next try fails, further tries
  back off, until the write that failed works (`SealerService._poisoned`);
  one that fails now and then goes on where the last back-off ended. The reopened log must hold exactly the leaves
  and inputs the open one had fsynced (`log_store.Held`): what was never fsynced
  is cut (its messages were not acked), and any other difference counts as a
  failed verify, with `HALT`. If the reopen finds a log that no longer
  verifies (also a leaf that no longer fits its stored input; no `HALT`
  then), the log is halted, and every later start checks it again. A
  failed fsync whose cut-back fails too halts the log as well, without a reopen;
  the log store then writes the tenant's `HALT` file, so every later start
  refuses that log until an operator removes it. A reopen that fails with an
  I/O error is logged and retried by the tenant's next message.

The Sealer is not thread-safe; one lock serialises the consume thread and the
tick thread.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable

from shared import sealing
from shared.log import get_logger
from shared.tenant_allowlist import TenantAllowList, TenantListError, TenantListSaveError

import log_store
import seal_index
import tile_store
from sealer import LogStopped, Sealer, Stopped

TOPIC_IN = "seal.leaves"
GROUP = "cg-seal"
TOPIC_RECEIPTS = "seal.receipts"
TOPIC_CHECKPOINTS = "seal.checkpoints"
TOPIC_CATCHUP = "seal.catchup"             # ADR-013 Amendment 1: receipts replayed by WS-3's catch-up command
GROUP_CATCHUP = "cg-seal-catchup"
DEADLETTER = f"{TOPIC_IN}.deadletter"
RECEIPT_MAX_LEAVES = 1000                 # contracts/bus-topics.md: <= 1,000 leaves per message
DEFAULT_DEDUPE_WINDOW = 100_000           # per tenant; about 200 bytes per entry in memory
PUBLISH_MAX_PER_TICK = 500                # checkpoints per tenant per tick
UNKNOWN_LOG_PER_MIN = 10                  # error lines a minute for tenants not on the allow-list
STOPPED_SAY_EVERY_MS = 3_600_000          # an error line for each log that is not sealed
MAX_HANDED_BACK = 100_000                 # catch-up records per tenant that are known to wait on the bus
STOOD_MAX_S = 3600.0                      # after so long another waiting record is watched (`_gap_may_close`)
DROPPED_NAMES = 10                        # tenants named in one line about dropped catch-up records
RETRY_S, MAX_BACKOFF_S = 5.0, 3600.0      # between two tries to open a log that fails: doubling, at most
# A write that fails now and then: a failure less than CALM_S after the write worked again goes on with the last wait,
# doubled, but waits no longer than FLAKY_MAX_S, because most of its writes work
CALM_S, FLAKY_MAX_S = 600.0, 300.0
LEAVES, CATCHUP, CHECKPOINT = WRITES = ("leaves", "catch-up", "checkpoint")
UNKNOWN_REASON = "tenant_id is not on the deployment's tenant allow-list"

_log = get_logger("ws10-sealer")


class InvalidLeaf(ValueError):
    """A `seal.leaves` message that does not match the contract."""


class UnsealableLeaf(InvalidLeaf):
    """A valid document whose leaf input is longer than
    `sealing.MAX_DOC_LEAF_INPUT` (its doc_id is too long): dead-lettered and
    counted, so it stays unsealed and no gap opens (review of #340, M1)."""


def parse_leaf(payload: Any) -> dict:
    """Validate one `seal.leaves` payload; returns the fields used. Raises
    InvalidLeaf with a reason that names the field, never the content."""
    if not isinstance(payload, dict):
        raise InvalidLeaf("payload is not an object")
    if payload.get("v") != 1:
        raise InvalidLeaf("v must be 1")
    rec = payload.get("recorded_at_ms")
    if not isinstance(rec, int) or isinstance(rec, bool) or rec < 0:
        raise InvalidLeaf("recorded_at_ms must be a non-negative integer")
    tenant = payload.get("tenant_id")
    if not isinstance(tenant, str):
        raise InvalidLeaf("tenant_id must be a non-empty string")
    try:
        log_store.tenant_dir(Path("."), tenant)                     # the store's tenant-id rules
        leaf_input = sealing.sealable_doc_leaf_input(tenant, payload.get("doc_type"), payload.get("doc_id"),
                                                     payload.get("doc_sha256"))
    except sealing.LeafTooLong as exc:
        raise UnsealableLeaf(str(exc)) from None
    except ValueError as exc:
        raise InvalidLeaf(str(exc)) from None
    if not seal_index.storable(tenant, leaf_input):
        # Never reached for a leaf built above (MAX_DOC_LEAF_INPUT fits a line); kept so that no
        # seal.leaves message can ever be stored as a gap, which moves map_from up for good.
        raise UnsealableLeaf("the leaf input cannot be stored in WS-10's index")
    return {"tenant_id": tenant, "doc_type": payload["doc_type"], "doc_id": payload["doc_id"],
            "doc_sha256": payload["doc_sha256"], "leaf_input": leaf_input,
            "leaf_hash": sealing.leaf_hash(leaf_input)}


def parse_catchup(payload: Any) -> dict:
    """Validate one `seal.catchup` payload ({v: 1, tenant_id, leaf_index,
    doc_type, doc_id, doc_sha256}). Raises InvalidLeaf."""
    if not isinstance(payload, dict):
        raise InvalidLeaf("payload is not an object")
    if payload.get("v") != 1:
        raise InvalidLeaf("v must be 1")
    li = payload.get("leaf_index")
    if not isinstance(li, int) or isinstance(li, bool) or li < 0:
        raise InvalidLeaf("leaf_index must be a non-negative integer")
    tenant = payload.get("tenant_id")
    if not isinstance(tenant, str):
        raise InvalidLeaf("tenant_id must be a non-empty string")
    try:
        log_store.tenant_dir(Path("."), tenant)
        leaf_input = sealing.sealable_doc_leaf_input(tenant, payload.get("doc_type"), payload.get("doc_id"),
                                                     payload.get("doc_sha256"))
    except ValueError as exc:
        raise InvalidLeaf(str(exc)) from None
    return {"tenant_id": tenant, "leaf_index": li, "leaf_input": leaf_input}


REQUEUE_KEYS = frozenset({"topic", "group", "reason", "payload"})


def unwrap_requeued(payload: Any) -> Any:
    """The leaf inside a `seal.leaves.deadletter` entry that was re-produced
    verbatim to `seal.leaves` (`tools/dlq_peek.py --requeue`, after the tenant
    was added to the allow-list), or None for any other payload. One level
    only: a wrapper inside a wrapper is not a leaf and is dead-lettered again.
    It adds no capability: a producer on `seal.leaves` can send the leaf itself."""
    if (isinstance(payload, dict) and set(payload) == REQUEUE_KEYS and payload.get("topic") == TOPIC_IN
            and payload.get("group") == GROUP):
        return payload["payload"]
    return None


def _waits(exc: Exception) -> LogStopped:
    """What the runner gets when one tenant's log failed: the messages wait and those
    of the others go on. Left as an endless redelivery, one of them would keep the
    whole stream behind it from being trimmed until Redis is full."""
    out = LogStopped(f"the log of a tenant ({type(exc).__name__})")
    out.__cause__ = exc
    return out


_LOOKUP = object()


def checkpoint_message(log: log_store.TenantLog, cp: dict, prev: Any = _LOOKUP) -> dict:
    """The `seal.checkpoints` payload for a stored checkpoint, with the
    consistency proof from the tenant's previous checkpoint (`prev`; read
    from the log when not given)."""
    if prev is _LOOKUP:
        idx = cp["_line"] - 1
        prev = log.checkpoints[idx - 1] if idx > 0 else None
    prev_size = prev["tree_size"] if prev else 0
    proof = log.log.consistency_proof(prev_size, cp["tree_size"]) if 0 < prev_size < cp["tree_size"] else []
    msg = {"v": 1, "tenant_id": cp["tenant_id"], "kind": cp["kind"], "tree_size": cp["tree_size"],
           "root_hash": cp["root_hash"], "time_ms": cp["time_ms"], "key_id": cp["key_id"],
           "signature": cp["_sig"].hex(), "prev_tree_size": prev_size,
           "consistency_proof": sealing.proof_to_hex(proof), "store": cp["store"]}
    if cp.get("scheme") == sealing.CHECKPOINT_SCHEME_V2:       # ADR-013 Amendment 1
        msg.update(map_root=cp["map_root"], map_size=cp["map_size"], map_from=cp["map_from"])
    return msg


class CatchupHandler:
    """The `seal.catchup` handler for the shared runner (single and batch)."""

    batch_max = log_store.MAX_BATCH_CATCHUP

    def __init__(self, service: "SealerService"):
        self.service = service

    def __call__(self, payload: dict) -> None:
        result = self.handle_batch([payload])[0]
        if result is not None:
            raise result

    def handle_batch(self, payloads: list) -> list[Exception | None]:
        return self.service.handle_catchup_batch(payloads)


class SealerService:
    """The `seal.leaves` handler (single and batch) plus the checkpoint tick."""

    batch_max = log_store.MAX_BATCH_LEAVES      # a start sets at most this many leaves past the tail record aside

    def __init__(self, sealer: Sealer, bus, *, dedupe_window: int = DEFAULT_DEDUPE_WINDOW,
                 clock: Callable[[], int] | None = None, on_fatal: Callable[[str], None] | None = None,
                 tenants: TenantAllowList | None = None, catchup_settle_s: float = 0.0):
        """`tenants`: the allow-list. `main.py` always passes one; None takes
        every tenant and is for tests only. `catchup_settle_s`: for so long after the
        start a catch-up record that leaves a gap waits, because the one before it
        may still be pending from the last run (`handle_catchup_batch`)."""
        if dedupe_window < 1:
            raise ValueError("dedupe_window must be positive")
        self.sealer = sealer
        self.bus = bus
        self.dedupe_window = dedupe_window
        self.clock = clock or (lambda: int(time.time() * 1000))
        self.on_fatal = on_fatal or (lambda reason: None)
        self.lock = sealer.lock                          # the copy's writer takes it too, to compare
        self.fatal: str | None = None
        self.last_tick_ms: int | None = None
        self.backlog = False                  # the last tick left more to sign: `tick_loop` does not wait
        self.counters = {"leaves_appended": 0, "duplicates_suppressed": 0, "invalid_deadlettered": 0,
                         "unsealable_deadlettered": 0,
                         "receipts_published": 0, "checkpoints_written": 0, "checkpoints_published": 0,
                         "poison_reopens": 0, "reopen_errors": 0, "tenant_errors": 0,
                         "unknown_tenant_deadlettered": 0, "verify_runs": 0, "verify_failures": 0,
                         "verify_errors": 0, "nodes_rebuild_reopens": 0, "tenant_list_errors": 0,
                         "requeued_leaves": 0, "catchup_accepted": 0, "catchup_duplicate": 0, "catchup_gap": 0,
                         "catchup_refused": 0, "catchup_invalid": 0, "catchup_no_log": 0,
                         "catchup_not_allowed": 0, "catchup_waiting": 0,
                         # leaves not covered by the signed tail record, set aside when a log was opened
                         "tail_cut_leaves": 0}
        self.tenants_allowed = tenants
        self._catchup_warned: dict[str, int] = {}       # tenant -> frontier last warned about (L2)
        self.catchup_settle_s = catchup_settle_s
        # tenant -> leaf indexes of the catch-up records that were not acked and come again
        self._handed_back: dict[str, set[int]] = {}
        self._not_noted: set[str] = set()        # tenants with more of them than `MAX_HANDED_BACK`
        # tenant -> (where its run stands, a record that waits since then, since when): `_gap_may_close`
        self._stood: dict[str, tuple[int, int, float]] = {}
        # why catch-up records were dropped -> (time of the last line, records since then, whose and which)
        self._dropped_log: dict[str, tuple[int, int, dict[str, tuple[int, int]]]] = {}
        # directory -> (reason, time) of the last line about a log that is not sealed
        self._stopped_said: dict[str, tuple[str, int]] = {}
        if tenants is not None and tenants.stale is not None:
            self.counters["tenant_list_errors"] += 1     # started on the last good list (main logs it)
        self.verify_backoff_s = 0.0                      # longest back-off of a failing log (verify_all); a metric
        self._unknown_log: tuple[int, int] = (0, 0)       # (minute window start ms, lines logged in it)
        # background verify: tenant -> (leaves done, leaves to check) of the running check
        self.verify_progress: dict[str, tuple[int, int]] = {}
        self.last_full_verify_ms: dict[str, int] = {}
        # per-tenant schedule of the periodic re-check (time.monotonic(): the passed-in clock may be fake)
        self._started_at = time.monotonic()
        self._verified_at: dict[str, float] = {}
        # per-tenant back-off of a log failing with I/O errors: tenant -> (wait s, monotonic retry time)
        self._backoff: dict[str, tuple[float, float]] = {}
        # tenant -> what poisoned its log and has not worked since (WRITES). A reopen reads the whole log and proves
        # nothing about the next write, so only that write, once it works, ends this and the back-off
        self._failing: dict[str, set[str]] = {}
        # tenant -> write -> (its last wait, 0 for none; when it worked again): `CALM_S`
        self._recovered: dict[str, dict[str, tuple[float, float]]] = {}
        self._dedupe: dict[str, OrderedDict[bytes, int]] = {}
        # tenant -> number of its stored checkpoints already published, kept
        # in the tenant's `published` file across restarts and reopens.
        self._published: dict[str, int] = {}
        for t in sealer.tenants():
            self._try_reset(t)
        self._say_stopped()

    # --- per-tenant state -----------------------------------------------------
    def _reset_tenant(self, tenant: str) -> None:
        log = self.sealer.tenant(tenant)
        d: OrderedDict[bytes, int] = OrderedDict()
        lo = max(0, log.size - self.dedupe_window)
        for i, h in enumerate(log.log.leaf_hashes(lo, log.size), lo):
            d[h] = i
        self._dedupe[tenant] = d
        stored = log.read_published()
        if stored is None and log.checkpoints:
            _log.warn("no publish watermark; republishing every stored checkpoint", tenant=tenant,
                      checkpoints=len(log.checkpoints))
        self._published[tenant] = min(stored or 0, len(log.checkpoints))
        self.counters["tail_cut_leaves"] += log.tail_cut_leaves
        if tenant not in self._failing:
            self._backoff.pop(tenant, None)      # the log is open again: a new failure backs off from the start
        for r in log.repairs:
            _log.warn("crash repair at open", tenant=tenant, repair=r)
        for strange in log.strange:
            _log.warn("a file in a log's directory is not from WS-10", tenant=tenant, file=strange)

    def _try_reset(self, tenant: str) -> str:
        """`_reset_tenant` for a log just opened: "reopened", or "error" when it
        cannot be read after all. The log is then opened again later."""
        try:
            self._reset_tenant(tenant)
        except Exception as exc:  # noqa: BLE001 -- e.g. an OSError; the log is dropped, so nothing is taken for it
            self.counters["reopen_errors"] += 1
            self._dedupe.pop(tenant, None)
            self.sealer.drop(tenant)
            _log.error("reading a log failed; it is opened again later", tenant=tenant, error=repr(exc))
            return "error"
        return "reopened"

    def _remember(self, tenant: str, h: bytes, index: int) -> None:
        d = self._dedupe.setdefault(tenant, OrderedDict())
        d[h] = index
        d.move_to_end(h)
        while len(d) > self.dedupe_window:
            d.popitem(last=False)

    def _poisoned(self, tenant: str, exc: BaseException, what: str) -> None:
        """Reopen a log poisoned by `what`, one of WRITES (caller holds the lock).
        A reopen that finds a log which no longer verifies halts it. The first
        failure is tried again at once, as a disk may fail once; if the reopen
        fails, or the same write again, the next try waits for the back-off. So
        it does if the write worked in between, but for less than `CALM_S`."""
        old = self.sealer.open_log(tenant)
        if old is not None and old.cut_back_failed:
            self._stop_tenant(tenant, f"{old.cut_back_failed}; not reopening, because a reopen could read leaves whose write "
                       "failed back from the page cache")
            return
        self.counters["poison_reopens"] += 1
        _log.error("tenant log poisoned; reopening to re-verify", tenant=tenant, error=repr(exc))
        result = self._reopen(tenant)
        if result == "halted":
            return
        failing = self._failing.setdefault(tenant, set())
        last, worked_at = self._recovered.get(tenant, {}).pop(what, (0.0, -CALM_S))
        flaky = time.monotonic() - worked_at < CALM_S
        if flaky and last and tenant not in self._backoff:
            self._backoff[tenant] = (min(last, FLAKY_MAX_S / 2), 0.0)
        if result == "error" or flaky or what in failing:
            # the writes share the pause: failing in turn, none of them twice in a row, they must not add up to an hour
            self._back_off(tenant, RETRY_S, MAX_BACKOFF_S if result == "error" or what in failing else FLAKY_MAX_S)
        failing.add(what)

    def _must_wait(self, tenant: str, what: str) -> bool:
        """Whether this write of the tenant waits: a back-off runs, and the write
        would open the log, or failed the last time."""
        return (self._backoff.get(tenant, (0.0, 0.0))[1] > time.monotonic()
                and (what in self._failing.get(tenant, ()) or tenant in self.sealer.awaiting_reopen()))

    def _worked(self, tenant: str, what: str) -> None:
        """This write works. That ends its back-off, but not the memory of it."""
        failing = self._failing.get(tenant)
        if failing is None or what not in failing:
            return
        self._recovered.setdefault(tenant, {})[what] = (self._backoff.get(tenant, (0.0, 0.0))[0], time.monotonic())
        failing.discard(what)
        if not failing:
            del self._failing[tenant]
            self._backoff.pop(tenant, None)

    def _reopen(self, tenant: str) -> str:
        """Open the tenant's log again (caller holds the lock): "reopened",
        "halted", or "error" (retried after a back-off, which the caller starts,
        by the tenant's next message or by the verify thread)."""
        self._dedupe.pop(tenant, None)
        try:
            self.sealer.reopen(tenant)
        except log_store.LogIntegrityError as integrity:
            self._refused(tenant, integrity, "the log does not verify when reopened: ")
            return "halted"
        except Exception as io_exc:  # noqa: BLE001 -- e.g. an OSError
            self.counters["reopen_errors"] += 1
            _log.error("reopening a log failed; it is retried", tenant=tenant, error=repr(io_exc))
            return "error"
        return self._try_reset(tenant)

    def _retry_reopen(self, tenant: str, retry_s: float, max_backoff_s: float) -> str:
        """The verify thread's retry of a reopen that failed. The open verifies
        the log in full. "stale": a message has opened it meanwhile. An "error"
        starts the back-off here, before a message can get the lock."""
        with self.lock:
            if self.fatal is not None:
                return "halted"
            if tenant not in self.sealer.awaiting_reopen():
                return "stale"
            result = self._reopen(tenant)
            if result == "reopened":
                self.last_full_verify_ms[tenant] = self.clock()
                self._verified_at[tenant] = time.monotonic()
            elif result == "error":
                self._back_off(tenant, retry_s, max_backoff_s)
            return result

    def _retry_unread(self, stopped: Stopped) -> str:
        """The verify thread's retry of a log that could not be read at the start."""
        with self.lock:
            if self.fatal is not None:
                return "halted"
            try:
                tenant = self.sealer.retry(stopped.name)
            except log_store.TailNotSigned as exc:
                self._fail(str(exc))
                return "halted"
            except Exception as exc:  # noqa: BLE001 -- `retry` has noted what it is
                now = self.sealer.stopped_at(stopped.name)
                self.counters["reopen_errors"] += 1
                if now is None or not now.halted:
                    _log.error("a log still cannot be read; it is retried", directory=stopped.name, error=repr(exc))
                    return "error"
                self.counters["verify_failures"] += 1
                self._say_stopped()
                return "halted"
            self._stopped_said.pop(stopped.name, None)
            log = self.sealer.open_log(tenant) if tenant is not None else None
            if log is None or (log.size == 0 and not log.checkpoints):
                # With a second copy its record would have halted the log here
                _log.warn("the directory of a log that could not be read holds no entries now: the tenant's next message "
                          "goes into a new log. If there was a log, its disk is not mounted or its files are gone",
                          tenant=tenant, directory=stopped.name)
            else:
                _log.info("a log that could not be read is open", tenant=tenant, directory=stopped.name)
            return self._try_reset(tenant) if tenant is not None else "reopened"

    def _refused(self, tenant: str, exc: log_store.LogIntegrityError, when: str = "") -> None:
        """This log is not good. A signer that does not sign is a matter of every log.
        One that lost what the open log had fsynced (`LogChanged`; the log
        store wrote `HALT`) counts as a failed verify."""
        if isinstance(exc, log_store.TailNotSigned):
            self._fail(str(exc))
            return
        if isinstance(exc, log_store.LogChanged):
            self.counters["verify_failures"] += 1
        self._stop_tenant(tenant, f"tenant {tenant!r}: {when}{exc}")

    def _stop_tenant(self, tenant: str, reason: str) -> None:
        """Halt this log and go on with the others (caller holds the lock). Without
        any other the service stops, as a start with no good log is refused."""
        self.sealer.halt(tenant, reason)
        for of_tenant in (self._dedupe, self._published, self._backoff, self._failing, self._recovered, self._verified_at,
                          self.last_full_verify_ms):
            of_tenant.pop(tenant, None)          # type: ignore[attr-defined]
        self._say_stopped()
        if not self.sealer.tenants() and not self.sealer.awaiting_reopen():
            self._fail(reason)

    def _say_stopped(self) -> None:
        """An error line for each log that is not sealed, at once and every hour."""
        now = self.clock()
        for s in self.sealer.stopped():
            reason, at = self._stopped_said.get(s.name, ("", 0))
            if reason == s.reason and now - at < STOPPED_SAY_EVERY_MS:
                continue
            self._stopped_said[s.name] = (s.reason, now)
            who = {"tenant": ascii(s.tenant_id) if s.tenant_id is not None else "unknown", "directory": s.name,
                   "reason": s.reason[:2000]}
            if s.halted:
                _log.error("THIS TENANT IS NOT SEALED: its log is halted, the other tenants go on", **who,
                           do="find out who or what changed the files, repair or restore them, then restart WS-10 "
                              "(INTERFACE.md, A log that is stopped)")
            else:
                _log.error("THIS TENANT IS NOT SEALED: its log cannot be read, the other tenants go on; it is retried", **who,
                           do="check the disk and the permissions of the directory; no restart is needed")

    def _fail(self, reason: str) -> None:
        if self.fatal is None:
            self.fatal = reason
            _log.error("fatal: stopping the sealer", reason=reason)
            self.on_fatal(reason)

    # --- seal.leaves ------------------------------------------------------------
    def __call__(self, payload: dict) -> None:
        result = self.handle_batch([payload])[0]
        if result is not None:
            raise result

    def handle_batch(self, payloads: list) -> list[Exception | None]:
        results: list[Exception | None] = [None] * len(payloads)
        if self.fatal is not None:
            return [RuntimeError(f"sealer stopped: {self.fatal}")] * len(payloads)
        by_tenant: dict[str, list[tuple[int, dict]]] = {}
        for i, payload in enumerate(payloads):
            inner = unwrap_requeued(payload)
            if inner is not None:              # a dead-letter entry re-produced by `dlq_peek --requeue`
                payload = inner
            try:
                leaf = parse_leaf(payload)
            except InvalidLeaf as exc:
                try:
                    self.bus.produce(DEADLETTER, key=str(payload.get("tenant_id", "")) if isinstance(payload, dict)
                                     else "", payload={"topic": TOPIC_IN, "group": GROUP, "reason": str(exc),
                                                       "payload": payload})
                except Exception as produce_exc:  # noqa: BLE001 -- not acked, redelivered
                    results[i] = produce_exc
                    continue
                if isinstance(exc, UnsealableLeaf):
                    self.counters["unsealable_deadlettered"] += 1
                    _log.warn("seal.leaves message dead-lettered: doc_id too long to seal; the document stays "
                              "unsealed", reason=str(exc), total=self.counters["unsealable_deadlettered"])
                else:
                    self.counters["invalid_deadlettered"] += 1
                    _log.warn("invalid seal.leaves message dead-lettered", reason=str(exc))
                continue
            if inner is not None:
                self.counters["requeued_leaves"] += 1      # a requeued entry that holds a valid leaf
            if self.tenants_allowed is not None and not self.tenants_allowed.allows(leaf["tenant_id"]):
                err = self._deadletter_unknown(payload, leaf["tenant_id"])
                if err is not None:
                    results[i] = err
                continue
            by_tenant.setdefault(leaf["tenant_id"], []).append((i, leaf))
        copy_waited = [0.0]                      # by all tenants of this batch together
        for tenant, items in by_tenant.items():
            err = self._seal_tenant(tenant, items, copy_waited)
            if err is not None:
                for i, _ in items:
                    results[i] = err
        return results

    def _deadletter_unknown(self, payload: dict, tenant: str) -> Exception | None:
        """Dead-letter a valid message whose tenant is not allowed. Nothing is
        opened or kept for the tenant; the log line is rate-limited."""
        try:
            self.bus.produce(DEADLETTER, key=tenant[:128],
                             payload={"topic": TOPIC_IN, "group": GROUP, "reason": UNKNOWN_REASON,
                                      "payload": payload})
        except Exception as exc:  # noqa: BLE001 -- not acked, redelivered
            return exc
        self.counters["unknown_tenant_deadlettered"] += 1
        now = self.clock()
        start, lines = self._unknown_log
        if now - start >= 60_000:
            start, lines = now, 0
        if lines < UNKNOWN_LOG_PER_MIN:
            _log.error("seal.leaves for a tenant not on the allow-list dead-lettered: its documents are NOT sealed; "
                       "add the tenant to the allow-list (FENGARDE_TENANTS or allowed-tenants.txt) and requeue",
                       tenant=ascii(tenant[:64]),   # escaped: the id is unchecked input, and a console may not encode it
                       total=self.counters["unknown_tenant_deadlettered"],
                       allow_list=self.tenants_allowed.source if self.tenants_allowed is not None else None)
            lines += 1
        self._unknown_log = (start, lines)
        return None

    def _back_off(self, tenant: str, retry_s: float, max_s: float) -> None:
        prev = self._backoff.get(tenant, (0.0, 0.0))[0]
        wait = min(prev * 2, max_s) if prev else min(retry_s, max_s)
        self._backoff[tenant] = (wait, time.monotonic() + wait)

    def _seal_tenant(self, tenant: str, items: list[tuple[int, dict]], copy_waited: list[float]) -> Exception | None:
        with self.lock:
            if self.fatal is not None:
                return RuntimeError(f"sealer stopped: {self.fatal}")
            # A message opens a log that waits for its reopen, and one whose write fails has it opened again, but
            # not while the back-off runs: an open reads the whole log, and under this lock everybody waits for it.
            if self._must_wait(tenant, LEAVES):
                return LogStopped("the log of a tenant, which failed and is tried again later")
            reopens = tenant in self.sealer.awaiting_reopen()
            try:
                if tenant not in self._dedupe:
                    self.sealer.tenant(tenant)
                    self._reset_tenant(tenant)
                known = self._dedupe[tenant]
                log = self.sealer.tenant(tenant)
                # leaf hash -> index, captured before `_remember` trims `known`
                index_of: dict[bytes, int] = {}
                new: list[dict] = []
                for _, leaf in items:
                    h = leaf["leaf_hash"]
                    if h in index_of:
                        self.counters["duplicates_suppressed"] += 1
                    elif h in known:
                        index_of[h] = known[h]
                        self.counters["duplicates_suppressed"] += 1
                    else:
                        index_of[h] = -1                     # set once appended
                        new.append(leaf)
                # A duplicate of a leaf past the last fsync is not acked on trust:
                # sync first (log_store cuts such leaves after a failed fsync, so
                # this is a second guard).
                unsynced_hit = any(i >= log.durable_size for i in index_of.values())
                if new:
                    indexes = self.sealer.append(tenant, [x["leaf_input"] for x in new], self.clock())
                    log.sync()
                    for leaf, index in zip(new, indexes):
                        index_of[leaf["leaf_hash"]] = index
                        self._remember(tenant, leaf["leaf_hash"], index)
                    self.counters["leaves_appended"] += len(new)
                    self._worked(tenant, LEAVES)
                elif unsynced_hit:
                    log.sync()
                tree_size = log.size
                entries = [{"leaf_kind": "doc", "doc_type": leaf["doc_type"], "id": leaf["doc_id"],
                            "sha256": leaf["doc_sha256"], "leaf_index": index_of[leaf["leaf_hash"]]}
                           for _, leaf in items]
            except LogStopped as exc:
                return exc
            except log_store.LogPoisoned as exc:
                self._poisoned(tenant, exc, LEAVES)
                return _waits(exc)
            except log_store.LogIntegrityError as exc:    # LogChanged: the retry of a reopen that failed
                self._refused(tenant, exc)
                return _waits(exc)
            except Exception as exc:  # noqa: BLE001 -- an append undone by log_store; redelivered
                self.counters["tenant_errors"] += 1
                if reopens and self.sealer.open_log(tenant) is None:
                    self._back_off(tenant, RETRY_S, MAX_BACKOFF_S)
                _log.error("sealing a batch failed; not acked", tenant=tenant, error=repr(exc))
                return _waits(exc)
        # The leaves are durable: publish their receipts (outside the lock), once the second copy has the record that
        # counts them, or the tenant is behind (ADR-013 Amendment 4, A2). The runner acks after that.
        copy_waited[0] += self.sealer.copy_wait([tenant], copy_waited[0])
        try:
            for start in range(0, len(entries), RECEIPT_MAX_LEAVES):
                chunk = entries[start:start + RECEIPT_MAX_LEAVES]
                self.bus.produce(TOPIC_RECEIPTS, key=tenant,
                                 payload={"v": 1, "tenant_id": tenant, "tree_size": tree_size, "leaves": chunk})
                self.counters["receipts_published"] += 1
        except Exception as exc:  # noqa: BLE001 -- redelivery re-publishes through the dedupe map
            return exc
        return None

    # --- seal.catchup (ADR-013 Amendment 1, owner answer 2) ---------------------
    def handle_catchup_batch(self, payloads: list) -> list[Exception | None]:
        """Record catch-up inputs, gap-free (`TenantLog.add_catchup`). A record that
        is not taken (invalid, a tenant not allowed or without a log, a
        duplicate, a gap, a record that does not match its leaf) is counted, and
        acked: the catch-up is a one-shot command that can be run again. All but
        duplicates are logged too.

        Not acked is what may be taken later: every record of a log that is
        stopped or fails with an I/O error, and a gap when the record it needs
        has not been acked either (`_gap_may_close`). WS-3 sends a log's records in
        falling order, so without that one failed batch would lose all behind it."""
        results: list[Exception | None] = [None] * len(payloads)
        if self.fatal is not None:
            return [RuntimeError(f"sealer stopped: {self.fatal}")] * len(payloads)
        by_tenant: dict[str, list[tuple[int, dict]]] = {}
        for i, payload in enumerate(payloads):
            try:
                rec = parse_catchup(payload)
            except InvalidLeaf as exc:
                self.counters["catchup_invalid"] += 1
                _log.warn("invalid seal.catchup message dropped", reason=str(exc))
                continue
            if self.tenants_allowed is not None and not self.tenants_allowed.allows(rec["tenant_id"]):
                self.counters["catchup_not_allowed"] += 1
                self._say_dropped("the tenant is not on the allow-list: add it, then run the catch-up again",
                                  rec["tenant_id"], [rec["leaf_index"]])
                continue
            by_tenant.setdefault(rec["tenant_id"], []).append((i, rec))
        taken = []
        for tenant, items in by_tenant.items():
            with self.lock:
                errs = self._take_catchup(tenant, [rec for _, rec in items])
            for (i, _), err in zip(items, errs):
                results[i] = err
            if not all(errs):
                taken.append(tenant)
        self.sealer.copy_wait(taken)             # before the acks
        return results

    def _take_catchup(self, tenant: str, recs: list[dict]) -> list[Exception | None]:
        """One tenant's records (caller holds the lock): None for each that is acked."""
        err: Exception
        if self.fatal is not None:
            return [RuntimeError(f"sealer stopped: {self.fatal}")] * len(recs)
        if self.sealer.stopped_log(tenant) is not None:
            err = LogStopped("the log of a tenant, which is stopped")
        elif tenant in self.sealer.awaiting_reopen():
            err = LogStopped("the log of a tenant, which waits to be opened again")
        elif self._must_wait(tenant, CATCHUP):
            err = LogStopped("the log of a tenant, which failed and is tried again later")
        elif self.sealer.open_log(tenant) is None:
            self.counters["catchup_no_log"] += len(recs)
            self._say_dropped("the store has no log of the tenant: is it the right store?", tenant,
                              [r["leaf_index"] for r in recs])
            return [None] * len(recs)
        else:
            try:
                statuses = self.sealer.add_catchup(tenant, [(r["leaf_index"], r["leaf_input"]) for r in recs],
                                                   self.clock())
                if "accepted" in statuses:
                    self._worked(tenant, CATCHUP)
                return self._caught_up(tenant, recs, statuses)
            except log_store.LogPoisoned as exc:
                self._poisoned(tenant, exc, CATCHUP)
                err = _waits(exc)
            except log_store.LogIntegrityError as exc:
                self._refused(tenant, exc)
                err = _waits(exc)
            except Exception as exc:  # noqa: BLE001 -- not acked, redelivered
                self.counters["tenant_errors"] += 1
                _log.error("recording catch-up inputs failed; not acked", tenant=tenant, error=repr(exc))
                err = _waits(exc)
        self._hand_back(tenant, [r["leaf_index"] for r in recs])
        self._stood.pop(tenant, None)            # nobody could be tried meanwhile
        return [err] * len(recs)

    def _caught_up(self, tenant: str, recs: list[dict], statuses: list[str]) -> list[Exception | None]:
        """Count what became of the records. A gap that may close is handed back."""
        frontier = self.sealer.tenant(tenant).index.frontier
        waiting = self._handed_back.setdefault(tenant, set())
        for rec, status in zip(recs, statuses):
            if status != "gap":
                waiting.discard(rec["leaf_index"])
        out: list[Exception | None] = [None] * len(recs)
        gaps = [i for i, status in enumerate(statuses) if status == "gap"]
        if gaps and self._gap_may_close(tenant, frontier, [recs[i]["leaf_index"] for i in gaps]):
            for i in gaps:
                out[i] = LogStopped("an earlier catch-up record of a tenant")
            self._hand_back(tenant, [recs[i]["leaf_index"] for i in gaps])
            self.counters["catchup_waiting"] += len(gaps)
            statuses = [status for status in statuses if status != "gap"]
        else:
            for rec in recs:
                waiting.discard(rec["leaf_index"])
        if not waiting:
            self._handed_back.pop(tenant, None)
        for status in statuses:
            self.counters[f"catchup_{status}"] += 1
        if ("gap" in statuses or "refused" in statuses) and self._catchup_warned.get(tenant) != frontier:
            # One warning per stop, not per batch (review of #340, L2): a replay past a
            # refused or missing record sends many batches that all stop at the same leaf.
            self._catchup_warned[tenant] = frontier
            _log.warn("catch-up stopped: the leaf below the run held has no matching record "
                      "(refused or missing); documents below it keep the WP-4 limits",
                      tenant=tenant, next_needed=frontier - 1, refused=self.counters["catchup_refused"],
                      gap=self.counters["catchup_gap"])
        return out

    def _gap_may_close(self, tenant: str, frontier: int, gaps: list[int]) -> bool:
        """Whether the record that is needed next, `frontier - 1`, can still come: it
        was handed back here, more were than are noted, or it may have been read by
        the last run, whose pending messages are claimed only after a while.

        Not for ever: the needed one may have gone to the dead letters. The runner
        tries every waiting message, the oldest first, before it begins again. So
        when one that waits comes a second time and the run still stands where it
        stood, the needed one, which was sent earlier, is not on the bus."""
        now, needed = time.monotonic(), frontier - 1
        if now - self._started_at < self.catchup_settle_s:
            return True
        if needed not in self._handed_back.get(tenant, ()) and tenant not in self._not_noted:
            return False
        at, seen, since = self._stood.get(tenant, (-1, -1, 0.0))
        if at == frontier and seen in gaps and now - since >= self.catchup_settle_s:
            del self._stood[tenant]
            self._not_noted.discard(tenant)
            self._handed_back.get(tenant, set()).discard(needed)
            return False
        if at != frontier or now - since >= STOOD_MAX_S:         # `seen` may be a dead letter by now: look for another
            self._stood[tenant] = (frontier, min(gaps), now)
        return True

    def _hand_back(self, tenant: str, indexes: list[int]) -> None:
        waiting = self._handed_back.setdefault(tenant, set())
        for index in indexes:
            if len(waiting) >= MAX_HANDED_BACK and index not in waiting:
                self._not_noted.add(tenant)
                return
            waiting.add(index)

    def _say_dropped(self, why: str, tenant: str, indexes: list[int]) -> None:
        """Note dropped catch-up records, for at most one line a minute for each reason."""
        at, count, who = self._dropped_log.get(why, (self.clock() - 60_000, 0, {}))
        if tenant in who or len(who) <= DROPPED_NAMES:           # one more than are named: it shows that there are more
            low, high = who.get(tenant, (min(indexes), max(indexes)))
            who[tenant] = (min(low, *indexes), max(high, *indexes))
        self._dropped_log[why] = (at, count + len(indexes), who)
        self._say_what_dropped()

    def _say_what_dropped(self) -> None:
        now = self.clock()
        for why, (at, count, who) in self._dropped_log.items():
            if not count or now - at < 60_000:
                continue
            names = [f"{ascii(t[:64])} (leaves {low} to {high})" for t, (low, high) in list(who.items())[:DROPPED_NAMES]]
            _log.error("seal.catchup records dropped: their documents keep the WP-4 limits", why=why,
                       tenant=", ".join(names) + (" and others" if len(who) > DROPPED_NAMES else ""), dropped=count)
            self._dropped_log[why] = (now, 0, {})

    # --- checkpoints ----------------------------------------------------------
    def tick(self) -> dict:
        """Cut every due checkpoint and publish every stored checkpoint not yet
        published. Returns {"written": n, "published": n, "errors": {tenant: repr}}."""
        now = self.clock()
        self.backlog = False
        out: dict[str, Any] = {"written": 0, "published": 0, "errors": {}}
        self.sealer.copy_remind()
        if self.tenants_allowed is not None:
            was_unsaved = self.tenants_allowed.unsaved
            try:
                if self.tenants_allowed.refresh():
                    _log.info("tenant allow-list changed", source=self.tenants_allowed.source,
                              tenants=len(self.tenants_allowed.tenants))
                if was_unsaved is not None and self.tenants_allowed.unsaved is None:
                    _log.info("the tenant allow-list in use is saved as the last good list again")
            except TenantListSaveError as save_exc:
                if was_unsaved is None:       # once per failure, not on every retry
                    self.counters["tenant_list_errors"] += 1
                    _log.error("the tenant allow-list is in use but could not be saved as the last good list; "
                               "retrying every tick", error=str(save_exc), tenants=len(self.tenants_allowed.tenants))
            except TenantListError as list_exc:
                self.counters["tenant_list_errors"] += 1
                _log.error("the tenant allow-list file is not usable; keeping the previous list",
                           error=str(list_exc))
        with self.lock:
            self._say_stopped()
            self._say_what_dropped()
            if self.fatal is not None:
                return out
            res = self.sealer.tick(now, [t for t in self._failing if self._must_wait(t, CHECKPOINT)])
            for cp in res.checkpoints:
                self._worked(cp["tenant_id"], CHECKPOINT)
            out["written"] = len(res.checkpoints)
            self.backlog = any(self.sealer.full_part_waits(cp["tenant_id"]) for cp in res.checkpoints)
            self.counters["checkpoints_written"] += len(res.checkpoints)
            for tenant, exc in res.errors.items():
                out["errors"][tenant] = repr(exc)
                self.counters["tenant_errors"] += 1
                if isinstance(exc, log_store.LogPoisoned):
                    self._poisoned(tenant, exc, CHECKPOINT)
                elif isinstance(exc, log_store.MapMismatch):
                    self._halt(self.sealer.tenant(tenant), f"checkpoint refused: {exc}")
                elif isinstance(exc, log_store.LogIntegrityError):
                    self._refused(tenant, exc)
                else:
                    _log.error("checkpoint failed", tenant=tenant, error=repr(exc))
            todo: list[tuple[str, int, dict]] = []
            for tenant in self.sealer.tenants():
                log = self.sealer.tenant(tenant)
                if not log.vouched:                   # nothing goes out before the full verify passes
                    continue
                done = self._published.get(tenant, 0)
                if done >= len(log.checkpoints):
                    continue
                msgs: list[tuple[str, int, dict]] = []
                try:
                    log.check_files()
                    prev = log.checkpoints[done - 1] if done > 0 else None
                    for n, cp in enumerate(log.checkpoints.iter_from(done, done + PUBLISH_MAX_PER_TICK), done + 1):
                        msgs.append((tenant, n, checkpoint_message(log, cp, prev)))
                        prev = cp
                except log_store.LogIntegrityError as exc:   # a stored line changed on disk
                    out["errors"][tenant] = repr(exc)
                    self._refused(tenant, exc)
                    if self.fatal is not None:
                        return out
                    continue
                except Exception as exc:  # noqa: BLE001 -- e.g. an OSError; what was read goes out, the rest next time
                    out["errors"][tenant] = repr(exc)
                    self.counters["tenant_errors"] += 1
                    if isinstance(exc, tile_store.TreeReadError):
                        log.vouched = False       # the full verify says which file is wrong
                    _log.error("reading the checkpoints to publish failed; retried on the next tick", tenant=tenant,
                               error=repr(exc))
                todo += msgs
            self.last_tick_ms = now
        self.sealer.copy_wait({tenant for tenant, _, _ in todo})
        # In order per tenant; the first failure stops that tenant's run, so the
        # watermark never passes a checkpoint that did not go out.
        stopped: set[str] = set()
        done_upto: dict[str, int] = {}
        for tenant, n, msg in todo:
            if tenant in stopped:
                continue
            try:
                self.bus.produce(TOPIC_CHECKPOINTS, key=tenant, payload=msg)
            except Exception as exc:  # noqa: BLE001 -- published again on the next tick
                stopped.add(tenant)
                out["errors"][tenant] = repr(exc)
                _log.error("publishing a checkpoint failed; it and the ones after it are retried on the next tick",
                           tenant=tenant, error=repr(exc))
                continue
            done_upto[tenant] = n
            self.counters["checkpoints_published"] += 1
            out["published"] += 1
        with self.lock:
            for tenant, n in done_upto.items():
                if n <= self._published.get(tenant, 0):
                    continue
                self._published[tenant] = n
                open_log = self.sealer.open_log(tenant)
                if open_log is None:
                    continue
                try:
                    open_log.write_published(n)
                except OSError as exc:      # a hint only: a restart then republishes, which ws3 absorbs
                    _log.warn("could not store the publish watermark", tenant=tenant, error=repr(exc))
        return out

    # --- background verify ---------------------------------------------------
    def verify_tenant(self, tenant: str, *, periodic: bool = False, pause_s: float = 0.0,
                      stop: threading.Event | None = None) -> str:
        """Run the full verify of one tenant's log without the lock (see the
        module docstring). Returns "ok", "skipped" (already vouched, start
        pass), "stale" (reopened meanwhile; the reopen verified it in full),
        "rebuilt", "halted", "error" or "stopped"."""
        with self.lock:
            if self.fatal is not None:
                return "halted"
            log = self.sealer.open_log(tenant)
            if log is None:
                return "stale"
            if log.vouched and not periodic:
                return "skipped"
            job = log.verify_job()
            self.verify_progress[tenant] = (0, job.size)
            self.counters["verify_runs"] += 1

        def progress(done: int) -> None:
            self.verify_progress[tenant] = (done, job.size)

        unexpected: BaseException | None = None
        try:
            res = log.verify_files(job, on_progress=progress, pause_s=pause_s, stop=stop)
        except Exception as exc:  # noqa: BLE001 -- not a kind verify_files reports; fail closed below
            unexpected, res = exc, log_store.VerifyResult(False, "unexpected", repr(exc)[:300])
        finally:
            self.verify_progress.pop(tenant, None)
        with self.lock:
            if self.fatal is not None:
                return "halted"
            if self.sealer.open_log(tenant) is not log:
                return "stale"
            if unexpected is not None:
                # Owner decision (review of #329): fail closed. A verify that cannot finish is a failed
                # verify: HALT, stop vouching, sign nothing more.
                self._halt(log, f"{'periodic' if periodic else 'start-up'} verify failed unexpectedly: "
                                f"{res.reason}")
                return "halted"
            if res.ok:
                if not log.vouched:
                    _log.info("log verified in full; signing checkpoints", tenant=tenant, leaves=job.size,
                              checkpoints=job.checkpoints)
                log.vouched = True
                self.last_full_verify_ms[tenant] = self.clock()
                self._verified_at[tenant] = time.monotonic()
                return "ok"
            if res.kind == "stopped":
                return "stopped"
            if res.kind == "error":
                # An I/O error reading the log: not a verdict, so no HALT, but nothing is signed for the log
                # until a full verify passes (verify_loop retries un-vouched logs every few seconds).
                self.counters["verify_errors"] += 1
                log.vouched = False
                _log.error("verifying a log failed with an I/O error; nothing is signed for it until a full "
                           "verify passes", tenant=tenant, error=res.reason)
                return "error"
            if res.kind == "nodes" and not log.vouched:
                # The full open rebuilds the derived file, as at a full start. If it is the leaves that changed
                # since the log was opened, it refuses them (LogChanged).
                self.counters["nodes_rebuild_reopens"] += 1
                _log.warn("nodes.bin does not match the leaves; reopening the log in full to rebuild it",
                          tenant=tenant, reason=res.reason)
                try:
                    self.sealer.reopen(tenant)
                except log_store.TailNotSigned as exc:         # the files are good: no HALT
                    self._fail(str(exc))
                    return "halted"
                except log_store.LogIntegrityError as exc:
                    self._halt(log, f"tenant {tenant!r}: the full reopen refused the log ({exc})")
                    return "halted"
                except Exception as exc:  # noqa: BLE001 -- e.g. OSError: the next run retries the reopen
                    self.counters["verify_errors"] += 1
                    self._dedupe.pop(tenant, None)
                    _log.error("reopening a log to rebuild nodes.bin failed", tenant=tenant, error=repr(exc))
                    return "error"
                if self._try_reset(tenant) == "error":
                    return "error"
                self.last_full_verify_ms[tenant] = self.clock()
                self._verified_at[tenant] = time.monotonic()
                return "rebuilt"
            self._halt(log, f"{'periodic' if periodic else 'start-up'} verify failed: {res.reason}")
            return "halted"

    def fail_verify(self, reason: str) -> None:
        """The verify thread failed outside any one tenant's verify: stop the
        sealer (fail closed); nothing more is signed."""
        with self.lock:
            self.counters["verify_failures"] += 1
            self._fail(reason)

    def _halt(self, log: log_store.TenantLog, reason: str) -> None:
        """A failed background verify, or a checkpoint refused over a changed
        file (caller holds the lock): write HALT, so no later start opens this
        log until an operator looks, then stop this log."""
        self.counters["verify_failures"] += 1
        note = log.halt(reason)
        self._stop_tenant(log.tenant_id, f"{reason}; {note}")

    def verify_all(self, *, periodic: bool = False, pause_s: float = 0.0,
                   stop: threading.Event | None = None, reverify_s: float | None = None,
                   retry_s: float = RETRY_S, max_backoff_s: float = MAX_BACKOFF_S) -> dict[str, str]:
        """`verify_tenant` for every open log, one at a time; stops when the
        service or `stop` is stopped. A log that waits for a reopen, or that could
        not be read at the start (listed by its directory), is opened again
        here ("reopened"), with the same back-off.

        With `reverify_s` (the verify thread) each log is scheduled on its own
        (review of #329): a log not vouched for gets a start-up verify at once,
        a vouched one a low-priority re-check (`pause_s`) when its last full
        verify is `reverify_s` old, else "not-due". A log whose verify ended
        in an I/O error is retried after `retry_s`, then twice as long each
        time, at most `max_backoff_s` ("backing-off" meanwhile), on its own:
        it neither holds back nor is woken by the re-checks of the others."""
        results: dict[str, str] = {}
        with self.lock:
            waiting = self.sealer.awaiting_reopen()
            unread = {s.name: s for s in self.sealer.stopped() if not s.halted}
            tenants = self.sealer.tenants() + waiting + list(unread)
        for tenant in tenants:
            if stop is not None and stop.is_set():
                break
            this_periodic, this_pause = periodic, pause_s
            if reverify_s is not None:
                log = self.sealer.open_log(tenant)
                this_periodic = log is not None and log.vouched
                this_pause = pause_s if this_periodic else 0.0
                if this_periodic and tenant not in self._failing:
                    self._backoff.pop(tenant, None)       # vouched again (e.g. a full reopen): no longer failing
                if this_periodic and self.seconds_until_due(tenant, reverify_s) > 0:
                    results[tenant] = "not-due"
                    continue
                if not this_periodic and self._backoff.get(tenant, (0.0, 0.0))[1] > time.monotonic():
                    results[tenant] = "backing-off"
                    continue
            try:
                if tenant in unread:
                    results[tenant] = self._retry_unread(unread[tenant])
                elif tenant in waiting:
                    results[tenant] = self._retry_reopen(tenant, retry_s, max_backoff_s)
                else:
                    results[tenant] = self.verify_tenant(tenant, periodic=this_periodic, pause_s=this_pause,
                                                         stop=stop)
            except Exception as exc:  # noqa: BLE001 -- fail closed, as for a failed verify
                with self.lock:
                    log = self.sealer.open_log(tenant)
                    reason = f"verifying tenant {tenant!r} failed unexpectedly: {repr(exc)[:300]}"
                    if log is not None:
                        self._halt(log, reason)
                    else:
                        self.counters["verify_failures"] += 1
                        if tenant in unread:
                            self._fail(reason)
                        else:
                            self._stop_tenant(tenant, reason)
                results[tenant] = "halted"
            if results[tenant] == "error" and tenant not in waiting:
                self._back_off(tenant, retry_s, max_backoff_s)
            elif results[tenant] in ("ok", "rebuilt", "reopened") and tenant not in self._failing:
                self._backoff.pop(tenant, None)
            if self.fatal is not None:
                break
        # the longest current back-off of a failing log (0: none failing)
        now = time.monotonic()
        self.verify_backoff_s = max((w for t, (w, until) in list(self._backoff.items()) if t in tenants
                                     and (until > now or t not in self._failing or self.sealer.open_log(t) is None)), default=0.0)
        return results

    def seconds_until_due(self, tenant: str, reverify_s: float) -> float:
        """Seconds until `tenant`'s periodic re-check is due (0: due now)."""
        last = self._verified_at.get(tenant, self._started_at)
        return max(0.0, last + reverify_s - time.monotonic())

    def next_wake_s(self, reverify_s: float) -> float:
        """Seconds until the verify thread has work: a vouched log's re-check
        due, or a failing log's back-off ending (`reverify_s` if neither)."""
        try:
            waiting = self.sealer.awaiting_reopen()
            waiting += [s.name for s in self.sealer.stopped() if not s.halted]
            tenants = self.sealer.tenants() + waiting
        except RuntimeError:
            return 0.0
        now = time.monotonic()
        waits = []
        for t in tenants:
            log = self.sealer.open_log(t)
            if log is None and t not in waiting:
                continue
            if log is not None and log.vouched:
                waits.append(self.seconds_until_due(t, reverify_s))
            else:
                waits.append(max(0.0, self._backoff.get(t, (0.0, 0.0))[1] - now))
        return min(waits, default=reverify_s)

    def vouching(self) -> bool:
        """True when every log is open and has passed its full verify. Reads the
        flags without the service lock, so `/health` answers at once even
        while a full reopen holds it (a race only gives a momentary False: a
        log dropped after the flags were read is in `awaiting_reopen`, read last)."""
        if self.fatal is not None or self.sealer.stopped():
            return False
        try:
            logs = [self.sealer.open_log(t) for t in self.sealer.tenants()]
        except RuntimeError:        # the tenant map changed while it was read
            return False
        return all(log is not None and log.vouched for log in logs) and not self.sealer.awaiting_reopen()

    def health_info(self) -> dict:
        """The /health split: `ingesting` (leaves are taken, fsynced and acked)
        and `vouching` (every log verified in full, checkpoints are signed). With
        a second copy also `copy` (`ok` or `behind`) and how many tenants are
        behind; `main.py` adds `copy: off` without one. `tenants_halted` and
        `tenants_unreadable` count the logs that are not sealed while the others
        are; the log names them, since nobody has to sign in for `/health`. Never
        a reason for a 503: a restart would help none of them."""
        info = self.sealer.copy_info()
        return {"ingesting": self.fatal is None, "vouching": self.vouching(), **self._stopped_counts(),
                **{k: info[k] for k in ("copy", "copy_behind_tenants") if k in info}}

    def _stopped_counts(self) -> dict[str, int]:
        stopped = self.sealer.stopped()
        halted = sum(1 for s in stopped if s.halted)
        return {"tenants_halted": halted, "tenants_unreadable": len(stopped) - halted}

    # --- health and metrics ---------------------------------------------------
    def health(self, tick_s: float) -> str | None:
        if self.fatal is not None:
            return f"stopped: {self.fatal}"
        if self.last_tick_ms is not None and self.clock() - self.last_tick_ms > max(30_000, 3_000 * tick_s):
            return "the checkpoint tick has not run for too long"
        return None

    def metrics(self) -> dict:
        with self.lock:
            tenants = self.sealer.tenants()
            pending = sum(self.sealer.pending(t) for t in tenants)
            # leaves on disk (64 bytes each with nodes.bin); memory does not grow with it
            total = sum(self.sealer.tenant(t).size for t in tenants)
            waiting = len(self.sealer.awaiting_reopen())      # not open: their leaves cannot be counted
            stopped = self._stopped_counts()
            unvouched = waiting + sum(stopped.values()) + sum(1 for t in tenants if not self.sealer.tenant(t).vouched)
            running = list(self.verify_progress.values())
            last = [self.last_full_verify_ms.get(t) for t in tenants]
            # ADR-013 Amendment 1 owner answer 4: the largest per-tenant map.bin (threshold 1 GB)
            map_bytes = max((self.sealer.tenant(t).index.records * seal_index.st.MAP_REC for t in tenants), default=0)
        return {"map_bytes": map_bytes, **{k: v for k, v in self.sealer.copy_info().items() if k != "copy"},
                **self.counters, "tenants": len(tenants), "leaves_total": total, "leaves_pending_checkpoint": pending,
                "fatal": self.fatal is not None, "store": log_store.STORE_KIND, "warning": log_store.WARNING,
                "ingesting": self.fatal is None, "vouching": self.fatal is None and unvouched == 0,
                **stopped, "tenants_unvouched": unvouched, "tenants_awaiting_reopen": waiting,
                "verify_progress_leaves": sum(done for done, _ in running),
                "verify_total_leaves": sum(total_ for _, total_ in running),
                # the oldest full verify of any open log (0: some log has none yet)
                "last_full_verify_ms": min((x or 0 for x in last), default=0),
                "tenants_allowed": len(self.tenants_allowed.tenants) if self.tenants_allowed is not None else None,
                # 1 while the allow-list file is missing or unusable and the last good list is in use
                "tenant_list_stale": int(self.tenants_allowed is not None and self.tenants_allowed.stale is not None),
                # 1 while the list in use could not be saved as the last good list (retried every tick)
                "tenant_list_unsaved": int(self.tenants_allowed is not None and self.tenants_allowed.unsaved is not None),
                # the longest per-log back-off while a log fails with I/O errors (0: none failing)
                "verify_backoff_s": self.verify_backoff_s}
