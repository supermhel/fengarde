"""WS-10 sealer service: the bus side of the per-tenant logs (ADR-013 WP-2).

Consumes `seal.leaves` (group `cg-seal`) and produces `seal.receipts` and
`seal.checkpoints` (contracts/bus-topics.md, "Evidence sealing"). `raw.events`
is not consumed yet: raw leaves are WP-5. WS-3 produces `seal.leaves` (WP-3).

Memory is bounded per tenant: the tree and the checkpoints stay on disk
(`tile_store`, `log_store.CheckpointIndex`), and the dedupe map holds at most
`dedupe_window` entries. A tick publishes at most `PUBLISH_MAX_PER_TICK`
checkpoints per tenant, read from the file as it goes, so a lost watermark
republishes the backlog over several ticks instead of loading it at once.

Delivery is at-least-once. The rules (the WP-2a design note, PR #264):

- **Dedupe on the leaf hash.** A leaf input is deterministic in its message, so a
  redelivered message gives the same 32-byte hash. Each tenant keeps a bounded
  map of its last `dedupe_window` leaf hashes -> leaf index, rebuilt from
  `leaves.bin` at startup and after a reopen. Duplicates inside one batch are
  dropped too. A duplicate older than the window appends a second, identical
  leaf (it cannot be told apart from a new arrival); its receipt names the new
  index, and both indexes prove the same content.
- **Ack only after fsync.** Per batch and tenant: append, then `TenantLog.sync()`,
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
- **A poisoned log** (`LogPoisoned`: a failed write that could not be undone, a
  failed fsync) fails that tenant's messages and is reopened at once, which
  re-reads and re-verifies it. If the reopen finds a log that no longer
  verifies, `on_fatal` is called: `main.py` stops the service, which then
  refuses to start until an operator looks (startup verifies every log). A
  failed fsync whose cut-back fails too is fatal as well, without a reopen;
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

import log_store
from sealer import Sealer

TOPIC_IN = "seal.leaves"
GROUP = "cg-seal"
TOPIC_RECEIPTS = "seal.receipts"
TOPIC_CHECKPOINTS = "seal.checkpoints"
DEADLETTER = f"{TOPIC_IN}.deadletter"
RECEIPT_MAX_LEAVES = 1000                 # contracts/bus-topics.md: <= 1,000 leaves per message
DEFAULT_DEDUPE_WINDOW = 100_000           # per tenant; about 200 bytes per entry in memory
PUBLISH_MAX_PER_TICK = 500                # checkpoints per tenant per tick

_log = get_logger("ws10-sealer")


class InvalidLeaf(ValueError):
    """A `seal.leaves` message that does not match the contract."""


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
        leaf_input = sealing.doc_leaf_input(tenant, payload.get("doc_type"), payload.get("doc_id"),
                                            payload.get("doc_sha256"))
    except ValueError as exc:
        raise InvalidLeaf(str(exc)) from None
    return {"tenant_id": tenant, "doc_type": payload["doc_type"], "doc_id": payload["doc_id"],
            "doc_sha256": payload["doc_sha256"], "leaf_input": leaf_input,
            "leaf_hash": sealing.leaf_hash(leaf_input)}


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
    return {"v": 1, "tenant_id": cp["tenant_id"], "kind": cp["kind"], "tree_size": cp["tree_size"],
            "root_hash": cp["root_hash"], "time_ms": cp["time_ms"], "key_id": cp["key_id"],
            "signature": cp["_sig"].hex(), "prev_tree_size": prev_size,
            "consistency_proof": sealing.proof_to_hex(proof), "store": cp["store"]}


class SealerService:
    """The `seal.leaves` handler (single and batch) plus the checkpoint tick."""

    batch_max = 500

    def __init__(self, sealer: Sealer, bus, *, dedupe_window: int = DEFAULT_DEDUPE_WINDOW,
                 clock: Callable[[], int] | None = None, on_fatal: Callable[[str], None] | None = None):
        if dedupe_window < 1:
            raise ValueError("dedupe_window must be positive")
        self.sealer = sealer
        self.bus = bus
        self.dedupe_window = dedupe_window
        self.clock = clock or (lambda: int(time.time() * 1000))
        self.on_fatal = on_fatal or (lambda reason: None)
        self.lock = threading.Lock()
        self.fatal: str | None = None
        self.last_tick_ms: int | None = None
        self.counters = {"leaves_appended": 0, "duplicates_suppressed": 0, "invalid_deadlettered": 0,
                         "receipts_published": 0, "checkpoints_written": 0, "checkpoints_published": 0,
                         "poison_reopens": 0, "reopen_errors": 0, "tenant_errors": 0}
        self._dedupe: dict[str, OrderedDict[bytes, int]] = {}
        # tenant -> number of its stored checkpoints already published, kept
        # in the tenant's `published` file across restarts and reopens.
        self._published: dict[str, int] = {}
        for t in sealer.tenants():
            self._reset_tenant(t)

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
        for r in log.repairs:
            _log.warn("crash repair at open", tenant=tenant, repair=r)

    def _remember(self, tenant: str, h: bytes, index: int) -> None:
        d = self._dedupe.setdefault(tenant, OrderedDict())
        d[h] = index
        d.move_to_end(h)
        while len(d) > self.dedupe_window:
            d.popitem(last=False)

    def _poisoned(self, tenant: str, exc: BaseException) -> None:
        """Reopen a poisoned log (caller holds the lock). A reopen that finds a
        log which no longer verifies is fatal."""
        old = self.sealer.open_log(tenant)
        if old is not None and old.cut_back_failed:
            self._fail(f"{old.cut_back_failed}; not reopening, because a reopen could read leaves whose write "
                       "failed back from the page cache")
            return
        self.counters["poison_reopens"] += 1
        _log.error("tenant log poisoned; reopening to re-verify", tenant=tenant, error=repr(exc))
        try:
            self.sealer.reopen(tenant)
        except log_store.LogIntegrityError as integrity:
            self._fail(f"tenant {tenant!r}: the log does not verify after a failed write ({integrity})")
            return
        except Exception as io_exc:  # noqa: BLE001 -- e.g. an OSError: the tenant's next message retries
            self.counters["reopen_errors"] += 1
            self._dedupe.pop(tenant, None)
            _log.error("reopening a poisoned log failed; the next message for this tenant retries", tenant=tenant,
                       error=repr(io_exc))
            return
        self._reset_tenant(tenant)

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
                self.counters["invalid_deadlettered"] += 1
                _log.warn("invalid seal.leaves message dead-lettered", reason=str(exc))
                continue
            by_tenant.setdefault(leaf["tenant_id"], []).append((i, leaf))
        for tenant, items in by_tenant.items():
            err = self._seal_tenant(tenant, items)
            if err is not None:
                for i, _ in items:
                    results[i] = err
        return results

    def _seal_tenant(self, tenant: str, items: list[tuple[int, dict]]) -> Exception | None:
        with self.lock:
            if self.fatal is not None:
                return RuntimeError(f"sealer stopped: {self.fatal}")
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
                elif unsynced_hit:
                    log.sync()
                tree_size = log.size
                entries = [{"leaf_kind": "doc", "doc_type": leaf["doc_type"], "id": leaf["doc_id"],
                            "sha256": leaf["doc_sha256"], "leaf_index": index_of[leaf["leaf_hash"]]}
                           for _, leaf in items]
            except log_store.LogPoisoned as exc:
                self._poisoned(tenant, exc)
                return exc
            except log_store.LogIntegrityError as exc:
                self._fail(f"tenant {tenant!r}: {exc}")
                return exc
            except Exception as exc:  # noqa: BLE001 -- an append undone by log_store; redelivered
                self.counters["tenant_errors"] += 1
                _log.error("sealing a batch failed; not acked", tenant=tenant, error=repr(exc))
                return exc
        # The leaves are durable: publish their receipts (outside the lock).
        try:
            for start in range(0, len(entries), RECEIPT_MAX_LEAVES):
                chunk = entries[start:start + RECEIPT_MAX_LEAVES]
                self.bus.produce(TOPIC_RECEIPTS, key=tenant,
                                 payload={"v": 1, "tenant_id": tenant, "tree_size": tree_size, "leaves": chunk})
                self.counters["receipts_published"] += 1
        except Exception as exc:  # noqa: BLE001 -- redelivery re-publishes through the dedupe map
            return exc
        return None

    # --- checkpoints ----------------------------------------------------------
    def tick(self) -> dict:
        """Cut every due checkpoint and publish every stored checkpoint not yet
        published. Returns {"written": n, "published": n, "errors": {tenant: repr}}."""
        now = self.clock()
        out: dict[str, Any] = {"written": 0, "published": 0, "errors": {}}
        with self.lock:
            if self.fatal is not None:
                return out
            res = self.sealer.tick(now)
            out["written"] = len(res.checkpoints)
            self.counters["checkpoints_written"] += len(res.checkpoints)
            for tenant, exc in res.errors.items():
                out["errors"][tenant] = repr(exc)
                self.counters["tenant_errors"] += 1
                if isinstance(exc, log_store.LogPoisoned):
                    self._poisoned(tenant, exc)
                elif isinstance(exc, log_store.LogIntegrityError):
                    self._fail(f"tenant {tenant!r}: {exc}")
                else:
                    _log.error("checkpoint failed", tenant=tenant, error=repr(exc))
            todo: list[tuple[str, int, dict]] = []
            for tenant in self.sealer.tenants():
                log = self.sealer.tenant(tenant)
                done = self._published.get(tenant, 0)
                if done >= len(log.checkpoints):
                    continue
                try:
                    prev = log.checkpoints[done - 1] if done > 0 else None
                    for n, cp in enumerate(log.checkpoints.iter_from(done, done + PUBLISH_MAX_PER_TICK), done + 1):
                        todo.append((tenant, n, checkpoint_message(log, cp, prev)))
                        prev = cp
                except log_store.LogIntegrityError as exc:   # a stored line changed on disk
                    self._fail(f"tenant {tenant!r}: {exc}")
                    return out
            self.last_tick_ms = now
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
        return {**self.counters, "tenants": len(tenants), "leaves_total": total, "leaves_pending_checkpoint": pending,
                "fatal": self.fatal is not None, "store": log_store.STORE_KIND, "warning": log_store.WARNING}
