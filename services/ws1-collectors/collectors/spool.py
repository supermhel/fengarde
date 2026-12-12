"""B2 fallback: a bounded on-disk spool for true zero-loss-under-flood.

The default B2 answer (docs/archive/superpowers/specs/2026-07-02-fengarde-v0.3-improvement-
plan.md, and CHANGELOG's "v0.3 B2") is shed-at-the-edge: a token bucket drops
excess datagrams before they ever reach the bus, protecting Redis from an
unbounded flood at the cost of losing the shed events. That's the right
default for most deployments (a dropped log during an actual DDoS is an
acceptable trade against an OOM'd SIEM), but it is NOT zero-loss.

If a deployment needs zero-loss-under-flood (e.g. a bank's audit-completeness
requirement extends to burst traffic, not just steady state), this module is
the opt-in second tier: instead of dropping a shed event, write it to a
bounded local file (FIFO, capped total bytes) and replay it into the bus once
capacity returns. This is still not INFINITE-loss-under-flood -- a spool has
a hard byte cap, so a flood that outlasts the cap still loses events past
that point -- but the loss boundary becomes an explicit, configurable,
observable number instead of "everything above the rate limit, forever."

Disabled by default (no behavior change unless SYSLOG_SPOOL_PATH is set).
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from shared.diskguard import (
    check_disk_headroom, DEFAULT_MIN_FREE_BYTES, DEFAULT_MIN_FREE_PCT,
)

DEFAULT_MAX_BYTES = 64 * 1024 * 1024  # 64 MiB


class BoundedSpool:
    """A FIFO, byte-capped, disk-backed queue of JSON-serializable dicts.

    One JSON object per line (JSONL). `append()` refuses once the file would
    exceed `max_bytes` -- the event is then truly lost (the caller counts
    this distinctly from a spooled event so operators can see the boundary
    being hit). `drain_into()` replays entries in FIFO order via a caller-
    supplied produce function, stopping at the first failure to preserve
    order (a later entry succeeding while an earlier one is still stuck would
    silently reorder events on replay).

    Single-process only (a `threading.Lock`, not a file lock) -- matches
    SyslogUDPServer's single-process deployment model.
    """

    POISON_PROBE_MIN = 3
    POISON_PROBE_MAX = 256
    LONE_POISON_PASSES = 10
    REDRIVE_MAX_LINES = 500

    def __init__(self, path: Path | str, max_bytes: int = DEFAULT_MAX_BYTES, *,
                 min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
                 min_free_pct: float = DEFAULT_MIN_FREE_PCT,
                 logger=None):
        self.path = Path(path)
        self.max_bytes = max_bytes
        # M4.6: a guardrail on the VOLUME's free space, independent of
        # max_bytes -- a generous per-spool byte cap still shares its disk
        # with the OpenSearch data dir, service logs, etc. See
        # shared/diskguard.py for why both an absolute and a percentage
        # floor are checked.
        self.min_free_bytes = min_free_bytes
        self.min_free_pct = min_free_pct
        # Gap-hunt (2026-08-26) #74/#75: the spool used to be silent about
        # every loss class -- corrupt lines skipped with a bare `continue`,
        # and the three append-refusal reasons (byte cap, disk-headroom
        # refusal, write OSError) collapsing into one undocumented False.
        # Optional logger (same pattern as TenantTokenBuckets) + counters
        # make the loss boundary observable; None keeps tests/embedded use
        # silent.
        self._log = logger
        self.corrupt_lines_skipped = 0
        # Drain observability (PR #166 review F166-4): a drain failing on a
        # still-down bus used to be invisible. Cumulative, in-process.
        self.replayed_total = 0
        self.produce_failures = 0       # produce() raised during a drain
        self.last_produce_error = ""    # most recent such error
        self.dead_lettered = 0          # poison events moved to the .dead file
        # .dead write refused (OSError / at cap): the event is NOT lost, it
        # stays in the spool and the pass stops (counts attempts, cumulative)
        self.dead_letter_write_failures = 0
        self._last_refusal_log: "dict[str, float]" = {}
        self._lock = threading.Lock()
        # PR #166 review: two concurrent drain_into() calls each rewrite the
        # file from their own snapshot and lose appended events. Serialize
        # whole drains (append() never takes this lock, so it stays O(1)).
        self._drain_lock = threading.Lock()
        # Poison probe window: widened while consecutive passes end "bus down"
        # on the same head, so a run of >3 poison events cannot wedge the spool.
        self._probe_window = self.POISON_PROBE_MIN
        self._probe_head: Optional[str] = None
        self._probe_passes = 0
        # Probe cursor: offset (from the head) of the next line to probe, so a
        # poison run longer than POISON_PROBE_MAX is walked across passes.
        self._probe_off = 1
        self.dead_letter_redriven = 0   # .dead events sent again by redrive_dead_letter()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_dir():
            # Live-Docker-caught (2026-08-21, ingestion-edge-redundancy step
            # 1): pointing SYSLOG_SPOOL_PATH at a directory (e.g. a named
            # volume's mount point itself, an easy mistake -- "give me a
            # spool location" reads as "give me a directory") used to be
            # silently accepted here, then every append()/drain_into() call
            # hit IsADirectoryError, caught by their own broad
            # `except OSError`, and no-op'd forever with zero error and zero
            # log -- a completely inert spool that LOOKED enabled ("syslog
            # zero-loss spool enabled" logged at startup) while losing every
            # event exactly as if it had never been turned on. Fail loud at
            # construction instead, same posture as RedisSessionStore
            # refusing to start without a signing secret -- a misconfigured
            # zero-loss feature must not silently degrade to zero-loss's
            # opposite.
            raise IsADirectoryError(
                f"SYSLOG_SPOOL_PATH must be a FILE path, not a directory: "
                f"{self.path} is a directory. Point it at a file inside your "
                f"mounted volume, e.g. {self.path}/spool.jsonl")
        if not self.path.exists():
            self.path.touch()
        # Determine the tail's well-formedness ONCE (a crash mid-append from a
        # PRIOR process may have left a partial, non-newline-terminated record).
        # After this process's first append or rewrite the file is guaranteed
        # newline-terminated, so _tail_known_good stays True and the O(1)
        # append path never re-reads the tail (the O(n) regression a naive
        # per-append guard would introduce).
        self._tail_known_good = self._check_tail_newline()

    def _check_tail_newline(self) -> bool:
        """True if the spool file is empty or its last byte is a newline."""
        try:
            size = self.path.stat().st_size
        except OSError:
            return True
        if size == 0:
            return True
        try:
            with self.path.open("rb") as f:
                f.seek(-1, 2)
                return f.read(1) == b"\n"
        except OSError:
            return True  # best-effort; a failure to read degrades to "safe"

    def append(self, event: dict) -> bool:
        """Append one event. Returns False (event NOT spooled, truly lost) if
        the spool is at capacity, the underlying VOLUME is critically low on
        free space, OR the write itself fails (disk full, permission error,
        etc.) -- all three are "this event didn't make it into the spool" to
        the caller, so none of them ever raise out of append().

        Gap-hunt (2026-08-26) #73: the three refusal classes are now logged
        distinctly (throttled) via the optional logger instead of collapsing
        into one silent False, so an operator raising the byte cap can see
        when the real cause was a permissions/mount error. The same fix keeps
        the file well-formed under a torn tail: if the last byte on disk is
        not ``\\n`` (a crash mid-append left a partial record), the new record
        is written on a line of its OWN (a terminator ``\\n`` first) instead of
        being concatenated onto the partial record -- a concatenation would
        silently corrupt the new *and* the old record into one unparseable
        line.
        """
        # Gap-hunt (2026-08-26) NEW-hunt #1: ensure_ascii=True (NOT False) so
        # that U+2028/U+2029 line separators and U+0085 NEL inside an event's
        # text are escaped as \\u2028/\\u2029/\\u0085 -- a raw such char in the
        # on-disk JSONL line would make drain_into()'s splitlines() split a
        # SINGLE event into two lines, silently destroying it at replay.
        line = json.dumps(event, ensure_ascii=True) + "\n"
        encoded = line.encode("utf-8")
        with self._lock:
            disk_ok, _detail = check_disk_headroom(
                self.path.parent, min_free_bytes=self.min_free_bytes, min_free_pct=self.min_free_pct)
            if not disk_ok:
                self._log_refusal("disk", min_free_bytes=self.min_free_bytes,
                                  detail=str(_detail))
                return False
            try:
                current = self.path.stat().st_size
            except OSError:
                current = 0
            # Torn-tail guard: only a non-empty file that does not end in a
            # newline needs a terminator byte prepended. The tail state was
            # checked ONCE at construction; every write this process performs
            # is newline-terminated, so after the first successful append the
            # flag is True and this read is skipped entirely (perf: the
            # 20k-append spool-drain test stays near-linear).
            prefix = b""
            if not self._tail_known_good and current > 0:
                try:
                    with self.path.open("rb") as f:
                        f.seek(-1, 2)
                        prefix = b"\n" if f.read(1) != b"\n" else b""
                except OSError:
                    prefix = b""
            if current + len(prefix) + len(encoded) > self.max_bytes:
                self._log_refusal("cap", max_bytes=self.max_bytes,
                                  size=current + len(prefix) + len(encoded))
                return False
            try:
                with self.path.open("ab") as f:
                    if prefix:
                        f.write(prefix)
                    f.write(encoded)
            except OSError as exc:
                self._log_refusal("write", error=str(exc), path=str(self.path))
                return False
            self._tail_known_good = True
            return True

    def _log_refusal(self, reason: str, **fields) -> None:
        """Throttled (1/sec per reason) structured warning for an append()
        refusal, keeping the three loss classes (disk-headroom, byte-cap,
        write-OSError) distinguishable in logs -- but NOT turning a flood
        into a log flood (same posture as the server's shed throttle)."""
        if self._log is None:
            return
        now = time.monotonic()
        if now - self._last_refusal_log.get(reason, 0.0) < 1.0:
            return
        self._last_refusal_log[reason] = now
        self._log.warn("spool append refused", reason=reason, **fields)

    def pending_count(self) -> int:
        with self._lock:
            try:
                with self.path.open("r", encoding="utf-8", errors="replace") as f:
                    return sum(1 for ln in f if ln.strip())  # blank lines are not events
            except OSError:
                return 0

    def pending_bytes(self) -> int:
        with self._lock:
            try:
                return self.path.stat().st_size
            except OSError:
                return 0

    @property
    def dead_letter_path(self) -> Path:
        """Sidecar JSONL holding events `drain_into(skip_poison=True)` gave up on."""
        return self.path.with_name(self.path.name + ".dead")

    def _dead_letter(self, lines: list[str]) -> list[str]:
        """Append poison lines to the sidecar (fsync'd, capped at max_bytes).

        Returns the lines it could NOT persist (a write error or the cap); the
        caller must keep those in the spool, so an event is never dropped just
        because the dead-letter file refused it. Stops at the first refusal so
        the unpersisted lines are a contiguous tail.

        Written BEFORE the spool rewrite that removes them, so a crash in
        between leaves a duplicate dead-letter line, never a lost event.
        """
        dl = self.dead_letter_path
        try:
            size = dl.stat().st_size
        except OSError:
            size = 0
        unpersisted: list[str] = []
        for k, line in enumerate(lines):
            data = (line + "\n").encode("utf-8")
            if size + len(data) > self.max_bytes:
                unpersisted = lines[k:]
                if self._log is not None:
                    self._log.warn("spool dead-letter full, poison event kept in spool",
                                   path=str(dl), max_bytes=self.max_bytes)
                break
            try:
                with dl.open("ab") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                size += len(data)
                self.dead_lettered += 1
            except OSError as exc:
                unpersisted = lines[k:]
                if self._log is not None:
                    self._log.warn("spool dead-letter write failed, poison event kept in spool",
                                   path=str(dl), error=str(exc))
                break
        self.dead_letter_write_failures += len(unpersisted)
        if self._log is not None and len(unpersisted) < len(lines):
            self._log.warn("spool drain dead-lettered poison event(s)",
                           count=len(lines) - len(unpersisted),
                           dead_lettered_total=self.dead_lettered)
        return unpersisted

    def drain_into(self, produce: Callable[[dict], None], *, limit: Optional[int] = None,
                   checkpoint_every: Optional[int] = None,
                   skip_poison: bool = False) -> int:
        """Serialized drain: one drain at a time per spool (PR #166 review: two
        concurrent drains lost appended events). Contract: `_drain_unlocked`."""
        with self._drain_lock:
            return self._drain_unlocked(produce, limit=limit,
                                        checkpoint_every=checkpoint_every,
                                        skip_poison=skip_poison)

    def _drain_unlocked(self, produce: Callable[[dict], None], *, limit: Optional[int] = None,
                        checkpoint_every: Optional[int] = None,
                        skip_poison: bool = False) -> int:
        """Replay spooled events in FIFO order via `produce(event) -> None`
        (raises on failure). Stops at the first failure (order-preserving) and
        rewrites the spool file to contain only the un-replayed remainder.
        Returns count replayed.

        **Delivery is AT-LEAST-ONCE, not exactly-once and not "at most the
        in-flight batch".** The file is rewritten only when the pass ends (or
        at a checkpoint, below), so a hard crash (SIGKILL, power loss) after k
        successful `produce()` calls but before the next rewrite replays those
        k events again on restart. Consumers must stay idempotent on
        `siem.ingest_id` (WS-3 does: it is the document `_id`). Reproduced by
        the PR #166 review (1000 spooled, crash at 900 -> 900 duplicates).

        `checkpoint_every=N` bounds that window: after every N replayed events
        the spool is atomically rewritten without them (and without anything
        before them), so a crash re-replays at most N events. Cost: one
        fsync'd rewrite of the remainder per N events (O(remaining) each), so
        pick N in the hundreds, not 1. Default None keeps the legacy
        one-rewrite-per-pass behaviour (the syslog loops use it).

        `skip_poison=True` stops one event the bus keeps rejecting from
        blocking the whole spool (head-of-line blocking). When `produce()` of
        the head fails, it is retried once; if it fails again, up to 3 following
        events are tried. If any of THOSE succeeds, the bus is up and the
        failing events are poison: they are moved to `<spool>.dead` (see
        `dead_letter_path`, capped at `max_bytes`) and replay continues. If none
        succeeds the bus is treated as down and the pass stops with the spool
        intact. This is a heuristic: it cannot tell a payload the bus rejects
        from a transient error that happened to hit the same event twice. The
        trade is deliberate (a wedged spool drops live events once the byte cap
        is hit); the dead-letter file keeps the event for an operator. Replay
        order is not preserved across a dead-lettered event.

        P1-6 (2026-07-21 audit): two fixes to the flood-recovery path itself:

        1. **O(n) instead of O(n^2).** The old version did
           ``remaining = remaining[1:]`` once per line -- a full list
           reallocation per iteration, O(n) work times n lines. Every line in
           ``lines`` is visited in order exactly once and either "consumed"
           (blank/corrupt/produced) or left as the stopping point, so the
           final remainder is always a single contiguous slice of the
           original list -- computed once via one index, not incrementally.
        2. **`produce()` (network I/O -- `bus.produce`, a Redis round-trip)
           no longer runs under ``self._lock``.** The lock used to be held
           for the entire drain, so ``SyslogUDPServer._try_spool()`` (called
           from every UDP handler while the rate limit is active) blocked on
           it for as long as the whole batch took -- stalling live datagram
           handling, i.e. re-creating kernel-level drops (P0-4) via a
           different path. The file is snapshotted under the lock, produced
           against OUTSIDE it, then the lock is re-acquired only to compute
           and write the final remainder. Concurrent `append()`s during that
           window are never lost: since this is the only method that ever
           rewrites the file (append() only appends) and only one
           drain thread exists (single-process spool-drain loop), the
           snapshot's line count `n` is guaranteed to be a stable prefix of
           the file when the lock is re-acquired -- any new content is simply
           `current_lines[n:]`, appended after our replayed/remaining split.
        """
        with self._lock:
            try:
                lines = self._read_lines_text().splitlines()
            except OSError:
                return 0
            if not lines:
                return 0
        n = len(lines)

        replayed = 0
        since_checkpoint = 0
        i = 0
        while i < n:
            if limit is not None and replayed >= limit:
                break
            line = lines[i]
            if not line.strip():
                i += 1
                continue
            event = self._parse_line(line, i)
            if event is None:
                i += 1
                continue
            try:
                produce(event)  # network I/O -- deliberately outside the lock
            except Exception as exc:
                self._note_produce_failure(exc)
                if not skip_poison:
                    break  # bus still unavailable / still over capacity; stop here
                advanced = self._probe_poison(produce, lines, i, n)
                if advanced is None:
                    break  # nothing after the head got through: bus down
                i, delivered, stop = advanced
                replayed += delivered
                since_checkpoint += delivered
                if stop:
                    break  # a poison line could not be parked: keep it, end the pass
            else:
                replayed += 1
                since_checkpoint += 1
                i += 1
            if checkpoint_every and since_checkpoint >= checkpoint_every and i < n:
                # Bound the crash-replay window: persist progress now.
                with self._lock:
                    try:
                        current = self._read_lines_text().splitlines()
                    except OSError:
                        current = None
                    if current is not None:
                        lines = lines[i:] + current[n:]
                        self._rewrite(lines)
                        n = len(lines)
                        i = 0
                        since_checkpoint = 0

        with self._lock:
            try:
                current_lines = self._read_lines_text().splitlines()
            except OSError:
                current_lines = lines  # best-effort: fall back to our snapshot
            newly_appended = current_lines[n:]  # anything appended since our read
            remaining = lines[i:] + newly_appended
            # count before the rewrite: if it raises, these events were still
            # delivered (PR #166 review #8: replayed_total missed them)
            self.replayed_total += replayed
            if replayed or remaining != current_lines:
                self._rewrite(remaining)
        return replayed

    def _read_lines_text(self) -> str:
        # PR #166 review: one invalid UTF-8 byte raised UnicodeDecodeError (not
        # an OSError) on every pass and wedged the spool for good. append()
        # writes ensure_ascii JSON, so a U+FFFD here can only mean corruption;
        # _parse_line skips that line as corrupt.
        return self.path.read_text(encoding="utf-8", errors="replace")

    def _parse_line(self, line: str, idx: int) -> Optional[dict]:
        try:
            if "�" in line:
                raise ValueError("undecodable bytes in spool line")
            return json.loads(line)
        except (ValueError, TypeError):
            # corrupt line (e.g. a torn write from a crash mid-append)
            # -- drop just this one line, don't block the rest of the
            # spool behind unparseable data forever. Gap-hunt (2026-08-26)
            # #74: count it and log it so a replay with corrupt lines
            # doesn't read as a fully-clean success -- the caller's
            # "replayed N" line and this counter together tell the truth.
            self.corrupt_lines_skipped += 1
            if self._log is not None:
                self._log.warn("spool drain skipped corrupt line",
                               line_no=idx + 1,
                               corrupt_total=self.corrupt_lines_skipped)
            return None

    def _note_produce_failure(self, exc: BaseException) -> None:
        self.produce_failures += 1
        self.last_produce_error = f"{type(exc).__name__}: {exc}"[:300]

    def _park(self, lines: list[str], i: int, j: int, failed: list[str]):
        """Dead-letter `failed` (all taken from lines[i:j]); the delivered probe
        event is lines[j]. Lines the .dead file refused stay in the spool: they
        are written back into lines[i:j+1] (length unchanged, so the caller's
        snapshot length stays valid) and the pass must stop. Returns
        (next_i, delivered, stop)."""
        left = self._dead_letter(failed)
        if not left:
            return j + 1, 1, False
        lines[j + 1 - len(left):j + 1] = left
        return j + 1 - len(left), 1, True

    def _probe_poison(self, produce, lines: list[str], i: int, n: int):
        """Head `lines[i]` failed once. Decide poison vs bus-down.

        Returns None (bus down: leave everything), or (next_i, delivered, stop)
        after dead-lettering the failing head (and any probed failures) and
        delivering the probe event that got through. `stop` means a failing
        line could not be written to `.dead` and was kept in the spool.
        """
        head = lines[i]
        # retry the head once: a single transient blip must not dead-letter it
        try:
            produce(json.loads(head))
            return i + 1, 1, False
        except Exception as exc:
            self._note_produce_failure(exc)
        failed = [head]
        probed = 0
        # PR #166 review: a fixed 3-event probe meant 4+ consecutive poison
        # events wedged the spool forever. Each pass that ends "bus down" on
        # the SAME head doubles the window (capped), and a cursor remembers how
        # far previous passes probed, so a poison run of any length is walked
        # across passes at bounded cost per pass.
        if head == self._probe_head:
            self._probe_window = min(self._probe_window * 2, self.POISON_PROBE_MAX)
            self._probe_passes += 1
        else:
            self._probe_head, self._probe_window = head, self.POISON_PROBE_MIN
            self._probe_passes = 1
            self._probe_off = 1
        start = i + self._probe_off
        if start > n:
            start = i + 1
        # lines before the cursor already failed in earlier passes: treat them
        # as failed again without re-probing (redrive recovers any false ones)
        skipped = 0
        for k in range(i + 1, start):
            line = lines[k]
            if line.strip() and self._parse_line(line, k) is not None:
                failed.append(line)
                skipped += 1
        j = start
        while j < n and probed < self._probe_window:
            line = lines[j]
            if not line.strip():
                j += 1
                continue
            event = self._parse_line(line, j)
            if event is None:
                j += 1
                continue
            probed += 1
            try:
                produce(event)
            except Exception as exc:
                self._note_produce_failure(exc)
                failed.append(line)
                j += 1
                continue
            self._probe_head, self._probe_window = None, self.POISON_PROBE_MIN
            self._probe_off = 1
            return self._park(lines, i, j, failed)
        if probed == 0 and skipped == 0 and self._probe_passes >= self.LONE_POISON_PASSES:
            # Nothing behind the head to tell poison from outage, and it has
            # failed this many passes in a row: park it. Safe even during an
            # outage, because redrive_dead_letter() sends it again once the
            # bus accepts events (PR #166 review: a lone poison event retried
            # and logged "bus refused" forever).
            if self._dead_letter(failed):
                return None  # not parked: leave it in the spool
            self._probe_head, self._probe_window = None, self.POISON_PROBE_MIN
            self._probe_off = 1
            return i + 1, 0, False
        # every probed event failed: advance the cursor (wrap to the start once
        # the whole tail has been walked so appended events are probed too)
        self._probe_off = j - i if j < n else 1
        return None

    def redrive_dead_letter(self, produce: Callable[[dict], None]) -> int:
        """Send `<spool>.dead` events again; keep only those still refused.

        PR #166 review: a bus flap can make the poison heuristic park GOOD
        events, and nothing ever sent them again. The collector calls this
        after a clean drain pass (bus demonstrably up), throttled; a true
        poison event costs one refused produce() per call. Returns the
        number delivered."""
        with self._drain_lock:
            dl = self.dead_letter_path
            try:
                lines = dl.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                return 0
            keep: list[str] = []
            sent = 0
            attempted = 0
            untouched: list[str] = []
            for idx, line in enumerate(lines):
                if not line.strip():
                    continue
                if attempted >= self.REDRIVE_MAX_LINES:
                    # bound the time _drain_lock is held; the rest waits for the
                    # next call (and is tried first then, so nothing starves)
                    untouched = [x for x in lines[idx:] if x.strip()]
                    break
                event = self._parse_line(line, idx)
                if event is None:
                    keep.append(line)  # corrupt: leave it for the operator
                    continue
                attempted += 1
                try:
                    produce(event)
                except Exception as exc:
                    self._note_produce_failure(exc)
                    keep.append(line)
                    continue
                sent += 1
            if sent or untouched:
                # count first: the file disappearing is what observers wait on
                self.dead_letter_redriven += sent
                rest = untouched + keep
                if rest:
                    self._rewrite(rest, target=dl)
                else:
                    dl.unlink()
            return sent

    def _rewrite(self, lines: list[str], target: Optional[Path] = None) -> None:
        """Atomically replace the spool file's contents; on a full disk fall
        back to shrinking the file in place (PR #166 review: the atomic temp
        file could never be written, so every pass re-delivered the same events
        and the spool never shrank until the cap dropped new ones)."""
        try:
            self._rewrite_atomic(lines, target=target)
        except OSError:
            dest = target if target is not None else self.path
            data = "".join(line + "\n" for line in lines).encode("utf-8")
            size = dest.stat().st_size
            if len(data) > size:
                raise  # in place needs the result to fit the existing bytes
            # shortcut: in-place shrink is not crash-atomic (a crash mid-write
            # can tear one line, which the next drain skips as corrupt); only
            # reached when the disk cannot hold a temp copy of the remainder.
            with dest.open("r+b") as f:
                f.write(data)
                f.truncate()
                f.flush()
                os.fsync(f.fileno())
            if dest == self.path:
                self._tail_known_good = True
            if self._log is not None:
                self._log.warn("spool rewritten in place (atomic rewrite failed)",
                               path=str(dest), bytes=len(data))

    def _rewrite_atomic(self, lines: list[str], target: Optional[Path] = None) -> None:
        """Atomically replace the spool file's contents (temp file + os.replace)
        so a crash mid-rewrite never leaves a truncated/corrupt spool."""
        dest = target if target is not None else self.path
        fd, tmp_path = tempfile.mkstemp(dir=str(dest.parent), prefix=".spool-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                for line in lines:
                    f.write(line + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, dest)
            # Durability (R4-#78): fsync the parent directory so the rename
            # itself is persisted, not just the file contents -- otherwise a
            # crash right after os.replace can still lose the new name.
            try:
                dir_fd = os.open(str(dest.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass  # directory fsync is best-effort (some platforms unsupported)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        # Rewritten output is newline-terminated by construction.
        if dest == self.path:
            self._tail_known_good = True
