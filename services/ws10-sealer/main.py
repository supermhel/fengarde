"""WS-10 sealer entrypoint (ADR-013 WP-2b).

Bus contract (contracts/bus-topics.md, "Evidence sealing"):
  consume  `seal.leaves`       (group `cg-seal`)  -- produced by WS-3 from WP-3 on
  produce  `seal.receipts`     keyed by tenant_id  -- leaf -> leaf index, after fsync
  produce  `seal.checkpoints`  keyed by tenant_id  -- signed tree heads + consistency proofs
`raw.events` (group `cg-seal`) is WP-5 and not consumed here.

Startup, in this order; any failure refuses to start:
  1. prod gate (`FENGARDE_PROFILE=prod`): Redis password, no OpenSearch settings
     in this service's environment (ADR-013 decision 1: the sealer has no
     OpenSearch access), and a key file that only its owner can read;
  2. the signing key from `SEAL_KEY_FILE` (written once by keygen.py; never
     from the environment, never logged: only its key id);
  3. the production allow-list (design note DN-7): every signer is an
     `Ed25519Signer`, and verification is `TrustedKeys.verify` over the own
     key plus any retired keys in `SEAL_TRUSTED_KEYS_FILE`;
  4. the OS lock on the store (one writer, DN-3), then the `Sealer`, which opens
     every tenant log fast (`defer_verify=True`): sizes, the tree's frontier
     and the last checkpoint are checked. A log that fails even that is
     stopped, and the others are sealed; the start is refused if not one opens;
  5. the tenant allow-list (`shared.tenant_allowlist`: `FENGARDE_TENANTS`, else
     `FENGARDE_TENANTS_FILE`, else `default` plus `TENANT_ID`), after the lock
     because it keeps its last good copy in the store and, with the file
     missing or unusable, starts on that copy (stale); an unusable list with no
     saved copy refuses to start.

A start compares every log with its signed tail record and halts one that
does not hold what the record says, or has none (ADR-013 Amendment 3).
`--accept-unsigned [--yes] [--tenant ID]` runs no service: it gives an existing
store its first records, once (`accept_unsigned.py`).

Then the shared runner consumes `seal.leaves` at once (leaves are fsynced and
acked), a timer thread runs `SealerService.tick()` every `SEAL_TICK_S`
seconds, and a verify thread checks every log in full (`verify_all`). No
checkpoint is signed or published for a log before its full verify passes
(owner decision 2026-12-15); a log that fails it is halted
and gets a `HALT` file, and the other tenants go on. After that the same thread re-checks each log
`SEAL_REVERIFY_S` seconds (default one day) after its last full verify, each on
its own schedule, at low priority
(`SEAL_REVERIFY_PAUSE_S` of sleep per 1 MiB read) and halts on any mismatch.
`/health` reports `ingesting` and `vouching` apart; `/metrics` the progress. A log that no longer verifies
after a failed write is halted too, and stays so after a restart until an operator
looks, because startup verifies every log. A failed fsync whose cut-back fails
too leaves a `HALT` file in the tenant's directory, which keeps the log halted until
an operator removes it. A halted log is not sealed and its messages wait; an error
line says so every hour. When no log is left that can be sealed, the service
stops (exit 3), and a start with none is refused (exit 2).

`SEAL_COPY_DIR` keeps a second copy of every newest tail record on another
volume (ADR-013 Amendment 4, off without it): a start then compares the logs
with both places. `--copy set-up|stop [--yes]` sets it up or ends it
(`copy_command.py`).

The store is local and not write-once (ADR-013 decision 2): it detects
changes made through OpenSearch, not by the host admin.

Exit codes: 1 prod gate, 2 startup refused, 3 stopped on an integrity failure.
"""
from __future__ import annotations

import argparse
import errno
import math
import os
import stat
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))

from shared.log import get_logger  # noqa: E402

import accept_unsigned  # noqa: E402
import copy_command  # noqa: E402
import log_store  # noqa: E402
from ed25519_signer import Ed25519Signer, TrustedKeys  # noqa: E402
from sealer import KeyMap, Sealer  # noqa: E402
from service import (DEFAULT_DEDUPE_WINDOW, GROUP, GROUP_CATCHUP, TOPIC_CATCHUP, TOPIC_IN,  # noqa: E402
                     CatchupHandler, SealerService)
from shared.tenant_allowlist import PERSIST_NAME, TenantAllowList, TenantListError  # noqa: E402
from store_lock import StoreLock, StoreLocked  # noqa: E402
from tail_copy import NOT_AVAILABLE, CopyNotAvailable  # noqa: E402

SERVICE = "ws10-sealer"
DEFAULT_STORE_DIR = "/var/lib/fengarde/seal"
DEFAULT_KEY_FILE = "/run/fengarde/seal-key/signing-key.pem"
DEFAULT_TICK_S = 5.0
DEFAULT_REVERIFY_S = 86_400.0
DEFAULT_REVERIFY_PAUSE_S = 0.1
DEFAULT_PORT = 8010
# The handler fails a valid message only when a log, the disk or the bus fails (invalid
# input is dead-lettered and acked by the service itself), and no number of failures is a
# reason to drop a leaf. So none is counted. The messages of a tenant whose log is stopped
# or fails wait instead (`sealer.LogStopped`), and those of the others go on. After half to
# all of BUS_REFUSED_MAX_WAIT_HOURS the runner moves them to `<topic>.deadletter`, because
# one that waits for ever keeps the whole stream from being trimmed. They are kept there,
# and `tools/dlq_peek.py --requeue` puts them back once the log is repaired.
MAX_REDELIVERIES = sys.maxsize
CLAIM_IDLE_MS = 60_000           # the runner's: when a message that a stopped process had read is read again
CATCHUP_SETTLE_S = 2 * CLAIM_IDLE_MS / 1000
EXIT_REFUSED = 2
EXIT_FATAL = 3

_log = get_logger(SERVICE)


class StartupRefused(RuntimeError):
    """The sealer cannot start safely; the message says why (never key material)."""


def opensearch_env_problems(env: dict[str, str]) -> list[str]:
    names = sorted(k for k in env if k.upper().startswith("OPENSEARCH"))
    if not names:
        return []
    return [f"the sealer must not have OpenSearch access (ADR-013 decision 1); remove {', '.join(names)} "
            "from its environment"]


def key_file_problems(path: Path) -> list[str]:
    """What is wrong with the key file's type and mode. Mode bits are POSIX only."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return [f"no signing key at {path} (SEAL_KEY_FILE); the ws10-seal-keygen one-shot writes it"]
    if not stat.S_ISREG(st.st_mode):
        return [f"the signing key {path} is not a regular file"]
    if os.name != "nt" and st.st_mode & 0o077:
        return [f"the signing key {path} has permission bits for group or others "
                f"(mode {stat.S_IMODE(st.st_mode):04o}); it must be 0400 or 0600"]
    return []


def load_signer(path: Path) -> Ed25519Signer:
    try:
        return Ed25519Signer.from_pem(Path(path).read_bytes())
    except FileNotFoundError:
        raise StartupRefused(key_file_problems(Path(path))[0]) from None
    except (ValueError, TypeError) as exc:
        raise StartupRefused(f"{path} is not an Ed25519 private key ({type(exc).__name__})") from None


def load_trusted(own: Ed25519Signer, extra_file: Path | None = None) -> TrustedKeys:
    """The own public key plus retired keys, one 64-hex-digit raw key per line
    (`#` comments allowed), so checkpoints signed before a rotation verify."""
    trusted = TrustedKeys([own.public_key])
    if extra_file is None:
        return trusted
    for n, line in enumerate(Path(extra_file).read_text(encoding="utf-8").splitlines(), 1):
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        try:
            trusted.add(bytes.fromhex(text))
        except ValueError as exc:
            raise StartupRefused(f"{extra_file} line {n}: not a usable Ed25519 public key ({exc})") from None
    return trusted


def check_production_keys(keys: KeyMap, trusted: TrustedKeys) -> None:
    """DN-7 allow-list: an `Ed25519Signer` for every tenant, `TrustedKeys.verify`
    as the verify function, and every signer's key trusted by it."""
    signers = [keys.default, *keys.per_tenant.values()]
    wrong = sorted({type(s).__name__ for s in signers if type(s) is not Ed25519Signer})
    if wrong:
        raise StartupRefused(f"only Ed25519Signer may sign in production, got {', '.join(wrong)}")
    # The membership check runs before the identity check below: TrustedKeys now
    # comes from services/shared (ADR-013 WP-4) and mypy narrows `trusted` after an `is` test.
    untrusted = [s.key_id for s in signers if s.key_id not in trusted]
    verify = keys.verify
    if getattr(verify, "__self__", None) is not trusted or getattr(verify, "__func__", None) is not TrustedKeys.verify:
        raise StartupRefused("the verify function must be TrustedKeys.verify")
    if untrusted:
        raise StartupRefused(f"signing key(s) not in the trusted set: {', '.join(untrusted)}")


def load_tenants(env: dict[str, str] | None = None, store: Path | None = None) -> TenantAllowList:
    """The allow-list, keeping its last good copy in the store (review of #329):
    a restart while the file is missing or unusable uses that copy, marked
    stale, with an error line and the `tenant_list_stale` metric."""
    try:
        tenants = TenantAllowList(env, persist=Path(store) / PERSIST_NAME if store is not None else None)
    except TenantListError as exc:
        raise StartupRefused(f"the tenant allow-list is not usable ({exc})") from None
    if tenants.stale is not None:
        _log.error("the tenant allow-list file is missing or unusable; using the last good list",
                   reason=tenants.stale, allowed_tenants=len(tenants.tenants))
    return tenants


def open_sealer(store: Path, keys: KeyMap, *, copy: Path | None = None, defer_verify: bool = True
                ) -> tuple[StoreLock, Sealer]:
    """Take the store lock, then open every tenant log (fast by default: the
    full verify runs in the background, see `verify_loop`)."""
    try:
        lock = StoreLock(store)
    except StoreLocked as exc:
        raise StartupRefused(str(exc)) from None
    try:
        return lock, Sealer(store, keys, defer_verify=defer_verify, copy=copy)
    except CopyNotAvailable as exc:              # says nothing about any log
        lock.release()
        raise StartupRefused(f"{NOT_AVAILABLE}: {exc}. Nothing was compared or changed; this says nothing about the logs. "
                             f"{exc.do}") from None
    except log_store.CopyMismatch as exc:        # begins with `log_store.COPY_VERDICT`
        lock.release()
        raise StartupRefused(str(exc)) from None
    except log_store.LogIntegrityError as exc:
        lock.release()
        raise StartupRefused(f"a stored log does not verify; not starting ({exc})") from None
    except OSError as exc:
        # an I/O error while reading the store (e.g. EIO checking for HALT) refuses, exit 2, like a bad log
        lock.release()
        if exc.errno in (errno.EMFILE, errno.ENFILE):
            raise StartupRefused(f"too many open files; not starting ({exc.strerror})") from None
        raise StartupRefused(f"reading the store failed; not starting ({exc!r})") from None
    except BaseException:
        lock.release()
        raise


def tick_loop(service: SealerService, shutdown: threading.Event, tick_s: float) -> None:
    """Tick at once (publishes the last stored checkpoints after a restart),
    then every `tick_s` seconds until shutdown. While a tick leaves more to
    sign, the next one waits only as long as it took: the leaves that come in
    meanwhile get as much time under the lock as signing. An error is logged
    and the loop goes on; `/health` reports a tick that stopped running."""
    while True:
        wait, start = tick_s, time.monotonic()
        try:
            service.tick()
            if service.backlog:
                wait = min(tick_s, max(0.01, time.monotonic() - start))
        except Exception as exc:  # noqa: BLE001 -- logged; health shows a stale tick
            _log.error("checkpoint tick failed", error=repr(exc))
        if shutdown.wait(wait):
            return


START_RETRY_S = 5.0
MAX_VERIFY_BACKOFF_S = 3600.0               # the longest wait between verifies of a log failing with I/O errors
MAX_INTERVAL_S = 30 * 86_400.0       # well below threading.TIMEOUT_MAX on every platform


def interval_problems(tick_s: float, reverify_s: float, pause_s: float) -> str | None:
    """Why the timing settings cannot be used, or None. NaN, infinity and
    values past 30 days are refused: an Event.wait on them fails or never
    returns, which would silently stop the tick or the periodic re-check."""
    for name, value, low_ok in (("SEAL_TICK_S", tick_s, False), ("SEAL_REVERIFY_S", reverify_s, False),
                                ("SEAL_REVERIFY_PAUSE_S", pause_s, True)):
        if not math.isfinite(value) or value > MAX_INTERVAL_S or value < 0 or (value == 0 and not low_ok):
            return (f"{name} must be a finite number of seconds, {'at least 0' if low_ok else 'above 0'} "
                    f"and at most {int(MAX_INTERVAL_S)} (got {value!r})")
    if pause_s > 60:
        return f"SEAL_REVERIFY_PAUSE_S must be at most 60 seconds per 1 MiB read (got {pause_s!r})"
    return None


def verify_loop(service: SealerService, shutdown: threading.Event, reverify_s: float, pause_s: float) -> None:
    """Verify every log not vouched for at once (retrying every few seconds
    until all are), then re-check every log every `reverify_s` seconds at low
    priority. A failed verify, and any unexpected exception in it, halts that
    log (`SealerService.verify_tenant`, fail closed); an I/O error
    un-vouches the log, so the loop goes back to the quick retries for it and
    nothing is signed meanwhile."""
    announced = False
    while not shutdown.is_set():
        res: dict[str, str] = {}
        try:
            # each log on its own schedule (review of #329): a log failing with I/O errors backs off on
            # its own (doubling from START_RETRY_S, at most MAX_VERIFY_BACKOFF_S; `verify_backoff_s`),
            # and every other log keeps its periodic re-check
            res = service.verify_all(pause_s=pause_s, stop=shutdown, reverify_s=reverify_s,
                                     retry_s=START_RETRY_S, max_backoff_s=MAX_VERIFY_BACKOFF_S)
            if service.fatal is not None:
                return
        except Exception as exc:  # noqa: BLE001 -- fail closed: the sealer stops, nothing more is signed
            service.fail_verify(f"the background verify failed unexpectedly: {repr(exc)[:300]}")
            return
        vouching = service.vouching()
        if vouching and not announced:
            _log.info("every log verified in full", tenants=len(res))
            announced = True
        step = min(START_RETRY_S, reverify_s)
        until = time.monotonic() + max(service.next_wake_s(reverify_s), step)    # re-check due or back-off ending
        while True:                        # in steps: a message's reopen may fail while this thread sleeps
            if shutdown.wait(min(step, max(0.0, until - time.monotonic()))):
                return
            if time.monotonic() >= until or service.next_wake_s(reverify_s) <= 0:
                break


def main(argv: list[str] | None = None) -> int:
    from shared.bus import Bus
    from shared.prodcheck import prod_or_die
    from shared.runner import serve

    ap = argparse.ArgumentParser(description="WS-10 sealer. Without options: run the service.")
    ap.add_argument("--accept-unsigned", action="store_true",
                    help="list the logs that have no signed tail record, then exit (INTERFACE.md, The signed tail)")
    ap.add_argument("--yes", action="store_true", help="with --accept-unsigned: accept them as they stand, once; with "
                                                          "--copy: do what the list says")
    ap.add_argument("--tenant", metavar="ID", help="with --accept-unsigned: only this tenant's log, also if a start "
                                                   "refuses its record")
    ap.add_argument("--copy", choices=("set-up", "stop"),
                    help="set up the second copy of the tail records in SEAL_COPY_DIR, or stop it: lists what it would do, "
                         "then exits (INTERFACE.md, The second copy)")
    ap.add_argument("--copy-size", metavar="N", type=int,
                    help="with --accept-unsigned --tenant and SEAL_COPY_DIR: the size that the list shows for the copy's record")
    args = ap.parse_args(argv)
    if args.accept_unsigned and args.copy:
        ap.error("--accept-unsigned and --copy are two commands")
    if args.tenant is not None and not args.accept_unsigned:
        ap.error("--tenant needs --accept-unsigned")
    if args.copy_size is not None and args.tenant is None:
        ap.error("--copy-size needs --accept-unsigned --tenant")
    if args.yes and not (args.accept_unsigned or args.copy):
        ap.error("--yes needs --accept-unsigned or --copy")
    store = Path(os.getenv("SEAL_STORE_DIR", DEFAULT_STORE_DIR))
    key_file = Path(os.getenv("SEAL_KEY_FILE", DEFAULT_KEY_FILE))
    copy = Path(value) if (value := os.getenv("SEAL_COPY_DIR")) else None
    trusted_file = os.getenv("SEAL_TRUSTED_KEYS_FILE") or None
    tick_s = float(os.getenv("SEAL_TICK_S", str(DEFAULT_TICK_S)))
    reverify_s = float(os.getenv("SEAL_REVERIFY_S", str(DEFAULT_REVERIFY_S)))
    reverify_pause_s = float(os.getenv("SEAL_REVERIFY_PAUSE_S", str(DEFAULT_REVERIFY_PAUSE_S)))
    dedupe = int(os.getenv("SEAL_DEDUPE_WINDOW", str(DEFAULT_DEDUPE_WINDOW)))
    port = int(os.getenv("PORT", str(DEFAULT_PORT)))
    problem = interval_problems(tick_s, reverify_s, reverify_pause_s)
    if problem:
        print(f"ws10-sealer: {problem}", file=sys.stderr)
        return EXIT_REFUSED

    prod_or_die(SERVICE, rbac=False,
                extra=tuple(opensearch_env_problems(dict(os.environ)) + key_file_problems(key_file)))
    try:
        signer = load_signer(key_file)
        trusted = load_trusted(signer, Path(trusted_file) if trusted_file else None)
        keys = KeyMap(signer, trusted.verify)
        check_production_keys(keys, trusted)
        if args.accept_unsigned:
            return accept_unsigned.run(store, keys, yes=args.yes, tenant=args.tenant, copy=copy, copy_size=args.copy_size)
        if args.copy:
            if copy is None:
                raise StartupRefused("SEAL_COPY_DIR is not set, so --copy does not know which directory is meant")
            return (copy_command.set_up if args.copy == "set-up" else copy_command.stop)(store, copy, keys, yes=args.yes)
        lock, sealer = open_sealer(store, keys, copy=copy)
        try:
            tenants = load_tenants(store=store)      # after the lock: it writes the last good list into the store
        except StartupRefused:
            sealer.close()
            lock.release()
            raise
    except StartupRefused as exc:
        _log.error("refusing to start", reason=str(exc))
        print(f"ws10-sealer: refusing to start: {exc}", file=sys.stderr)
        return EXIT_REFUSED

    shutdown = threading.Event()
    service = SealerService(sealer, Bus(), dedupe_window=dedupe, on_fatal=lambda reason: shutdown.set(),
                            tenants=tenants, catchup_settle_s=CATCHUP_SETTLE_S)
    if service.tenants_allowed is None:      # None accepts every tenant: tests only, never the service
        print("ws10-sealer: refusing to start: no tenant allow-list", file=sys.stderr)
        return EXIT_REFUSED
    fast = [t for t in sealer.tenants() if not sealer.tenant(t).vouched]
    _log.info("sealer started", key_id=signer.key_id, store=sealer.store_kind, warning=sealer.warning,
              tenants=len(sealer.tenants()), awaiting_full_verify=len(fast), skipped_entries=sealer.skipped_entries,
              allow_list=tenants.source, allowed_tenants=len(tenants.tenants), copy=str(copy) if copy else "off")
    if sealer.copy_info().get("copy_same_device"):
        _log.warn("the store and its second copy are on one file system: a lost drive takes both, and whoever can write to "
                  "one can probably write to the other", copy=str(copy))
    for t, note in sealer.copy_notes:
        _log.warn("the second copy differed at the start", tenant=t, note=note)
    for t in sealer.tenants():
        why = sealer.tenant(t).fast_fallback
        if why:
            _log.warn("opened in full instead of fast", tenant=t, reason=why)
    ticker = threading.Thread(target=tick_loop, args=(service, shutdown, tick_s), name="seal-tick", daemon=True)
    verifier = threading.Thread(target=verify_loop, args=(service, shutdown, reverify_s, reverify_pause_s),
                                name="seal-verify", daemon=True)
    ticker.start()
    verifier.start()
    try:
        serve({TOPIC_IN: (GROUP, service), TOPIC_CATCHUP: (GROUP_CATCHUP, CatchupHandler(service))},
              health_port=port, shutdown=shutdown, service_name=SERVICE,
              max_redeliveries=MAX_REDELIVERIES, claim_idle_ms=CLAIM_IDLE_MS, metrics_provider=service.metrics,
              health_check=lambda: service.health(tick_s), health_info=lambda: {"copy": "off", **service.health_info()})
    finally:
        shutdown.set()
        ticker.join(timeout=tick_s + 5)
        verifier.join(timeout=10)
        sealer.close()
        lock.release()
    return EXIT_FATAL if service.fatal is not None else 0


if __name__ == "__main__":
    sys.exit(main())
