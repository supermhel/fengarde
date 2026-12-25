"""WS-10 courier entrypoint (ADR-013 Amendment 4, step 4).

Opt-in (`infra/docker-compose.seal-outside.yml`): without that overlay nothing of
this runs. It reads the sealer's store read-only and puts every signed checkpoint
into a bucket with object lock. It uses no Redis and no OpenSearch, and WS-10
does not know of it: whatever happens here changes nothing for sealing.

Startup, in this order; any failure refuses to start:
  1. prod gate (`FENGARDE_PROFILE=prod`, which the overlay sets): an https
     address, a credentials file that others on the host cannot read, and no
     access that this service must not have in its environment (OpenSearch,
     Redis, the signing key);
  2. the address of the bucket (`FENGARDE_SEAL_OBJECT_URL`) and the credentials
     (`FENGARDE_SEAL_OBJECT_CREDENTIALS_FILE`; read again before every request,
     never logged);
  3. the public keys that checkpoints may be signed with (`SEAL_TRUSTED_KEYS_FILE`);
  4. its own directory (`SEAL_OUTSIDE_DIR`), which no other courier may use.

Before the first object is sent, the bucket is asked for its object lock. If it
answers that it has none, or no default retention, the service stops (exit 2). If
the credentials may not ask, it warns on every start, says so in `/health` and in
the metrics, and goes on. If there is no answer, nothing is sent until there is
one. After that it asks every minute; a lock that went away is shown and logged,
and sending goes on, because stopping would only leave less outside.

A second thread asks once an hour whether the newest object of each tenant is
still there (`newest.py`, `FENGARDE_SEAL_OBJECT_CHECK_S`).

Exit codes: 1 prod gate, 2 startup refused.
"""
from __future__ import annotations

import os
import ssl
import stat
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))

from shared.ed25519_trust import TrustedKeys  # noqa: E402
from shared.log import get_logger  # noqa: E402

import bucket as storage  # noqa: E402
import newest  # noqa: E402
from courier import BEHIND, CONFLICT, OK, Courier, next_wait  # noqa: E402

SERVICE = "ws10-courier"
DEFAULT_STORE_DIR = "/var/lib/fengarde/seal"
DEFAULT_OUTSIDE_DIR = "/var/lib/fengarde/seal-outside"
DEFAULT_CREDENTIALS_FILE = "/run/fengarde/seal-outside/credentials"
DEFAULT_KEYS_FILE = "/run/fengarde/seal-outside/trusted-keys"
DEFAULT_PORT = 8011
MIN_CHECK_S, MAX_CHECK_S = 10, 7 * 86_400
LOCK_NAME = ".lock"
LOCK_RECHECK_S = 60.0
LOCK_FRESH_S = 300.0             # an older answer about the lock is not reported as the present one
PROPOSED_DAYS = 400              # like the receipts (ADR-013 Amendment 4, B2)
STALLED_S = 300.0                # a pass that gives no sign of life for so long is stuck
EXIT_REFUSED = 2

_log = get_logger(SERVICE)


class StartupRefused(RuntimeError):
    """The courier cannot start; the message says why (never a secret)."""


def env_problems(env: dict[str, str]) -> list[str]:
    """What this service must not have in its environment (B1)."""
    names = sorted(k for k in env if k.upper().startswith(("OPENSEARCH", "REDIS")) or k == "SEAL_KEY_FILE")
    return [f"the courier must have no access to OpenSearch, Redis or the signing key; remove {', '.join(names)} from "
            "its environment"] if names else []


def credentials_file_problems(path: Path) -> list[str]:
    """Mode bits are POSIX only. Its group may read it: a host directory often gives it to the container's group."""
    try:
        st = os.stat(path)
    except OSError as exc:
        return [f"no credentials file at {path} (FENGARDE_SEAL_OBJECT_CREDENTIALS_FILE): {type(exc).__name__}"]
    if not stat.S_ISREG(st.st_mode):
        return [f"the credentials file {path} is not a regular file"]
    if os.name != "nt" and st.st_mode & 0o007:
        return [f"the credentials file {path} can be read by everybody on the host "
                f"(mode {stat.S_IMODE(st.st_mode):04o}); it must be 0400 or 0440"]
    return []


def url_problems(url: str) -> list[str]:
    try:
        target = storage.parse_url(url)
    except ValueError as exc:
        return [str(exc)]
    if target.scheme != "https":
        return ["FENGARDE_SEAL_OBJECT_URL must be https: over http anybody on the way reads the tenant ids and can fake "
                "the answers, the one about the object lock included"]
    return []


def load_trusted(path: Path) -> TrustedKeys:
    """The deployment's public keys, current and retired: one 64-hex-digit raw key
    per line, `#` comments allowed (the format of WS-10 and `fengarde-verify`)."""
    trusted = TrustedKeys()
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise StartupRefused(f"the file of trusted public keys {path} cannot be read ({type(exc).__name__}); "
                             "ws10-seal-keygen printed the deployment's public key") from None
    for n, line in enumerate(lines, 1):
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        try:
            trusted.add(bytes.fromhex(text))
        except ValueError:                   # the text is not quoted: it may be the wrong file
            raise StartupRefused(f"{path} line {n} is not an Ed25519 public key (64 hex digits)") from None
    if not trusted.key_ids():
        raise StartupRefused(f"{path} holds no public key; ws10-seal-keygen printed the deployment's")
    return trusted


def check_interval(text: str) -> int:
    """FENGARDE_SEAL_OBJECT_CHECK_S: seconds, 0 for never."""
    text = text.strip() or str(newest.DEFAULT_INTERVAL_S)
    if not (text.isascii() and text.isdigit() and len(text) < 9) or not (int(text) == 0 or MIN_CHECK_S <= int(text) <= MAX_CHECK_S):
        raise StartupRefused(f"FENGARDE_SEAL_OBJECT_CHECK_S must be 0 (never) or a number of seconds from {MIN_CHECK_S} to "
                             f"{MAX_CHECK_S}")
    return int(text)


class Loop:
    """The service's thread: a pass, then a wait."""

    def __init__(self, courier: Courier, bucket: storage.S3Bucket, checker: newest.Checker | None = None):
        self.checker = checker               # with a thread of its own, None if it is switched off
        self.courier = courier
        self.bucket = bucket
        self.lock: storage.Lock | None = None
        self.lock_fd: int | None = None
        self.refused: str | None = None      # why the service stops
        self.lock_failures = 0
        self._ask_again = 0.0                # time.monotonic()
        self._lock_fresh_until = 0.0         # time.monotonic(); 0 after a question without an answer
        self._alive_until = time.monotonic() + STALLED_S
        courier.beat = self.beat

    def beat(self, wait: float = 0.0) -> None:
        self._alive_until = time.monotonic() + wait + STALLED_S

    def _ask_for_lock(self) -> None:
        """Sets `courier.hold` as long as the bucket has not answered."""
        if self.lock is not None and time.monotonic() < self._ask_again:
            return
        self.beat()
        try:
            lock = self.bucket.lock()
        except storage.BucketError as exc:
            self.lock_failures += 1
            if self.lock is not None and self._lock_fresh_until:
                _log.warn("the storage no longer says whether the bucket has object lock: reported as unknown until it "
                          "answers", reason=str(exc))
            self._lock_fresh_until = 0.0
            if self.lock is None:
                hold = f"nothing is sent before the bucket was asked for its object lock: {exc}"
                if hold != self.courier.hold:        # said here too: without a waiting tenant nobody else says it
                    _log.warn("the storage did not answer the first question", reason=hold)
                self.courier.hold = hold
            return
        self.lock_failures = 0
        if self.lock is None and lock.state == storage.OFF:
            self.refused = (f"{lock.detail}. Whoever can write to it could then change or delete what is there. Give the "
                            "bucket object lock and a default retention (services/ws10-courier/INTERFACE.md, The bucket)")
            return
        if self.lock is None or lock != self.lock:
            self._say(lock)
        self.lock, self.courier.hold = lock, None
        self._ask_again = time.monotonic() + LOCK_RECHECK_S
        self._lock_fresh_until = time.monotonic() + LOCK_FRESH_S

    def lock_now(self) -> storage.Lock:
        """What may be reported: the last answer only while it is fresh. /health and /metrics
        have no login, so they never send a request to the storage themselves."""
        lock = self.lock
        if lock is None or time.monotonic() >= self._lock_fresh_until:
            return storage.Lock(storage.UNKNOWN, "no recent answer from the storage")
        return lock

    @staticmethod
    def _say(lock: storage.Lock) -> None:
        if lock.state == storage.ON:
            _log.info("the bucket says it has object lock", lock=lock.detail)
            if lock.days < PROPOSED_DAYS:
                _log.warn(f"the bucket's default retention is shorter than the {PROPOSED_DAYS} days that receipts are "
                          "kept: older checkpoints can be deleted there", days=lock.days)
        elif lock.state == storage.OFF:
            _log.error("the bucket NO LONGER locks new objects: what is sent from now on can be changed or deleted there. "
                       "Sending goes on", lock=lock.detail)
        else:
            _log.warn("NOT KNOWN whether the bucket has object lock: it did not say. Without one, whoever can write to it "
                      "can change or delete what is there, and the copies prove nothing. Check it yourself, or let these "
                      "credentials ask (s3:GetBucketObjectLockConfiguration)", lock=lock.detail)

    def step(self) -> float:
        """One pass; returns how many seconds to wait."""
        self._ask_for_lock()
        if self.refused:
            return 0.0
        self.courier.run_once()
        wait = next_wait(max(self.courier.failures, self.lock_failures))
        if self.lock is not None and not self.lock_failures:
            wait = min(wait, LOCK_RECHECK_S)     # the storage answers: one object it fails on does not hold up the others
        if self.courier.more:
            wait = 0.0
        self.beat(wait)
        return wait

    def run(self, shutdown: threading.Event) -> None:
        while not shutdown.is_set():
            try:
                wait = self.step()
            except Exception as exc:  # noqa: BLE001 -- logged; the next pass starts from what is on disk
                _log.error("a pass failed", error=f"{type(exc).__name__}: {str(exc)[:300]}")
                self.courier.failures += 1
                wait = next_wait(self.courier.failures)
                self.beat(wait)
            if self.refused:
                _log.error("refusing to run", reason=self.refused)
                shutdown.set()
                return
            shutdown.wait(wait)

    # --- /health and /metrics: numbers only, no tenant names (they are not authenticated) ---
    def _count(self, state: str) -> int:
        return sum(1 for s in list(self.courier.states.values()) if s == state)

    def state(self) -> str:
        """The worst of all tenants. Never `ok` before the storage has answered once:
        a wrong address would otherwise stay unseen until the first checkpoint. Nor if
        the newest object is gone, or if nobody could check that."""
        there = self.newest_state()
        if self._count(CONFLICT):
            return CONFLICT
        if there in (storage.MISSING, storage.DIFFERENT):
            return there
        if self._count(BEHIND) or self.lock is None:
            return BEHIND
        return there if there == newest.NOT_CHECKED else OK

    def newest_state(self) -> str:
        return self.checker.state() if self.checker else newest.OFF

    def health(self) -> str | None:
        """Only a stuck loop is unhealthy. An outage of the storage is not: a restart
        does not help against it."""
        return "the courier's loop gives no sign of life" if time.monotonic() > self._alive_until else None

    def health_info(self) -> dict:
        return {"outside": self.state(), "tenants_behind": self._count(BEHIND), "tenants_conflict": self._count(CONFLICT),
                "behind_s": self.courier.behind_ms() // 1000,
                "bucket_lock": self.lock_now().state if self.lock else "not asked yet",
                "newest_object": self.newest_state()}

    def metrics(self) -> dict:
        lock = self.lock_now()
        there = self.checker.counts() if self.checker else {}
        return {"tenants": len(self.courier.states), "tenants_behind": self._count(BEHIND),
                "tenants_conflict": self._count(CONFLICT), "behind_s": self.courier.behind_ms() // 1000,
                "objects_sent": self.courier.sent_objects,
                "bucket_failures_in_a_row": max(self.courier.failures, self.lock_failures),
                # 1 only if the bucket itself said so in the last LOCK_FRESH_S seconds
                "bucket_lock_confirmed": int(lock.state == storage.ON), "bucket_retention_days": lock.days,
                # tenants whose newest object is there, gone, another one, or not checked; interval 0: never asked
                "newest_there": there.get(storage.THERE, 0), "newest_missing": there.get(storage.MISSING, 0),
                "newest_different": there.get(storage.DIFFERENT, 0), "newest_not_checked": there.get(newest.NOT_CHECKED, 0),
                "newest_check_interval_s": int(self.checker.interval) if self.checker else 0}


def take_lock(outside: Path) -> int:
    """One courier per `seal-outside`: two would overwrite each other's notes. The
    lock goes with the process, so a crash leaves none. The volume guard of the
    hardened profile looks for this file (infra/hardened-volume-guard.sh)."""
    fd = os.open(outside / LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if sys.platform == "win32":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise StartupRefused(f"another courier uses {outside} (SEAL_OUTSIDE_DIR)") from None
    return fd


def build(env: dict[str, str]) -> Loop:
    """The service from its settings. StartupRefused if one is not usable."""
    credentials_file = Path(env.get("FENGARDE_SEAL_OBJECT_CREDENTIALS_FILE") or DEFAULT_CREDENTIALS_FILE)
    ca_file = env.get("FENGARDE_SEAL_OBJECT_CA_FILE") or None
    outside = Path(env.get("SEAL_OUTSIDE_DIR") or DEFAULT_OUTSIDE_DIR)
    interval = check_interval(env.get("FENGARDE_SEAL_OBJECT_CHECK_S", ""))
    try:
        target = storage.parse_url(env.get("FENGARDE_SEAL_OBJECT_URL", ""))
        storage.read_credentials(credentials_file)
        bucket = storage.S3Bucket(target, lambda: storage.read_credentials(credentials_file), ca_file=ca_file)
    except ValueError as exc:
        raise StartupRefused(str(exc)) from None
    except (OSError, ssl.SSLError) as exc:
        raise StartupRefused(f"FENGARDE_SEAL_OBJECT_CA_FILE is not usable ({type(exc).__name__})") from None
    if target.scheme != "https":
        _log.warn("the storage is addressed over http: anybody on the way reads the tenant ids and can fake its answers. "
                  "FENGARDE_PROFILE=prod refuses this")
    trusted = load_trusted(Path(env.get("SEAL_TRUSTED_KEYS_FILE") or DEFAULT_KEYS_FILE))
    if not os.access(outside, os.W_OK | os.X_OK):
        raise StartupRefused(f"{outside} (SEAL_OUTSIDE_DIR) is not a directory this service can write to")
    lock = take_lock(outside)
    courier = Courier(Path(env.get("SEAL_STORE_DIR") or DEFAULT_STORE_DIR), outside, bucket, trusted.verify,
                      clock=lambda: int(time.time() * 1000))
    _log.info("courier started", storage=f"{target.scheme}://{target.host}/{target.bucket}", trusted_keys=trusted.key_ids())
    checker = newest.Checker(outside, bucket, interval=interval, prefix=target.prefix, clock=courier.clock) if interval else None
    loop = Loop(courier, bucket, checker)
    loop.lock_fd = lock                      # held until the process ends
    return loop


def main() -> int:
    from shared.prodcheck import prod_or_die
    from shared.runner import serve

    env = dict(os.environ)
    credentials_file = Path(env.get("FENGARDE_SEAL_OBJECT_CREDENTIALS_FILE") or DEFAULT_CREDENTIALS_FILE)
    prod_or_die(SERVICE, rbac=False, extra=tuple(env_problems(env) + url_problems(env.get("FENGARDE_SEAL_OBJECT_URL", ""))
                                                 + credentials_file_problems(credentials_file)))
    try:
        loop = build(env)
    except StartupRefused as exc:
        _log.error("refusing to start", reason=str(exc))
        print(f"{SERVICE}: refusing to start: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    shutdown = threading.Event()
    worker = threading.Thread(target=loop.run, args=(shutdown,), name="courier", daemon=True)
    worker.start()
    checker = loop.checker
    if checker is not None:                  # not before the bucket was asked for its lock: until then nothing is sent
        threading.Thread(target=checker.run, args=(shutdown, lambda: loop.lock is not None), name="newest", daemon=True).start()
    try:
        # No topic and no bus: the runner gives /health, /metrics and the signal handling only.
        serve({}, health_port=int(env.get("PORT") or DEFAULT_PORT), shutdown=shutdown, service_name=SERVICE,
              bus_factory=lambda: None, metrics_provider=loop.metrics, health_check=loop.health,
              health_info=loop.health_info)
    finally:
        shutdown.set()
        worker.join(timeout=5)
    if loop.refused:
        print(f"{SERVICE}: refusing to run: {loop.refused}", file=sys.stderr)
        return EXIT_REFUSED
    return 0


if __name__ == "__main__":
    sys.exit(main())
