"""WS-10 service: poisoned logs, fatal integrity failures, restart, one writer,
the production allow-list and the key file (ADR-013 WP-2b), zero infra.

Covers:
- a failed fsync in a batch poisons the tenant's log: that message is NOT acked
  and gets NO receipt; the log is reopened (re-verified) at once; the
  redelivery finds the leaf through the rebuilt dedupe map and gets its receipt
  without a second append;
- a poisoned log in the checkpoint tick is reported, reopened, and checkpointed
  on the next tick;
- a log that no longer verifies when reopened is fatal: `on_fatal` runs, every
  later message fails (never acked), the tick does nothing, /health says why;
- restart: a new process republishes only the last stored checkpoint of each
  tenant, keeps deduping redelivered messages, and refuses a tampered log;
- one writer: a second store lock is refused, also through `main.open_sealer`,
  and a refused start releases the lock;
- the DN-7 allow-list refuses a test signer, a foreign verify function, another
  TrustedKeys instance, and a signer whose key is not trusted;
- keygen writes the key once (mode 0400 on POSIX), never overwrites it, never
  prints it; `main` refuses a key file with group/other bits, OpenSearch
  settings in prod, and a key file that is not an Ed25519 key (exit 2);
- the tick loop survives a failing tick and stops on shutdown.

Run: python services/ws10-sealer/test_poison_restart.py
"""
from __future__ import annotations

import hashlib
import os
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any
from unittest import mock

os.environ["BUS_BACKEND"] = "memory"
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from shared.bus import Bus  # noqa: E402

import insecure_test_signer  # noqa: E402
import keygen  # noqa: E402
import log_store  # noqa: E402
import main as ws10  # noqa: E402
import service as svc  # noqa: E402
from ed25519_signer import Ed25519Signer, TrustedKeys  # noqa: E402
from sealer import KeyMap  # noqa: E402
from store_lock import StoreLock, StoreLocked  # noqa: E402

FAILS: list[str] = []
T0 = 1_760_000_000_000
POSIX = os.name != "nt"


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def leaf_msg(tenant: str, doc_id: str) -> dict:
    return {"v": 1, "tenant_id": tenant, "doc_type": "event", "doc_id": doc_id,
            "doc_sha256": hashlib.sha256(f"{tenant}/{doc_id}".encode()).hexdigest(), "recorded_at_ms": T0}


def unread(bus, topic: str) -> list[dict]:
    msgs = list(bus.consume(topic, group="test-reader"))
    for m in msgs:
        bus.ack(m, group="test-reader")
    return [m.payload for m in msgs]


class Proc:
    """One sealer process: lock + Sealer + SealerService on its own bus."""

    def __init__(self, store: Path, signer: Ed25519Signer, now: list[int]):
        trusted = ws10.load_trusted(signer)
        self.keys = KeyMap(signer, trusted.verify)
        ws10.check_production_keys(self.keys, trusted)
        self.lock, self.sealer = ws10.open_sealer(store, self.keys)
        self.bus = Bus()
        self.fatal: list[str] = []
        self.service = svc.SealerService(self.sealer, self.bus, clock=lambda: now[0], on_fatal=self.fatal.append)

    def stop(self) -> None:
        self.lock.release()


def failing_fsync(*calls: int):
    real = os.fsync
    count = [0]

    def fake(fd):
        count[0] += 1
        if count[0] in calls:
            raise OSError(5, "Input/output error")
        return real(fd)
    return real, fake


def flip_byte(path: Path, offset: int) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


def run_main(env: dict[str, str]) -> subprocess.CompletedProcess:
    full = {k: v for k, v in os.environ.items() if not k.startswith(("SEAL_", "FENGARDE_", "OPENSEARCH"))}
    full.update(env)
    return subprocess.run([sys.executable, str(HERE / "main.py")], cwd=str(HERE), env=full,
                          capture_output=True, text=True, timeout=60)


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="ws10-poison-"))
    store = tmp / "store"
    signer = Ed25519Signer.generate()
    now = [T0]

    # --- 1. a failed fsync in a batch: not acked, no receipt, reopened -------
    p = Proc(store, signer, now)
    check(p.service.handle_batch([leaf_msg("acme", "e0")]) == [None], "the tenant's first leaf is sealed")
    unread(p.bus, svc.TOPIC_RECEIPTS)
    real, fake = failing_fsync(1)                   # the batch's sync of leaves.bin
    os.fsync = fake
    try:
        err = p.service.handle_batch([leaf_msg("acme", "e1")])[0]
    finally:
        os.fsync = real
    check(isinstance(err, log_store.LogPoisoned), f"a failed fsync fails the message, so it is not acked ({err!r})")
    check(unread(p.bus, svc.TOPIC_RECEIPTS) == [], "no receipt for a leaf whose fsync failed")
    check(p.service.counters["poison_reopens"] == 1 and p.sealer.tenant("acme").poisoned is None and not p.fatal,
          "the poisoned log is reopened (re-verified) at once and the service keeps running")
    check(p.service.handle_batch([leaf_msg("acme", "e1")]) == [None], "the redelivery succeeds")
    receipts = unread(p.bus, svc.TOPIC_RECEIPTS)
    check(p.sealer.tenant("acme").size == 2 and [r["leaves"][0]["leaf_index"] for r in receipts] == [1],
          f"the leaf written before the failed fsync is found through the rebuilt dedupe map: no second "
          f"append, receipt index 1 ({p.sealer.tenant('acme').size}, {receipts})")
    real, fake = failing_fsync(1)                   # a brand-new tenant: its first file write fails
    os.fsync = fake
    try:
        err = p.service.handle_batch([leaf_msg("beta", "b1")])[0]
    finally:
        os.fsync = real
    check(isinstance(err, OSError), f"a new tenant whose first write fails: the message is not acked ({err!r})")
    check(p.service.handle_batch([leaf_msg("beta", "b1")]) == [None], "and its redelivery is sealed")
    unread(p.bus, svc.TOPIC_RECEIPTS)

    # --- 2. a poisoned log in the tick: reported, reopened, checkpointed next tick
    now[0] = T0 + 60_000
    p.sealer.tenant("beta")._poisoned = "test: beta's disk failed"
    out = p.service.tick()
    check(out["written"] == 1 and list(out["errors"]) == ["beta"] and p.service.counters["poison_reopens"] == 2,
          f"acme is checkpointed, beta's poisoned log is reported and reopened ({out})")
    out = p.service.tick()
    check(out["written"] == 1 and not out["errors"] and not p.fatal,
          f"the reopened beta log is checkpointed on the next tick ({out})")
    first = {c["tenant_id"]: c for c in unread(p.bus, svc.TOPIC_CHECKPOINTS)}
    check(set(first) == {"acme", "beta"}, f"both checkpoints were published ({sorted(first)})")

    # --- 3. restart: only the last checkpoint is republished; dedupe survives -
    p.service.handle_batch([leaf_msg("acme", "e3")])
    now[0] = T0 + 120_000
    p.service.tick()
    last_acme = unread(p.bus, svc.TOPIC_CHECKPOINTS)
    check([c["tree_size"] for c in last_acme] == [3], "acme's second checkpoint (3 leaves) was published")
    p.stop()
    q = Proc(store, signer, now)
    out = q.service.tick()
    again = sorted((c["tenant_id"], c["tree_size"]) for c in unread(q.bus, svc.TOPIC_CHECKPOINTS))
    check(out["written"] == 0 and again == [("acme", 3), ("beta", 1)],
          f"after a restart each tenant's last stored checkpoint is published again, nothing older ({again})")
    check(q.service.handle_batch([leaf_msg("acme", "e1")]) == [None] and q.sealer.tenant("acme").size == 3,
          "a message redelivered after the restart is not appended again")
    check([leaf["leaf_index"] for r in unread(q.bus, svc.TOPIC_RECEIPTS) for leaf in r["leaves"]] == [1],
          "and its receipt names the original leaf index")
    check(q.service.tick()["published"] == 0, "the next tick publishes nothing new")

    # --- 4. one writer per store ------------------------------------------------
    try:
        StoreLock(store)
        locked = None
    except StoreLocked as exc:
        locked = str(exc)
    check(locked is not None and ".lock" in locked, f"a second lock on a held store is refused ({locked})")
    try:
        ws10.open_sealer(store, q.keys)
        refused = None
    except ws10.StartupRefused as exc:
        refused = str(exc)
    check(refused is not None and "one writer" in refused, f"a second sealer on the store refuses to start ({refused})")

    # --- 5. a log that fails verification on reopen is fatal -------------------
    acme_dir = log_store.tenant_dir(store, "acme")
    flip_byte(acme_dir / log_store.LEAVES, 5)                  # a covered leaf, changed behind the sealer's back
    q.sealer.tenant("acme")._poisoned = "test: acme's write failed"
    err = q.service.handle_batch([leaf_msg("acme", "e9")])[0]
    check(isinstance(err, log_store.LogPoisoned) and q.fatal and "does not verify" in q.fatal[0],
          f"a reopen that finds a changed log is fatal and calls on_fatal ({q.fatal})")
    later = q.service.handle_batch([leaf_msg("beta", "b2"), leaf_msg("gamma", "g1")])
    check(all(isinstance(e, RuntimeError) and "sealer stopped" in str(e) for e in later),
          f"after a fatal error every message fails, so nothing more is acked ({later})")
    check(q.service.tick() == {"written": 0, "published": 0, "errors": {}}, "the tick does nothing once stopped")
    health = q.service.health(5.0)
    check(health is not None and health.startswith("stopped:"), f"/health reports the stop and its reason ({health})")
    check(q.service.metrics()["fatal"] is True, "metrics report the stop")
    q.stop()

    # --- 6. restart on the tampered store: refused, and the lock is released ---
    try:
        ws10.open_sealer(store, q.keys)
        refused = None
    except ws10.StartupRefused as exc:
        refused = str(exc)
    check(refused is not None and "does not verify" in refused, f"the next start refuses the changed log ({refused})")
    try:
        StoreLock(store).release()
        released = True
    except StoreLocked:
        released = False
    check(released, "a refused start releases the store lock")

    # --- 7. the DN-7 allow-list -------------------------------------------------
    trusted = ws10.load_trusted(signer)

    def refused_keys(keys: KeyMap, tk: TrustedKeys) -> str | None:
        try:
            ws10.check_production_keys(keys, tk)
        except ws10.StartupRefused as exc:
            return str(exc)
        return None

    test_signer = insecure_test_signer.InsecureTestSigner(b"k" * 32)
    check(refused_keys(KeyMap(test_signer, trusted.verify), trusted) is not None, "a test signer is refused")
    check(refused_keys(KeyMap(signer, trusted.verify, {"t": test_signer}), trusted) is not None,
          "a test signer for one tenant is refused")
    check(refused_keys(KeyMap(signer, lambda kid, body, sig: True), trusted) is not None,
          "a verify function that is not TrustedKeys.verify is refused")
    check(refused_keys(KeyMap(signer, TrustedKeys([signer.public_key]).verify), trusted) is not None,
          "TrustedKeys.verify of another instance is refused")
    stranger = TrustedKeys([Ed25519Signer.generate().public_key])
    check(refused_keys(KeyMap(signer, stranger.verify), stranger) is not None,
          "a signer whose own key is not trusted is refused")
    check(refused_keys(KeyMap(signer, trusted.verify), trusted) is None, "the real signer and its trusted keys pass")

    class LookAlike:                               # carries a trusted key id, but is not an Ed25519Signer
        key_id = signer.key_id

        def sign(self, body: bytes) -> bytes:
            return signer.sign(body)

    msg = refused_keys(KeyMap(LookAlike(), trusted.verify), trusted)
    check(msg is not None and "LookAlike" in msg, f"a look-alike signer with a trusted key id is refused ({msg})")

    # retired keys from SEAL_TRUSTED_KEYS_FILE
    old = Ed25519Signer.generate()
    kf = tmp / "trusted.txt"
    kf.write_text(f"# retired 2026-11\n{old.public_key.hex()}  # first key\n\n", encoding="utf-8")
    check(old.key_id in ws10.load_trusted(signer, kf) and signer.key_id in ws10.load_trusted(signer, kf),
          "SEAL_TRUSTED_KEYS_FILE adds retired keys next to the own key")
    kf.write_text("not-hex\n", encoding="utf-8")
    try:
        ws10.load_trusted(signer, kf)
        bad = None
    except ws10.StartupRefused as exc:
        bad = str(exc)
    check(bad is not None and "line 1" in bad, f"a bad line in the trusted-keys file refuses to start ({bad})")

    # --- 8. keygen: once, 0400, never overwritten, never printed ---------------
    kpath = tmp / "seal-key" / "signing-key.pem"
    made, created = keygen.ensure_key(kpath)
    check(created and kpath.exists() and not list(kpath.parent.glob(".*.tmp")),
          "keygen writes the key and leaves no temporary file")
    if POSIX:
        check((kpath.stat().st_mode & 0o777) == 0o400, f"the key file is mode 0400 ({kpath.stat().st_mode & 0o777:o})")
    again_signer, created2 = keygen.ensure_key(kpath)
    check(not created2 and again_signer.key_id == made.key_id, "a second run keeps the existing key")

    class Racy(Path):                              # another run writes the key after the exists() check
        seen = False

        def exists(self, *args: Any, **kwargs: Any) -> bool:
            if self.name == kpath.name and not Racy.seen:
                Racy.seen = True
                return False
            return super().exists(*args, **kwargs)

    before = kpath.read_bytes()
    raced, created3 = keygen.ensure_key(Racy(kpath))
    check(not created3 and raced.key_id == made.key_id and kpath.read_bytes() == before,
          "losing the race to another run never overwrites its key: the existing key is used")
    check(not list(kpath.parent.glob(".*.tmp")), "and the temporary file is removed")
    check(ws10.key_file_problems(kpath) == [], "the keygen file passes main's key-file check")
    env = {"SEAL_KEY_FILE": str(tmp / "seal-key-2" / "signing-key.pem")}
    r = subprocess.run([sys.executable, str(HERE / "keygen.py")], env={**os.environ, **env}, capture_output=True,
                       text=True, timeout=60)
    check(r.returncode == 0 and "key_id=" in r.stdout and "PRIVATE" not in r.stdout + r.stderr,
          f"keygen prints the key id and public key only ({r.returncode}, {r.stdout!r})")
    if POSIX:
        # main's mode check is fed a stat result instead of a real chmod: the test never makes a key
        # file readable by anyone else, and the check only reads st_mode.
        real_stat = os.stat
        loose = str(kpath)

        def loose_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
            st = real_stat(path, *args, **kwargs)
            if str(path) != loose:
                return st
            fields = list(st)
            fields[0] = stat.S_IFREG | stat.S_IRUSR | stat.S_IRGRP
            return os.stat_result(fields)

        with mock.patch.object(ws10.os, "stat", loose_stat):
            problems = ws10.key_file_problems(kpath)
        check(any("group or others" in x for x in problems),
              "main refuses a key file with any permission bit for group or others")
    check(ws10.key_file_problems(tmp / "missing.pem") and "keygen" in ws10.key_file_problems(tmp / "missing.pem")[0],
          "a missing key file names the keygen one-shot")
    check(ws10.opensearch_env_problems({"OPENSEARCH_URL": "x", "REDIS_URL": "y"}) != []
          and ws10.opensearch_env_problems({"REDIS_URL": "y"}) == [],
          "an OpenSearch setting in the sealer's environment is a prod problem")

    # --- 9. main as a process: prod refusals (exit 1) and a bad key (exit 2) --
    r = run_main({"FENGARDE_PROFILE": "prod", "BUS_BACKEND": "memory", "OPENSEARCH_URL": "https://os:9200",
                  "SEAL_KEY_FILE": str(kpath), "SEAL_STORE_DIR": str(tmp / "s9")})
    check(r.returncode == 1 and "OpenSearch access" in r.stderr and "OPENSEARCH_URL" in r.stderr,
          f"prod refuses OpenSearch settings in the sealer ({r.returncode}, {r.stderr[-300:]!r})")
    garbage = tmp / "garbage.pem"
    garbage.write_bytes(b"-----BEGIN NOT A KEY-----\n")
    if POSIX:
        os.chmod(garbage, 0o600)
    r = run_main({"BUS_BACKEND": "memory", "SEAL_KEY_FILE": str(garbage), "SEAL_STORE_DIR": str(tmp / "s9")})
    check(r.returncode == ws10.EXIT_REFUSED and "not an Ed25519 private key" in r.stderr,
          f"a key file that is not an Ed25519 key refuses to start with exit 2 ({r.returncode}, {r.stderr[-300:]!r})")
    r = run_main({"BUS_BACKEND": "memory", "SEAL_KEY_FILE": str(kpath), "SEAL_STORE_DIR": str(store)})
    check(r.returncode == ws10.EXIT_REFUSED and "does not verify" in r.stderr,
          f"a store holding a changed log refuses to start with exit 2 ({r.returncode}, {r.stderr[-300:]!r})")

    # --- 10. the tick loop survives a failing tick and stops on shutdown -------
    class Flaky:
        calls = 0

        def tick(self) -> dict:
            Flaky.calls += 1
            if Flaky.calls == 1:
                raise RuntimeError("boom")
            if Flaky.calls >= 3:
                stop.set()
            return {}

    stop = threading.Event()
    t = threading.Thread(target=ws10.tick_loop, args=(Flaky(), stop, 0.01))
    t.start()
    t.join(timeout=10)
    check(not t.is_alive() and Flaky.calls >= 3, f"the tick loop goes on after an error and stops on shutdown ({Flaky.calls})")

    if FAILS:
        print(f"[FAIL] ws10 poison/restart: {len(FAILS)} check(s) failed")
        for f in FAILS:
            print("  -", f)
        sys.exit(1)
    print("[OK] ws10 poison/restart: failed fsync -> not acked, no receipt, reopened, redelivery deduped; tick "
          "poison reopened; changed log on reopen -> fatal, nothing acked; restart republishes only the last "
          "checkpoint and refuses a changed log; one writer per store; DN-7 allow-list; keygen once, 0400, never "
          "printed; prod refuses OpenSearch settings; bad key exit 2; tick loop survives errors")


if __name__ == "__main__":
    main()
