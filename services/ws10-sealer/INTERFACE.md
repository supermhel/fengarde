# WS-10 Sealer: interface (ADR-013)

**Status: a running service, fed by WS-3 (WP-2b, WP-3).** It consumes `seal.leaves` and produces signed
`seal.checkpoints` and `seal.receipts`, and it is in the compose stack and the hardened profile. Since WP-3, WS-3
publishes a leaf for every event and alert it stores and indexes the checkpoints and receipts
(`services/ws3-indexer/seal.py`). The evidence package and `fengarde-verify` do not cite checkpoints yet (WP-4).
The claim row `evidence-tamper-evident` stays NOT TESTED.
There is no Helm chart in this repository, so there is no Helm entry.

## What exists

| File | What it does |
|---|---|
| `main.py` | The entrypoint (WP-2b). Startup order: the prod gate; the signing key from a file; the production allow-list; the store lock; then the `Sealer`, which verifies every log. Then a timer thread runs the checkpoint tick and the shared runner consumes `seal.leaves`. Exit codes: 1 prod gate, 2 startup refused, 3 stopped on an integrity failure. |
| `service.py` | `SealerService`: the `seal.leaves` handler (single and batch) and the checkpoint tick. Validation, dedupe, append, fsync, receipts, checkpoint publishing, poison handling, health and metrics. Details below. |
| `store_lock.py` | `StoreLock`: an exclusive, non-blocking OS lock on `<store>/.lock` (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows), held for the life of the process. A second sealer on the same store gets `StoreLocked` (design note DN-3). |
| `keygen.py` | Writes the signing key once: a new Ed25519 key as a PKCS#8 PEM, mode 0400, via an O_EXCL temporary file and a hard link that never overwrites an existing key. Prints only the key id and the public key. Runs as the one-shot compose service `ws10-seal-keygen`. |
| `log_store.py` | Per-tenant log in a local append-only directory: `leaves.bin` (32-byte leaf hashes), `nodes.bin` (the tree's interior hashes, `tile_store.py`) and `checkpoints.jsonl` (signed checkpoints, read back on demand through `CheckpointIndex`). On open it streams the files and re-checks every checkpoint: canonical body, tenant, signature, store kind, order, and root against the stored leaves; a mismatch raises `LogIntegrityError`. `write_checkpoint` runs the same checks before writing. A write that fails part-way is truncated back to the last good size; if that fails, the log is poisoned (`LogPoisoned`) and refuses writes until reopened. Any failed fsync (`sync()`, which `write_checkpoint` runs first and the service runs per batch), and any failure after data has reached a file, poisons the log the same way, because a later fsync can report success over pages the kernel dropped. A failed fsync of `leaves.bin` also cuts it back to `durable_size` (the leaves the last successful fsync covered) and fsyncs the cut, so a reopen cannot read leaves whose write failed back from the page cache; if the cut fails, `cut_back_failed` says why. Opening a log fsyncs `leaves.bin` (leaves a dead process appended), and an fsync that fails at open refuses the log. `published` holds how many checkpoints went out on the bus: a hint, not evidence (a lost value only republishes). Crash repair runs only after verification: a torn tail is moved to a `*.torn-<ns>` file, an unterminated line that is a complete signed checkpoint is kept, and every repair is listed in `repairs`. |
| `tile_store.py` | The tile store: `DiskTree`, the tenant's Merkle tree on disk. `leaves.bin` plus `nodes.bin`, which holds every complete interior subtree hash in the order appends complete them, at an offset computed from its height and index; roots and proofs read O(log n) hashes. In memory only the right frontier (one hash per set bit of the size). `nodes.bin` is derived: never fsynced, recomputed from `leaves.bin` at every open (`TreeStream`, 1 MiB reads) and rebuilt from the first hash that does not match, into a temporary file that is moved in only after the log has verified. |
| `sealer.py` | `Sealer`: opens and verifies every tenant log under its root at construction (`open_all`) and raises if any one fails, so it does not start on a log it cannot vouch for; leaves recovered without a checkpoint are due at once. An entry that looks like a tenant directory but is not one (upper-case hex, or a file) is refused; other entries (such as `.lock`) are listed in `skipped_entries`. `tick` runs each tenant on its own and returns a `TickResult`: the checkpoints written and each failing tenant's error, so one bad tenant does not stop the rest. `reopen` drops a tenant's log and opens it again from disk, the only way past `LogPoisoned`. Also the checkpoint policy (every 60 s or 10,000 new leaves, only when there are new leaves), and signing through `KeyMap` (one deployment key, and per-tenant entries possible later because every checkpoint names its `key_id`). The clock is passed in. |
| `insecure_test_signer.py` | `InsecureTestSigner`: **test only, not a signature**. It is an HMAC-SHA256 that stands in so the store can be tested without a crypto dependency. Anyone holding its secret can forge it, and nobody else can check it. |
| `ed25519_signer.py` | `Ed25519Signer` (from a seed, a PKCS#8 PEM or a generated key) and `TrustedKeys` (key id to public key; refuses the published small-order key encodings, non-canonical encodings (y >= p) and a second key under an existing id; `verify` returns False, never raises, for an unknown id, a non-bytes body or signature, or a wrong signature). |
| `Dockerfile` | python:3.12-slim (digest-pinned), hash-pinned requirements, runs as uid 10001. The image has `/var/lib/fengarde/seal` (the logs) and `/run/fengarde/seal-key` (the key), both 0700. |
| `test_sealer_core.py`, `test_ed25519_signer.py` | Core tests (WP-2a). |
| `test_service_e2e.py` | WP-2b, memory bus: a `seal.leaves` message in through the shared runner, a signed `seal.checkpoints` message out. It checks the signature from the message fields and the public key alone, an inclusion proof built from `leaves.bin` on disk against the signed root, and a consistency proof between two checkpoints. Also receipts, dedupe, dead letters, chunking and metrics. |
| `test_tile_store.py` | The tile store: the same layout, roots and proofs as the in-memory reference (`shared.sealing.MerkleLog`); a restart restores size, roots, proofs and checkpoints; `nodes.bin` missing, cut, too long or changed is rebuilt at open; a refused log is left as found; checkpoints read back from the file (a line changed after open is refused); memory measured with `tracemalloc` stays flat at 4x the leaves (open, reopen, append); the service rebuilds its dedupe map from disk and republishes a lost backlog at most `PUBLISH_MAX_PER_TICK` per tick. |
| `test_poison_restart.py` | WP-2b: a failed fsync (not acked, no receipt, `leaves.bin` cut back, reopened, and the redelivery appended and fsynced again before its receipt), a cut-back that fails (fatal, not reopened), a poisoned log in the tick, a reopen that fails with an I/O error, a changed log on reopen (fatal), an evicted duplicate in a batch, checkpoints published in order with none skipped, the publish watermark across restarts, an fsync that fails at open, one writer per store, the allow-list, keygen, and the prod refusals. |

Leaf inputs, tree hashing, proofs and the checkpoint body come from `services/shared/sealing.py` (WP-1).

## Bus contract (contracts/bus-topics.md, "Evidence sealing")

| Direction | Topic | Group / key | Notes |
|---|---|---|---|
| in | `seal.leaves` | `cg-seal` | `{v: 1, tenant_id, doc_type, doc_id, doc_sha256, recorded_at_ms}`. Produced by WS-3 (WP-3, `ws3-indexer/seal.py`): one per stored event or alert version. |
| out | `seal.receipts` | key `tenant_id` | `{v: 1, tenant_id, tree_size, leaves: [{leaf_kind: "doc", doc_type, id, sha256, leaf_index}…]}`, at most 1,000 entries per message. |
| out | `seal.checkpoints` | key `tenant_id` | `{v: 1, tenant_id, kind, tree_size, root_hash, time_ms, key_id, signature, prev_tree_size, consistency_proof, store}`. |
| out | `seal.leaves.deadletter` | key `tenant_id` | `{topic, group, reason, payload}` for a message that fails validation. |

`raw.events` (`cg-seal`, raw leaves) is WP-5 and not consumed here.

**At-least-once, and how the service stays correct under it:**
- **Dedupe on the leaf hash.** A leaf input is deterministic in its message, so a redelivery gives the same hash.
  Each tenant keeps a bounded map of its last `SEAL_DEDUPE_WINDOW` (default 100,000) leaf hashes, rebuilt from
  `leaves.bin` at startup and after a reopen. Duplicates inside one batch are dropped too. A duplicate older than
  the window appends a second, identical leaf; both indexes prove the same content.
- **Ack only after fsync.** Per batch and tenant: append, `TenantLog.sync()`, publish the receipts, and only then
  return success, so the runner acks. A failure anywhere leaves that tenant's messages unacked.
- **The dedupe map holds only fsynced leaves.** A failed fsync cuts `leaves.bin` back to its fsynced leaves before
  the log is reopened, so the redelivery appends its leaf again and fsyncs it before its receipt goes out. As a
  second guard, a batch whose duplicates point at a leaf past `durable_size` runs `sync()` before publishing.
- **Receipts are published when the leaves are durable, not per checkpoint** (a deviation from ADR-013's text,
  recorded in bus-topics.md). A redelivered message hits the dedupe map and gets its receipt again, so a crash
  between fsync and publish loses no receipt. `tree_size` in a receipt is the log size right after the append; a
  leaf is covered by the first checkpoint whose `tree_size` is greater than its `leaf_index`. `doc_type` is added
  to each entry because an event and an alert may share an id.
- **Checkpoints** are cut by a timer thread (`SEAL_TICK_S`, default 5 s) through `Sealer.tick`. Each tenant's
  stored checkpoints are published in order; a failed publish stops that tenant's run until the next tick, so
  none is skipped. How many went out is kept in the tenant's `published` file, so a restart or a reopen
  publishes exactly the ones not yet out; a missing file republishes them all (WS-3 is idempotent on
  `(tenant_id, tree_size)`), at most 500 per tenant per tick (`PUBLISH_MAX_PER_TICK`), read from the file.
- **Bad input never blocks a log.** A message that fails validation goes to `seal.leaves.deadletter` with a
  reason that names the field (never the content), is counted, and is acked.
- **A poisoned log** fails that tenant's messages (unacked, so they are redelivered) and is reopened at once,
  which re-reads and re-verifies it. If the reopen finds a log that no longer verifies, the service stops (exit
  3) and refuses to start again until an operator looks, because startup verifies every log. A failed fsync
  whose cut-back fails too also stops the service, without a reopen, and writes a `HALT` file with the reason
  into the tenant's directory (fsynced): every later start refuses that log (exit 2), because the kernel
  reports a failed write once and the fsync at open would then succeed over the lost pages. A reopen that
  fails with an I/O error is logged (`reopen_errors`) and retried by the tenant's next message.
- **What the cut-back cannot do.** It only removes leaves past the last successful fsync. Damage to leaves
  that were already fsynced (a torn durable block) is not repaired: if a checkpoint covers them, the reopen
  fails verification and the service stops (fail closed); leaves after the last checkpoint have no signed
  root to be checked against until the next checkpoint is cut over them.
- **Fail closed, never dead-letter a valid leaf.** The shared runner normally dead-letters a message after 5
  failed deliveries, and `tools/dlq_peek.py --requeue` cannot replay a `seal.leaves.deadletter` entry (it
  re-produces the dead-letter wrapper, which fails validation). So `main.py` passes `MAX_REDELIVERIES`
  (unbounded): while a tenant's disk fails, its messages stay unacked and are redelivered until the log works
  again. Only invalid messages reach `seal.leaves.deadletter`.

**Operations.** Exit 3 means the service stopped on an integrity failure or a failed cut-back; the log line
`fatal: stopping the sealer` names the tenant and the reason. Compose restarts it (`restart: unless-stopped`):
a log that no longer verifies then refuses each start (exit 2) until an operator restores or moves it aside.
After a failed cut-back the tenant's directory holds `HALT` (the reason inside), and each start refuses with
`tenant ... is halted`. Check the disk, cut `leaves.bin` to a multiple of 32 bytes no longer than the leaves
the error says were fsynced, then delete `HALT`; the next start re-verifies the log. If the error says
writing `HALT` failed too, nothing on disk stops a restart: stop the service (`docker compose stop
ws10-sealer`) and do the same check before starting it again.

**Capacity.** Memory no longer grows with the log (the tile store, `tile_store.py`).
- **Per tenant in memory:** the tree's frontier (at most 64 hashes), the last checkpoint and one file offset per
  256 checkpoints (the one part that still grows: about 100 KB a year at one checkpoint a minute). The dedupe map takes about 200 bytes per remembered leaf, up to `SEAL_DEDUPE_WINDOW`: about
  19 MiB per active tenant at the default.
- **Proof:** `test_tile_store.py` measures it with `tracemalloc`. An open log holds the same few KiB at 40,000
  and 160,000 leaves; reopening peaks at the 1 MiB read buffer either way.
- **Disk:** 64 bytes per leaf (`leaves.bin` and `nodes.bin`) plus about 600 bytes per checkpoint. Nothing is
  pruned, as ADR-013 keeps the log.
- **Start time:** grows with the log. Every start re-verifies every checkpoint against the stored leaves:
  4 to 8 s per million leaves (three runs on a development laptop, 2026-12-15, 1 MiB peak; reproduce with
  `python services/ws10-sealer/test_tile_store.py --bench 1000000`). At about 2 leaves per event that is up to
  about 14 s per day of history at 10 events/s and 140 s per day at 100 events/s **[estimate]**: after a year,
  about 85 minutes or 14 hours. The service shows `unhealthy` until the start is done; no other service waits
  for it, and WS-3's leaves queue on the bus meanwhile.
- **Reopening a poisoned log** (a failed write or fsync, above) re-reads and re-verifies that tenant's whole log
  the same way, while holding the service lock: every tenant's leaves wait for that time, and a disk that keeps
  failing repeats it on each retry.
- **Checkpoints read back after open** (publishing, proofs) are re-parsed, re-checked for signature and tenant,
  and their sizes must not go back (as at open); they are not re-checked against the leaves. Only a writer on the host can
  change them after open (Storage guarantee, below).
- **The dedupe map** is filled from `leaves.bin` after the log has verified, without verifying again; a leaf
  changed in between can only make a delivery look new (a second leaf) or a duplicate of a leaf the host
  writer changed. The next open refuses that change only where a checkpoint covers the leaf; a leaf after the
  last checkpoint is signed as it stands by the next one (the local-store limit, Storage guarantee).
- **Watching it:** `/metrics` reports `leaves_total` (all tenants).
- **Still open:** the number of tenants is not capped (below). At the default dedupe window, about 10
  active tenants fill the homelab profile's 256 MiB limit.

## The signing key

`Signer` is an interface (`key_id`, `sign(body)`). The production signer is `ed25519_signer.Ed25519Signer`.
It uses PyCA `cryptography`, hash-pinned in `requirements.txt` and in the CI lock; nothing is hand-rolled.
`TrustedKeys` maps a key id to a public key and is the verify function. The tests pass RFC 8032 test
vector 1.

**Deployment (WP-2b).** The key is a file, never an environment variable, and it is never logged (only its key
id). The one-shot `ws10-seal-keygen` (the same image, no network) writes it once to
`/run/fengarde/seal-key/signing-key.pem` on the named volume `seal-key`, mode 0400, owned by uid 10001; the
sealer mounts that volume read-only. `SEAL_KEY_FILE` names the file. `SEAL_TRUSTED_KEYS_FILE` (optional) lists
retired public keys, one 64-hex-digit raw key per line, so checkpoints signed before a rotation still verify.
In the prod profile the sealer refuses a key file with any permission for group or others (it must be 0400
or 0600). The mode check runs on POSIX only; on Windows mode bits do not apply and are not checked. A KMS-held key is not built.

**Production allow-list (design note DN-7).** `main.check_production_keys` refuses to start unless every signer
in the key map is an `Ed25519Signer` (not a subclass or look-alike), the verify function is
`TrustedKeys.verify` of the trusted set built from the key file, and every signer's key is in that set.

**Test-signer guard.** `Sealer` refuses a signer marked test-only (`InsecureTestSigner`, or any signer with
`test_only = True`) unless it is constructed with `allow_test_signer=True`, the bool. Only tests pass that. The
check runs at construction, over the default key and every per-tenant key, and again at signing time, in
case `keys` is swapped later. It is a deny-list on that marker; the allow-list above is the production check.

**Where the crypto dependency lands:**
- ws10 needs Ed25519 **sign** and **verify**: sign to cut checkpoints, verify to re-check stored checkpoints at
  startup.
- `fengarde-verify` needs **verify** only, for evidence package v2 (WP-4). The proposal is an optional extra
  (`pip install fengarde[sealed]`), so v1 verification keeps its single PyYAML dependency. A v2 signature that
  cannot be checked because the extra is missing is reported as not verified, never as a pass.
- ws3 needs nothing: it carries signatures and never checks them.

## Storage guarantee

The store kind is `local`, every checkpoint signs `"store": "local"`, and a checkpoint naming any other store
is refused at load and at write. The owner's warning applies word for
word (`shared.sealing.LOCAL_STORE_WARNING`): **"local, not write-once: detects changes made through OpenSearch,
not by the host admin"**. The tests pin the concrete limit: a host admin who removes the newest checkpoint and
the leaves after the previous one leaves a log that opens cleanly. The object-lock store (WP-6) and the TSA/Rekor
opt-ins (WP-7) close that gap. The service logs this warning at startup and reports it in `/metrics`.

In compose the logs live on the named volume `seal-log` (`SEAL_STORE_DIR=/var/lib/fengarde/seal`), separate from
the key's volume. A named volume is exactly as safe as the host: the warning above applies to it word for word.

New files and directories are fsynced into their parent directory on POSIX. Windows is for development only:
a directory cannot be fsynced there, so the durability of a new file (`HALT` included) is not guaranteed.
One writer per store root: `StoreLock` refuses a second.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SEAL_STORE_DIR` | `/var/lib/fengarde/seal` | The per-tenant logs. |
| `SEAL_KEY_FILE` | `/run/fengarde/seal-key/signing-key.pem` | The signing key (PKCS#8 PEM). |
| `SEAL_TRUSTED_KEYS_FILE` | unset | Retired public keys that still verify. |
| `SEAL_TICK_S` | `5` | Seconds between checkpoint ticks. |
| `SEAL_DEDUPE_WINDOW` | `100000` | Leaf hashes remembered per tenant for dedupe. |
| `PORT` | `8010` | `/health` (bus reachability, plus a stopped service or a stale tick) and `/metrics`. |

The prod gate (`FENGARDE_PROFILE=prod`) also requires the Redis password, like every bus service, and refuses any
`OPENSEARCH*` variable in the sealer's environment (ADR-013 decision 1: the sealer has no OpenSearch access).

## Not built yet

- **WS-3 reading proofs.** WS-10 keeps the tree on disk (`leaves.bin`, `nodes.bin`); WS-3 reading proofs from
  them (a read-only mount, ADR-013) or asking WS-10 for them is a follow-up before WP-4.
- **A faster start.** Every start re-reads every leaf (see Capacity). Verifying in the background after the
  start, from a trusted `nodes.bin`, would bound the start time; it changes when the sealer vouches for a log,
  so it is an owner decision.
- **A tenant cap or allow-list.** Any valid `tenant_id` on `seal.leaves` gets a log; which tenants may (the
  tenants config, or a cap) is an open decision. Since WP-3 the producer sends only tenant ids WS-3's router
  accepts (lowercase letters, digits and hyphens, at most 63 characters, or `default`), which bounds their
  form but not their number.
- **Inputs.** `raw.events` raw leaves are WP-5 (`seal.leaves` from WS-3 is built, WP-3).
- **The evidence package and `fengarde-verify` v2** (WP-4), which is what moves `evidence-tamper-evident`.
- **Helm.** There is no Helm chart in this repository.
