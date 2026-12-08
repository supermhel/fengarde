# WS-10 Sealer: interface (ADR-013)

**Status: a running service, not fed yet (WP-2b).** It consumes `seal.leaves` and produces signed
`seal.checkpoints` and `seal.receipts`, and it is in the compose stack and the hardened profile. Nothing produces
`seal.leaves` until WS-3 does (WP-3), so in a running stack it idles and cuts no checkpoints. The evidence package
and `fengarde-verify` do not cite checkpoints yet (WP-4). The claim row `evidence-tamper-evident` stays NOT TESTED.
There is no Helm chart in this repository, so there is no Helm entry.

## What exists

| File | What it does |
|---|---|
| `main.py` | The entrypoint (WP-2b). Startup order: the prod gate; the signing key from a file; the production allow-list; the store lock; then the `Sealer`, which verifies every log. Then a timer thread runs the checkpoint tick and the shared runner consumes `seal.leaves`. Exit codes: 1 prod gate, 2 startup refused, 3 stopped on an integrity failure. |
| `service.py` | `SealerService`: the `seal.leaves` handler (single and batch) and the checkpoint tick. Validation, dedupe, append, fsync, receipts, checkpoint publishing, poison handling, health and metrics. Details below. |
| `store_lock.py` | `StoreLock`: an exclusive, non-blocking OS lock on `<store>/.lock` (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows), held for the life of the process. A second sealer on the same store gets `StoreLocked` (design note DN-3). |
| `keygen.py` | Writes the signing key once: a new Ed25519 key as a PKCS#8 PEM, mode 0400, via an O_EXCL temporary file and a hard link that never overwrites an existing key. Prints only the key id and the public key. Runs as the one-shot compose service `ws10-seal-keygen`. |
| `log_store.py` | Per-tenant log in a local append-only directory: `leaves.bin` (32-byte leaf hashes) and `checkpoints.jsonl` (signed checkpoints). On open it re-checks every checkpoint: canonical body, tenant, signature, store kind, order, and root against the stored leaves; a mismatch raises `LogIntegrityError`. `write_checkpoint` runs the same checks before writing. A write that fails part-way is truncated back to the last good size; if that fails, the log is poisoned (`LogPoisoned`) and refuses writes until reopened. Any failed fsync (`sync()`, which `write_checkpoint` runs first and the service runs per batch), and any failure after data has reached a file, poisons the log the same way, because a later fsync can report success over pages the kernel dropped. Crash repair runs only after verification: a torn tail is moved to a `*.torn-<ns>` file, an unterminated line that is a complete signed checkpoint is kept, and every repair is listed in `repairs`. |
| `sealer.py` | `Sealer`: opens and verifies every tenant log under its root at construction (`open_all`) and raises if any one fails, so it does not start on a log it cannot vouch for; leaves recovered without a checkpoint are due at once. An entry that looks like a tenant directory but is not one (upper-case hex, or a file) is refused; other entries (such as `.lock`) are listed in `skipped_entries`. `tick` runs each tenant on its own and returns a `TickResult`: the checkpoints written and each failing tenant's error, so one bad tenant does not stop the rest. `reopen` drops a tenant's log and opens it again from disk, the only way past `LogPoisoned`. Also the checkpoint policy (every 60 s or 10,000 new leaves, only when there are new leaves), and signing through `KeyMap` (one deployment key, and per-tenant entries possible later because every checkpoint names its `key_id`). The clock is passed in. |
| `insecure_test_signer.py` | `InsecureTestSigner`: **test only, not a signature**. It is an HMAC-SHA256 that stands in so the store can be tested without a crypto dependency. Anyone holding its secret can forge it, and nobody else can check it. |
| `ed25519_signer.py` | `Ed25519Signer` (from a seed, a PKCS#8 PEM or a generated key) and `TrustedKeys` (key id to public key; refuses the published small-order key encodings, non-canonical encodings (y >= p) and a second key under an existing id; `verify` returns False, never raises, for an unknown id, a non-bytes body or signature, or a wrong signature). |
| `Dockerfile` | python:3.12-slim (digest-pinned), hash-pinned requirements, runs as uid 10001. The image has `/var/lib/fengarde/seal` (the logs) and `/run/fengarde/seal-key` (the key), both 0700. |
| `test_sealer_core.py`, `test_ed25519_signer.py` | Core tests (WP-2a). |
| `test_service_e2e.py` | WP-2b, memory bus: a `seal.leaves` message in through the shared runner, a signed `seal.checkpoints` message out. It checks the signature from the message fields and the public key alone, an inclusion proof built from `leaves.bin` on disk against the signed root, and a consistency proof between two checkpoints. Also receipts, dedupe, dead letters, chunking and metrics. |
| `test_poison_restart.py` | WP-2b: a failed fsync (not acked, no receipt, reopened, the redelivery deduped), a poisoned log in the tick, a changed log on reopen (fatal), restart (only the last checkpoint republished; a changed log refused), one writer per store, the allow-list, keygen, and the prod refusals. |

Leaf inputs, tree hashing, proofs and the checkpoint body come from `services/shared/sealing.py` (WP-1).

## Bus contract (contracts/bus-topics.md, "Evidence sealing")

| Direction | Topic | Group / key | Notes |
|---|---|---|---|
| in | `seal.leaves` | `cg-seal` | `{v: 1, tenant_id, doc_type, doc_id, doc_sha256, recorded_at_ms}`. Produced by WS-3 from WP-3; nothing produces it yet. |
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
- **Receipts are published when the leaves are durable, not per checkpoint** (a deviation from ADR-013's text,
  recorded in bus-topics.md). A redelivered message hits the dedupe map and gets its receipt again, so a crash
  between fsync and publish loses no receipt. `tree_size` in a receipt is the log size right after the append; a
  leaf is covered by the first checkpoint whose `tree_size` is greater than its `leaf_index`. `doc_type` is added
  to each entry because an event and an alert may share an id.
- **Checkpoints** are cut by a timer thread (`SEAL_TICK_S`, default 5 s) through `Sealer.tick`. Every stored
  checkpoint not yet published is published on the next tick; after a restart each tenant's last stored
  checkpoint is published again (WS-3 is idempotent on `(tenant_id, tree_size)`).
- **Bad input never blocks a log.** A message that fails validation goes to `seal.leaves.deadletter` with a
  reason that names the field (never the content), is counted, and is acked.
- **A poisoned log** fails that tenant's messages (unacked, so they are redelivered) and is reopened at once,
  which re-reads and re-verifies it. If the reopen finds a log that no longer verifies, the service stops (exit
  3) and refuses to start again until an operator looks, because startup verifies every log. Note that the
  shared runner dead-letters a message after 5 failed deliveries, so a tenant whose disk keeps failing loses
  those messages to `seal.leaves.deadletter`, where an operator can inspect them (`tools/dlq_peek.py`).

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
or 0600). A KMS-held key is not built.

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

New files and directories are fsynced into their parent directory on POSIX (NTFS journals that metadata).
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

- **Tiles.** WS-10 writes no tile store; `leaves.bin` is the proof source. WS-3 reading proofs (tiles, or
  `leaves.bin` read-only) is a follow-up before WP-4.
- **Inputs.** `seal.leaves` from WS-3 is WP-3; `raw.events` raw leaves are WP-5.
- **The evidence package and `fengarde-verify` v2** (WP-4), which is what moves `evidence-tamper-evident`.
- **Helm.** There is no Helm chart in this repository.
