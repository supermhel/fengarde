# WS-10 Sealer: interface (ADR-013)

**Status: a running service, fed by WS-3 (WP-2b, WP-3).** It consumes `seal.leaves` and produces signed
`seal.checkpoints` and `seal.receipts`, and it is in the compose stack and the hardened profile. Since WP-3, WS-3
publishes a leaf for every event and alert it stores and indexes the checkpoints and receipts
(`services/ws3-indexer/seal.py`). Since WP-4, the evidence package (v2) cites a signed checkpoint and carries an
inclusion proof per sealed block, read by WS-3 from this service's tiles through a read-only mount, and
`fengarde-verify` checks them against a pinned key (`services/ws3-indexer/INTERFACE.md`, ADR-013 WP-4 note).
There is no Helm chart in this repository, so there is no Helm entry.

## What exists

| File | What it does |
|---|---|
| `main.py` | The entrypoint (WP-2b). Startup order: the prod gate; the signing key from a file; the production allow-list; the store lock; then the `Sealer`, which opens every log fast (`defer_verify=True`); then the tenant allow-list (after the lock: it keeps its last good copy in the store). Then the shared runner consumes `seal.leaves` at once, a timer thread runs the checkpoint tick, and a verify thread checks every log in full before anything is signed for it, then re-checks every log every `SEAL_REVERIFY_S` (see Deferred signing). Exit codes: 1 prod gate, 2 startup refused, 3 stopped on an integrity failure. |
| `service.py` | `SealerService`: the `seal.leaves` handler (single and batch) and the checkpoint tick. Validation, dedupe, append, fsync, receipts, checkpoint publishing, poison handling, health and metrics. Details below. |
| `store_lock.py` | `StoreLock`: an exclusive, non-blocking OS lock on `<store>/.lock` (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows), held for the life of the process. A second sealer on the same store gets `StoreLocked` (design note DN-3). |
| `keygen.py` | Writes the signing key once: a new Ed25519 key as a PKCS#8 PEM, mode 0400, via an O_EXCL temporary file and a hard link that never overwrites an existing key. Prints only the key id and the public key. Runs as the one-shot compose service `ws10-seal-keygen`. |
| `log_store.py` | Per-tenant log in a local append-only directory: `leaves.bin` (32-byte leaf hashes), `nodes.bin` (the tree's interior hashes, `tile_store.py`) and `checkpoints.jsonl` (signed checkpoints, read back on demand through `CheckpointIndex`). On open it streams the files and re-checks every checkpoint: canonical body, tenant, signature, store kind, order, and root against the stored leaves; a mismatch raises `LogIntegrityError`. `write_checkpoint` runs the same checks before writing. With `fast=True` it opens without streaming: sizes and the last checkpoint (against the frontier read from `nodes.bin`) are checked, the leaves after it are read from `leaves.bin`, the log is not `vouched`, and `verify_files` (lock-free, over a `verify_job` snapshot) later recomputes everything; anything unusual falls back to the full open. A write that fails part-way is truncated back to the last good size; if that fails, the log is poisoned (`LogPoisoned`) and refuses writes until reopened. Any failed fsync (`sync()`, which `write_checkpoint` runs first and the service runs per batch), and any failure after data has reached a file, poisons the log the same way, because a later fsync can report success over pages the kernel dropped. A failed fsync of `leaves.bin` also cuts it back to `durable_size` (the leaves the last successful fsync covered) and fsyncs the cut, so a reopen cannot read leaves whose write failed back from the page cache; if the cut fails, `cut_back_failed` says why. Opening a log fsyncs `leaves.bin` and the inputs (what a dead process appended), and an fsync that fails at open refuses the log. It also writes the last checkpoint line again, the same bytes in place, and fsyncs it (`checkpoints.jsonl` is opened for writing in place at every open, so an append-only file attribute on it, `chattr +a`, refuses the start): after a failed fsync the line can be readable and not on disk. An error there is an I/O error (the start is refused, a reopen is retried), since a retry writes the bytes again. The `tenant` file is written under another name and renamed, so a failed first write does not block later opens; an empty one in a directory without leaves and checkpoints is replaced. With `held` (a reopen) the files must hold exactly what the open log had fsynced: anything beyond it is cut, any other difference raises `LogChanged` and writes `HALT`. `published` holds how many checkpoints went out on the bus: a hint, not evidence (a lost value only republishes). Crash repair runs only after verification: a torn tail is moved to a `*.torn-<ns>` file, an unterminated line that is a complete signed checkpoint is kept, and every repair is listed in `repairs`. |
| `tile_store.py` | The tile store: `DiskTree`, the tenant's Merkle tree on disk. `leaves.bin` plus `nodes.bin`, which holds every complete interior subtree hash in the order appends complete them, at an offset computed from its height and index; roots and proofs read O(log n) hashes. In memory only the right frontier (one hash per set bit of the size). `nodes.bin` is derived: never fsynced, recomputed from `leaves.bin` at every open (`TreeStream`, 1 MiB reads) and rebuilt from the first hash that does not match, into a temporary file that is moved in only after the log has verified. |
| `sealer.py` | `Sealer`: opens every tenant log under its root at construction (`open_all`) and raises if any one fails. By default each open verifies everything; with `defer_verify=True` (the service) each opens fast, and `tick` skips and `checkpoint` refuses (`NotVouched`) a log until its full verify has passed; leaves recovered without a checkpoint are due at once. An entry that looks like a tenant directory but is not one (upper-case hex, or a file) is refused; other entries (such as `.lock`) are listed in `skipped_entries`. `tick` runs each tenant on its own and returns a `TickResult`: the checkpoints written and each failing tenant's error, so one bad tenant does not stop the rest. `reopen` drops a tenant's log and opens it again from disk, the only way past `LogPoisoned`; it passes on what the dropped log held (`log_store.Held`), and keeps that until an open succeeds. Without an open log and outside such a reopen, a tenant's log is only created (see First message). Also the checkpoint policy (every 60 s or 10,000 new leaves, only when there are new leaves), and signing through `KeyMap` (one deployment key, and per-tenant entries possible later because every checkpoint names its `key_id`). The clock is passed in. |
| `insecure_test_signer.py` | `InsecureTestSigner`: **test only, not a signature**. It is an HMAC-SHA256 that stands in so the store can be tested without a crypto dependency. Anyone holding its secret can forge it, and nobody else can check it. |
| `ed25519_signer.py` | `Ed25519Signer` (from a seed, a PKCS#8 PEM or a generated key); it re-exports `TrustedKeys`, which lives in `services/shared/ed25519_trust.py` since WP-4 so `fengarde-verify` uses the same code (key id to public key; refuses the published small-order key encodings, non-canonical encodings (y >= p) and a second key under an existing id; `verify` returns False, never raises, for an unknown id, a non-bytes body or signature, or a wrong signature). |
| `Dockerfile` | python:3.12-slim (digest-pinned), hash-pinned requirements, runs as uid 10001. The image has `/var/lib/fengarde/seal` (the logs) and `/run/fengarde/seal-key` (the key), both 0700. |
| `test_sealer_core.py`, `test_ed25519_signer.py` | Core tests (WP-2a). |
| `test_service_e2e.py` | WP-2b, memory bus: a `seal.leaves` message in through the shared runner, a signed `seal.checkpoints` message out. It checks the signature from the message fields and the public key alone, an inclusion proof built from `leaves.bin` on disk against the signed root, and a consistency proof between two checkpoints. Also receipts, dedupe, dead letters, chunking and metrics. |
| `test_tile_store.py` | The tile store: the same layout, roots and proofs as the in-memory reference (`shared.sealing.MerkleLog`); a restart restores size, roots, proofs and checkpoints; `nodes.bin` missing, cut, too long or changed is rebuilt at open; a refused log is left as found; checkpoints read back from the file (a line changed after open is refused); memory measured with `tracemalloc` stays flat at 4x the leaves (open, reopen, append); the service rebuilds its dedupe map from disk and republishes a lost backlog at most `PUBLISH_MAX_PER_TICK` per tick. |
| `test_deferred_verify.py` | Deferred signing and the tenant allow-list: a stored log opens without streaming; leaves sent during the background verify are acked and get receipts while nothing is signed or published; `/health` and `/metrics` split ingesting from vouching and show the progress; a changed leaf halts and writes `HALT`, and a consistent rewrite of `leaves.bin` and `nodes.bin` is refused by the fast open; a changed `nodes.bin` alone is rebuilt; the periodic re-check halts on a changed leaf or node; torn files fall back to the full open; unknown tenants are dead-lettered without a log, and a 20,000-id flood costs no memory or disk. |
| `test_seal_index.py` | The per-document index: the map on disk against a reference map, `map_from`, catch-up, tampering refused at open, by the verify and by a checkpoint; what a reopened log must hold (section 12). |
| `test_poison_restart.py` | WP-2b: a failed fsync (not acked, no receipt, `leaves.bin` cut back, reopened, and the redelivery appended and fsynced again before its receipt), a cut-back that fails (fatal, not reopened), a poisoned log in the tick, a reopen that fails with an I/O error, a changed log on reopen (fatal), an evicted duplicate in a batch, checkpoints published in order with none skipped, the publish watermark across restarts, an fsync that fails at open, one writer per store, the allow-list, keygen, and the prod refusals. |

Leaf inputs, tree hashing, proofs and the checkpoint body come from `services/shared/sealing.py` (WP-1).

## Bus contract (contracts/bus-topics.md, "Evidence sealing")

| Direction | Topic | Group / key | Notes |
|---|---|---|---|
| in | `seal.leaves` | `cg-seal` | `{v: 1, tenant_id, doc_type, doc_id, doc_sha256, recorded_at_ms}`. Produced by WS-3 (WP-3, `ws3-indexer/seal.py`): one per stored event or alert version. |
| out | `seal.receipts` | key `tenant_id` | `{v: 1, tenant_id, tree_size, leaves: [{leaf_kind: "doc", doc_type, id, sha256, leaf_index}…]}`, at most 1,000 entries per message. |
| out | `seal.checkpoints` | key `tenant_id` | `{v: 1, tenant_id, kind, tree_size, root_hash, time_ms, key_id, signature, prev_tree_size, consistency_proof, store}`. |
| out | `seal.leaves.deadletter` | key `tenant_id` | `{topic, group, reason, payload}` for a message that fails validation, or whose tenant is not on the allow-list. |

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
- **No leaf opens a gap in the index** (review of #340, M1). A document whose leaf input is longer than
  `shared.sealing.MAX_DOC_LEAF_INPUT` (4,000 bytes of canonical JSON: its `doc_id` is too long) is
  dead-lettered the same way and counted as `unsealable_deadlettered`; that document stays unsealed and
  `map_from` does not move. Only a leaf appended through the library call `Sealer.append` with an opaque
  input is still stored as a gap.
- **Only allowed tenants get a log** (owner decision 2026-12-15: an allow-list, not a numeric cap). The list
  comes from `shared/tenant_allowlist.py`: `FENGARDE_TENANTS` (comma-separated) if set, else the file
  `FENGARDE_TENANTS_FILE` (default `contracts/tenants/allowed-tenants.txt`, one id per line, `#` comments; in
  Compose the `tenants-config` volume, mounted read-only), else `default` plus `TENANT_ID`. The file is re-read
  on the tick when its content changes (compared by hash, at most 1 MiB); a bad file, and a file that was read
  once and has gone away, are logged at error level and the previous list is kept (the built-in default
  applies only when no file was ever read: never a silently smaller list); an unusable list at start refuses
  to start (exit 2), as does a service started without a list. A valid message for any other tenant goes to `seal.leaves.deadletter` with reason
  `tenant_id is not on the deployment's tenant allow-list`, is acked, counted (`unknown_tenant_deadlettered`)
  and logged at error level (at most 10 lines a minute, the id escaped): no directory, log or dedupe map is created, so a
  flood of made-up ids costs neither memory nor disk. Those documents are not sealed until the tenant is
  added and the entries requeued: `tools/dlq_peek.py --requeue seal.leaves.deadletter` re-produces each entry
  verbatim to `seal.leaves`, and the sealer seals the leaf inside its own dead-letter wrapper
  (`unwrap_requeued`, one level, counted in `requeued_leaves`; a repeat is absorbed by the dedupe map). A
  requeued leaf is sealed, and time-stamped by its checkpoint, when it is requeued: later than the write,
  with the hash WS-3 computed at the write. Tested on the memory bus; `dlq_peek` on Redis is not run in
  the gate.
- **The last good list survives a restart.** Every list read from the file is saved in the store as
  `.allowed-tenants.last-good.json` (atomic replace, after the store lock is taken). At runtime a missing or
  unusable file keeps the list in use; on a restart with the file missing or unusable, the sealer starts
  on the saved list. Either way it logs an error, counts `tenant_list_errors` and sets the
  `tenant_list_stale` metric to 1 until a good file is back; it never comes up with `default` alone. A save
  of the last good list that fails (a full disk) is its own error, logged and counted once: the new list is
  in use, `tenant_list_unsaved` is 1, and the save is retried every tick until it works.
  With nothing saved, a configured `FENGARDE_TENANTS_FILE` that does not exist refuses the start; a saved
  copy that cannot be read refuses it too (remove it, or restore the file). A list from
  `FENGARDE_TENANTS`, or the built-in default, is not saved. To go back to `default` on purpose, remove
  both the file and the saved copy. **Multi-tenant installs must set `FENGARDE_TENANTS_FILE`** (in
  Compose, `/app/contracts/tenants/allowed-tenants.txt`), so that a first start without the file is
  refused instead of running on `default`. A log already on disk for a tenant later removed from the list is still opened, verified and
  published; only new leaves are refused.
- **Deferred signing** (owner decision 2026-12-15). Each stored log opens fast: the sizes of `leaves.bin`,
  `nodes.bin` and `checkpoints.jsonl` and the last checkpoint (signature, and its root against the frontier read
  from `nodes.bin`) are checked; a torn file, a `nodes.bin` of the wrong
  size or a last checkpoint that does not match falls back to the full open, which repairs or refuses as
  before. The leaves after that checkpoint are read from `leaves.bin`. Leaves are then taken, fsynced, acked and
  receipted at once. A verify thread recomputes each log from `leaves.bin` without holding the lock (every node
  against `nodes.bin`, every checkpoint's signature, order and root, and the frontier in memory). Until a log
  passes, no checkpoint is signed for it and none of its stored checkpoints is published. Leaves or checkpoints
  that do not verify halt the service (exit 3) and write `HALT` into the tenant's directory, so every later start
  refuses that log until an operator looks; a `nodes.bin` that alone differs is rebuilt by reopening the log in
  full, as a full start would. After the start pass, the same thread re-checks each log `SEAL_REVERIFY_S` seconds
  (default one day) after its last full verify, each log on its own schedule (a log failing with I/O errors does
  not hold back the others), at low priority (`SEAL_REVERIFY_PAUSE_S` of sleep after each 1 MiB read) and halts
  on any mismatch, `nodes.bin` included, since a vouched log's files may only grow. A checkpoint line the verify
  cannot read (not JSON, nested too deeply, longer than 64 KiB) is a mismatch. A verify that fails any other way
  (for example out of memory) halts the same way (owner decision: fail closed). An I/O error while reading is not
  a verdict: it un-vouches the log, so nothing more is signed for it, and the thread retries it until a full
  verify passes, after 5 s and then backing off on its own (doubling, at most one hour) while the error persists;
  the other logs keep their periodic re-checks, and those do not wake the failing log early (`verify_errors`,
  `tenants_unvouched`, and `verify_backoff_s`, the longest current wait of a failing log, 0 when none is
  failing). `/health` answers 200 with `ingesting` and `vouching` (all logs verified; read without the service
  lock, so it answers during a long reopen); `/metrics` adds `tenants_unvouched`, `verify_progress_leaves`,
  `verify_total_leaves` and `last_full_verify_ms` (the oldest full verify of any open log).
- **A poisoned log** fails that tenant's messages (unacked, so they are redelivered) and is reopened at once,
  which re-reads and re-verifies it, and compares it with what the open log had fsynced (Per-document index,
  below). If the reopen finds a log that no longer verifies, the service stops (exit
  3) and refuses to start again until an operator looks, because a reopen verifies in full. A failed fsync
  whose cut-back fails too also stops the service, without a reopen, and writes a `HALT` file with the reason
  into the tenant's directory (fsynced): every later start refuses that log (exit 2), because the kernel
  reports a failed write once and the fsync at open would then succeed over the lost pages. A reopen that
  fails with an I/O error is logged (`reopen_errors`) and retried by the tenant's next message and by the verify
  thread (at first within 5 s, then with the back-off above). Until it succeeds the log is not open: `vouching` is
  false, the tenant counts in `tenants_unvouched` and in `tenants_awaiting_reopen`, and `leaves_total` and
  `leaves_pending_checkpoint` leave its leaves out.
- **First message.** Every log under the store is opened at a start. While the service runs, a message for a tenant
  with no open log may therefore only create one. If the tenant's directory already holds leaves or checkpoints,
  nothing is opened: `HALT` is written there, and the service stops (exit 3). A creation that failed halfway, with
  no leaf and no checkpoint, is retried by the next message. A reopen, and its retry, is not a first message.
- **What the cut-back cannot do.** It only removes leaves past the last successful fsync. Damage to leaves
  that were already fsynced (a torn durable block) is not repaired: if a checkpoint covers them, the reopen
  fails verification and the service stops (fail closed). Leaves after the last checkpoint have no signed root to
  be checked against; the reopen checks them against the tree the running sealer held, a restart cannot.
- **Fail closed, never dead-letter a valid leaf.** The shared runner normally dead-letters a message after 5
  failed deliveries, and its generic wrapper does not replay (only the sealer's own entries do, above). So
  `main.py` passes `MAX_REDELIVERIES`
  (unbounded): while a tenant's disk fails, its messages stay unacked and are redelivered until the log works
  again. Only invalid messages reach `seal.leaves.deadletter`.

**Operations.** Exit 3 means the service stopped on an integrity failure or a failed cut-back; the log line
`fatal: stopping the sealer` names the tenant and the reason. Compose restarts it (`restart: unless-stopped`):
a log that no longer verifies then refuses each start (exit 2) until an operator restores or moves it aside.
After a failed cut-back, after a background or periodic verify that failed, after a checkpoint refused over
a changed leaf, input line or map record (`checkpoint refused: ...`), and after a reopen that found leaves or
inputs changed or gone (`... no longer what the open log had fsynced`), and after a first message that found a
log already there (`... a first message may only create a log`), the tenant's directory holds `HALT` (the
reason inside), and each start refuses with `tenant ... is halted`. A halt stops sealing for every tenant, not only
the damaged one: the service stops, and it does not start while any log under its root is halted. After a failed
verify, checkpoint or reopen, find out what changed the log (the reason names the checkpoint, node, file or map
record) and put the original files back before removing `HALT`: the next start then opens the log fast and the
verify thread checks it again before anything is signed, so a map record, or a leaf or input that a checkpoint
covers, that is still changed halts it again. A leaf or input after the last checkpoint that is still changed may
no longer be noticed; compare those with the receipts WS-3 stored (they name each leaf's document and hash). With
the original files back, the leaves that waited are sealed. After a first message that found a log, find out who
put the files there; move the directory aside if they do not belong there. If they do, remove `HALT`: the next
start opens them like every other log. After a failed cut-back, check the disk, cut
`leaves.bin` to a multiple of 32 bytes no longer than the leaves
the error says were fsynced, then delete `HALT`; the next start re-verifies the log. If the error says
writing `HALT` failed too, nothing on disk stops a restart: stop the service (`docker compose stop
ws10-sealer`) and do the same check before starting it again.

**Capacity.** Memory no longer grows with the log (the tile store, `tile_store.py`).
- **Per tenant in memory:** the tree's frontier (at most 64 hashes), the last checkpoint and one file offset per
  256 checkpoints (the one part that still grows: about 100 KB a year at one checkpoint a minute). The dedupe map takes about 200 bytes per remembered leaf, up to `SEAL_DEDUPE_WINDOW`: about
  19 MiB per active tenant at the default.
- **Proof:** `test_tile_store.py` measures it with `tracemalloc`. An open log holds the same few KiB at 40,000
  and 160,000 leaves; for bare hashes, reopening peaks at the 1 MiB
  read buffer either way.
- **Disk:** 64 bytes per leaf in `leaves.bin` and `nodes.bin`, plus about 600 bytes per checkpoint, plus the
  per-document index (`inputs.log`, `map.bin`, below), which is most of it: 544 bytes per leaf in all at 100,000
  leaves with two leaves per document and 1,200 per checkpoint, 894 with every leaf a new document and 1,000 per
  checkpoint (`test_tile_store.py --bench-docs`). Nothing is pruned, as ADR-013 keeps the log.
- **Start time:** the service takes leaves right after the fast open (sizes, the frontier and the last
  checkpoint: O(log n) reads plus one pass over `checkpoints.jsonl` and one over the leaves and inputs that wait
  for a checkpoint, see Deferred signing above): 30 to 60 ms
  at 100,000 document leaves. Below about 167 leaves/s the 60 s policy cuts more checkpoints than one per 10,000
  leaves: at 10 events/s about 830 per million leaves and about 525,000 lines a year (about 300 MB) **[estimate]**,
  which the fast open scans once. What grows with the log is the time until it **vouches**: the background verify
  re-reads every leaf and recomputes the per-document map. Measured CPU time (one Windows development laptop,
  2026-12-24, `python services/ws10-sealer/test_tile_store.py --bench-docs 100000`): per million leaves about 100 s
  at 10,000 leaves and 180 s at 100,000 (10,000 per checkpoint, every leaf a new document), 240 s at 100,000 with
  two leaves per document and 1,200 per checkpoint, 380 s with every leaf new and 1,000 per checkpoint (one run). The
  full open, used after a fallback or a reopen, takes about as long. The cost per leaf grows with the log. At
  10 events/s and 240 s per million: about 7 minutes for a day of history, 3.5 hours for a month and at least 1.75 days for a
  year **[estimate]**, more likely low than high (nothing above 100,000 leaves measured by this), during which no
  checkpoint is signed (the leaves are fsynced and receipted). A restart starts the verify over. The figures of 3.5
  to 5.3 s per million given here before were measured on bare hashes (`--bench`), without the map. The verify also needs
  working memory for the map: with 10,000 document leaves per checkpoint, `tracemalloc` peaked at 17 to 20 MiB at
  20,000 leaves and 21 to 33 MiB at 40,000 (bare hashes: 1 MiB). The spread depends on when Python's cyclic garbage
  collector frees earlier checkpoints' records; not measured beyond 40,000.
- **The periodic re-check** takes as long again, plus its pauses, while signing goes on. One thread verifies one
  log at a time, and a log is due `SEAL_REVERIFY_S` after its last full verify **finished**, so a run longer than
  that neither overlaps nor queues nor is skipped: the re-checks just come less often, and every other log's waits
  for it (as does the retry of a log with an I/O error). At 10 events/s a run passes one day at about 360 million
  leaves, about seven months of history, or earlier **[estimate]**. How much the verify slows ingest meanwhile
  is not measured.
- **Reopening a poisoned log** (a failed write or fsync, above), and the reopen that rebuilds a `nodes.bin`
  found wrong at start, re-read and re-verify that tenant's whole log in full, while holding the service lock: every tenant's leaves wait for that time, and a disk that keeps
  failing repeats it on each retry.
- **Checkpoints read back after open** (publishing, proofs) are re-parsed, re-checked for signature and tenant,
  and their sizes must not go back (as at open); they are not re-checked against the leaves. Only a writer on the host can
  change them after open (Storage guarantee, below).
- **The dedupe map** is filled from `leaves.bin` after the log has verified, without verifying again; a leaf
  changed in between can only make a delivery look new (a second leaf) or a duplicate of a leaf the host
  writer changed. A leaf after the last checkpoint that changes while the sealer runs is refused by the next
  checkpoint or reopen; one that changed while it was stopped, or that neither had noticed before it stopped, is
  signed as it stands (the local-store limit, Storage guarantee).
- **Watching it:** `/metrics` reports `leaves_total` (all tenants), `vouching` and the verify progress.
- **Tenants:** only allowed tenants get a log (above), so memory and disk grow with the allow-list, not with
  what arrives on the bus. At the default dedupe window, about 10 active tenants fill the homelab profile's
  256 MiB limit.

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
- `fengarde-verify` needs **verify** only, for evidence package v2 (WP-4). It is the optional extra
  `sealed` (`pip install -e ".[sealed]"`), so v1 verification keeps its single PyYAML dependency. A v2 signature
  that cannot be checked because the extra is missing is reported as "SEALS NOT CHECKED", never as a pass.
- ws3 needs nothing: it carries signatures and never checks them. It reads the tiles read-only
  (`services/shared/seal_tiles.py`) to compute inclusion proofs and to pick a checkpoint whose root they reproduce.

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
| `SEAL_TICK_S` | `5` | Seconds between checkpoint ticks (finite, above 0, at most 30 days). |
| `SEAL_DEDUPE_WINDOW` | `100000` | Leaf hashes remembered per tenant for dedupe. |
| `SEAL_REVERIFY_S` | `86400` | Seconds between the periodic full re-checks of every log (after the start pass); finite, above 0, at most 30 days. |
| `SEAL_REVERIFY_PAUSE_S` | `0.1` | Sleep after each 1 MiB read of a periodic re-check (the start pass does not pause); 0 to 60. |
| `FENGARDE_TENANTS` | unset | Allowed tenant ids, comma-separated; overrides the file. |
| `FENGARDE_TENANTS_FILE` | `contracts/tenants/allowed-tenants.txt` | The allow-list file; if missing, `default` plus `TENANT_ID`. |
| `TENANT_ID` | `default` | Added to the built-in list when no file or variable names the tenants. |
| `PORT` | `8010` | `/health` (bus reachability, plus a stopped service or a stale tick; `ingesting` and `vouching` when healthy) and `/metrics`. |

The prod gate (`FENGARDE_PROFILE=prod`) also requires the Redis password, like every bus service, and refuses any
`OPENSEARCH*` variable in the sealer's environment (ADR-013 decision 1: the sealer has no OpenSearch access).

## Per-document index (ADR-013 Amendment 1, WP-4b)

Beside `leaves.bin` each tenant directory holds (`seal_index.py`; read by WS-3 through `shared/seal_tiles.py`):

| File | What |
|---|---|
| `inputs.log` | `#from N`, then one line per leaf from N on: `<index> <leaf input>`, or `<index> -` (a gap: no storable input). Fsynced before `leaves.bin`; leaves past the last stored input are cut at the full open (they were never acked). |
| `catchup.log` | Inputs below N from the opt-in catch-up, in descending, contiguous leaf order (gap-free, owner answer 2). |
| `map.bin` | The per-document map (key: tenant, doc type, doc id; value: newest leaf and hash), 81-byte records, path-copied per checkpoint, so every checkpoint's map stays readable. |

Every checkpoint is then a v2 checkpoint (`fengarde.seal.checkpoint.v2`): it also signs `map_root`, `map_size` and
`map_from` (one above the highest leaf WS-10 holds no input for). Its `checkpoints.jsonl` line carries an
unsigned `local` object (byte positions in the three files), which the full open and the background verify
replay and compare byte for byte. `seal.checkpoints` messages carry the three map fields.

**What a checkpoint reads back from disk is checked first**, against what the sealer holds in memory
(`seal_index.DocIndex.prepare`):

- **Leaves.** The hashes of the leaves it applies, new and caught up, are read once and must be leaves of the tree
  whose root the same checkpoint signs: hashed up with their neighbours in the tree they must give the root in
  memory (`DiskTree.checked_leaves`).
- **Inputs.** Each line of `inputs.log` and `catchup.log` must hash to its leaf. A gap line has nothing to hash, so
  the lines must also end where the sealer's own count says, with the same highest gap.
- **Map records.** Each stored record on the paths it changes must hash to what its parent holds, up to the root
  record, which must hash to the `map_root` the last checkpoint signed (`seal_index.apply_updates`); a checkpoint
  without map updates checks the root record.

If one does not match or cannot be decoded, or a file is missing or too short, nothing is signed: the log halts as
after a failed verify (`HALT` with the reason, exit 3, `/health` `stopped: ...`, `verify_failures`, `fatal`). An I/O
error while reading stops the service without `HALT`, as before. WS-3's lookup (`IndexReader.map_lookup`) makes the
same check of map records from the signed `map_root` down; when it fails, the package marks the block `unsealed` and
gives the reason.

- **Not checked by a checkpoint:** map records it does not read (off the changed paths), and a pointer it only copies
  into a new record (a node's hash covers its children's hashes, not where they are stored). Neither can change
  what is signed. A lookup through such a record is refused, and the next background verify halts the log.
- **When the running sealer reopens a log** (a failed write or fsync, a file of an unexpected size, a `nodes.bin` to
  rebuild), the leaves, inputs and caught-up inputs on disk must be exactly those the open log had fsynced, which
  it keeps in memory (`log_store.Held`: the tree's frontier, where the lines end, the highest gap). This also
  holds before the verify after a start has passed, and when a reopen that failed with an I/O error on `leaves.bin`
  is tried again. An I/O error on the index files during a reopen is retried the same way. One while a checkpoint
  reads them still stops the service, and the next start has nothing to compare with. What lies beyond them was never fsynced, so never acknowledged: it is moved to a `*.torn-<ns>` file,
  not signed, and its messages are delivered again. Any other difference stops the service and nothing is signed.
  `HALT` is written too, unless a leaf no longer fits its stored input: every start refuses such a log as long as
  the two do not fit. Stored checkpoint lines are verified, not compared: a missing newest one is not noticed
  (Storage guarantee).
- **Not seen:** a change to leaves and inputs that no checkpoint covers yet, if it is made while the sealer is
  stopped, or if the sealer stops before a checkpoint or a reopen has noticed it. Nothing signed says what they
  were: a start only checks that each input fits its leaf, and takes them otherwise as they stand on disk (the
  local-store limit, Storage guarantee).
- **No repair for a copied pointer.** Once later checkpoints have copied a changed pointer into their own records,
  putting the original records back does not repair those, and the log stays halted. There is no tool yet that
  rebuilds the map.
- **How it is read:** a checkpoint maps `map.bin` into memory read-only and unmaps it before it writes; if the file
  system cannot map files, it reads as usual. On Linux, a disk read error on a mapped page ends the process
  (SIGBUS) without the log line and exit code 3 that a failed read gives (documented mmap behaviour, not tested
  here); nothing is signed in either case.

`seal.catchup` (group `cg-seal-catchup`) takes `{v: 1, tenant_id, leaf_index, doc_type, doc_id, doc_sha256}`
records, only for the leaf just below the run already held and only if the rebuilt input hashes to the leaf
on disk; anything else is counted (`catchup_duplicate`, `catchup_gap`, `catchup_refused`, `catchup_invalid`,
`catchup_no_log`) and acked. Accepted lines are applied by the next checkpoint. A replay that stops at the same
leaf (a refused or missing record) logs one warning per stop, not one per batch.

**Disk:** the live map is about 2 records (162 bytes) per document, but the path copies dominate: measured
about 816 MB a day at 13 leaves a second (ADR-013, owner answer 4), above the 1 GB threshold within days.
`/metrics` reports `map_bytes` (the largest tenant's `map.bin`). Compaction is the next work package, and no
release is tagged until it lands (owner decision 2026-12-16).

## Not built yet

- **Map compaction.** `map.bin` keeps every checkpoint's path copies (see above); both owner thresholds are
  crossed by measurement, so compaction (a verified compacted map the replay can start from) comes next.
- **ws3 and ws4 on the allow-list** is built: both apply a configured list (`services/ws3-indexer/INTERFACE.md`);
  with none configured they take every tenant, whose unlisted documents ws10 then dead-letters.
- **Inputs.** `raw.events` raw leaves are WP-5 (`seal.leaves` from WS-3 is built, WP-3).
- **Helm.** There is no Helm chart in this repository.
