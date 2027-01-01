# WS-10 Sealer: interface (ADR-013)

**Status: a running service, fed by WS-3 (WP-2b, WP-3).** It consumes `seal.leaves` and produces signed
`seal.checkpoints` and `seal.receipts`, and it is in the compose stack and the hardened profile. Since WP-3, WS-3
publishes a leaf for every event and alert it stores and indexes the checkpoints and receipts
(`services/ws3-indexer/seal.py`). Since WP-4, the evidence package (v2) cites a signed checkpoint and carries an
inclusion proof per sealed block, read by WS-3 from this service's tiles through a read-only mount, and
`fengarde-verify` checks them against a pinned key (`services/ws3-indexer/INTERFACE.md`, ADR-013 WP-4 note).
There is no Helm chart in this repository, so there is no Helm entry.

## Upgrading a store from before the signed tail (ADR-013 Amendment 3)

WS-10 now signs what waits for a checkpoint (The signed tail, below), and refuses a store that has entries and no such
records. A store from before needs one command, once. Until it has run nothing is sealed: new documents wait on the bus
and are sealed afterwards.

**Every `docker compose` below needs the compose files that your stack runs with:** the same `-f ...` (and `--env-file`,
`-p`) as at its start, or `COMPOSE_FILE` set once, for example
`export COMPOSE_FILE=infra/docker-compose.yml:infra/docker-compose.homelab.yml`. With other files Compose means another
volume. Run everything in the root of the checkout, in one shell. The two blocks that copy the store ask the container of
`ws10-sealer` which volume it uses; after a `down`, `docker compose up --no-start ws10-sealer` creates one. Git Bash on
Windows: `export MSYS_NO_PATHCONV=1` first, and `$(pwd -W)` in place of `$PWD` (these steps were not run on Windows).

1. **Get the new image first, without starting it:** check out the new version, then `docker compose build ws10-sealer`
   (`docker compose pull ws10-sealer` if you run an image from a registry). An older image does not know the command, see
   step 4.
2. **Stop WS-10** (`docker compose stop ws10-sealer`). Otherwise Compose restarts the refused sealer in a loop, and each
   try takes the store lock.
3. Copy the store if you may want to go back. **There is no way back to an older WS-10 on the same store,** only to a
   copy from before the upgrade: after step 5 an older WS-10 refuses to start on it. The first line reads the volume's
   name from your compose files (`<project>_seal-log`, with the homelab profile `<prefix>-seal-log`), and the copy is made
   only if the sealer's container uses that volume:

   ```sh
   VOL=$(docker compose config | sed -n '/^volumes:/,$s/^    name: \(.*seal-log\)$/\1/p')
   mkdir -p stage/seal-log
   { docker inspect "$(docker compose ps -aq ws10-sealer)" | grep -q "\"$VOL\"" && echo "volume: $VOL"; } ||
   { echo "refusing: ws10-sealer does not use the volume '$VOL' (wrong compose files or project?)"; false; } &&
   docker run --rm -v "$VOL":/src:ro -v "$PWD/stage/seal-log":/dst alpine sh -ec '
     no() { echo "refusing, nothing was copied: $1"; exit 1; }
     ls /src/*/leaves.bin >/dev/null 2>&1 || no "this volume holds no sealing log"
     [ -z "$(ls -A /dst)" ] || no "stage/seal-log already holds files"
     cp -a /src/. /dst/
     echo "copied"'
   ```

   Go on only after `copied`. If the directory already holds files, they may be the copy from before the upgrade: keep
   them, and use another directory. The upgrade does not change the signing key (its volume has the same name with
   `seal-key`), and this copy does not hold it.
4. List what would be accepted; this changes nothing:
   `docker compose run --rm ws10-sealer python main.py --accept-unsigned`. For each log it prints the leaves, how many
   of them wait for a checkpoint, the time of the last one, and everything that `--yes` would cut, move or write again
   (`with --yes: ...`). What waits is accepted as it stands: nothing on disk can show whether it is right.
   After Compose's own lines about containers, the output starts with `Logs without a signed tail record`, and the
   command ends by itself. **If the log line `sealer started` appears instead and the command keeps running, the image
   is an old one:** it ignored the option and runs as the old service. Stop it with Ctrl-C and go back to step 1.
   If it stops at one of the logs, see "When the command refuses a log" (The signed tail, below).
5. The same command with `--yes`. It prints the same list, a line `done: ...` for everything it cut, moved or wrote
   again (none if the list showed no `with --yes: ...`), and at the end `Accepted N log(s). Start WS-10.` If it is
   interrupted, or stops at an error, run it again.
6. Start WS-10 from the new image: `docker compose up -d ws10-sealer`. **Not `docker compose start`:** that starts the
   old container, with the old image, and it refuses the store (`... has a tenant directory's name but is not a
   directory`). Nothing is lost then: run `up -d`. The log shows `log verified in full; signing checkpoints` with the
   number of leaves, and what waited on the bus is sealed. For a second copy of the records on
   another drive (off by default) go on with The second copy, below, "Turn it on".
7. The steps above replace only `ws10-sealer`. For the other services: `docker compose up -d --build`. Without `--build`
   Compose keeps the images it built from the old version.

If you upgraded the whole stack first (step 7 before step 1), the sealer refuses and restarts in a loop, and the store is
not changed: go on at step 2. Leave out step 3 if you made the copy before that, as in `docs/guides/upgrade.md`.

**Going back to the copy.** Everything sealed after the copy is lost to the log: those documents are not sealed again,
their evidence blocks read `unsealed`, and `fengarde-verify` with a trusted key fails their packages, and also the package
of a later incident if one of its alerts cites an event from that time. So first export the evidence packages you need (an
exported package keeps verifying), and keep the upgraded store, which is the only log of that time. Its later checkpoints
stay in OpenSearch, beside those that the older WS-10 now signs from the copy on. Then, with the older version checked out,
and with the compose files as above:

```sh
VOL=$(docker compose config | sed -n '/^volumes:/,$s/^    name: \(.*seal-log\)$/\1/p')
mkdir -p stage/seal-log-upgraded
{ docker inspect "$(docker compose ps -aq ws10-sealer)" | grep -q "\"$VOL\"" && echo "volume: $VOL"; } ||
{ echo "refusing: ws10-sealer does not use the volume '$VOL' (wrong compose files or project?)"; false; } &&
docker compose stop ws10-sealer &&
docker run --rm -v "$VOL":/vol -v "$PWD/stage/seal-log":/copy:ro -v "$PWD/stage/seal-log-upgraded":/keep alpine sh -ec '
  M=00000000000000000000000000000000
  no() { echo "refusing, nothing was changed: $1"; exit 1; }
  ls /copy/*/leaves.bin >/dev/null 2>&1 || no "stage/seal-log holds no sealing log (wrong directory?)"
  [ ! -e /copy/$M ] || no "stage/seal-log is a copy from after the upgrade"
  [ -e /vol/$M ] || no "this volume holds no upgraded store (wrong name?)"
  [ -z "$(ls -A /keep)" ] || no "stage/seal-log-upgraded already holds files"
  cp -a /vol/. /keep/
  echo "upgraded store saved"
  echo "going back, not finished" > /vol/$M
  find /vol -mindepth 1 ! -name $M -delete
  cp -a /copy/. /vol/
  chown -R 10001 /vol
  rm /vol/$M
  echo "copy restored"' &&
docker compose up -d --build
```

It checks both sides before it changes the store. After a refusal WS-10 stays stopped: put right what the line names and
run it again. If it stops before `upgraded store saved`, the store is unchanged; if it stops after that line and before
`copy restored`, both directories are complete and only the volume is not. No WS-10 starts on it then, neither the older
nor the newer one: the marker file `$M` says that it is not finished, and goes last. Run the block again with another
directory in place of `stage/seal-log-upgraded`, and keep the first one if it was complete.

A later upgrade of that store starts again at step 1, with new directories. These steps were run on live stacks (Linux,
Docker Engine 29.10.2, Compose v5.8.1; the base file and the homelab profile) from `1adf5bdf`, the last `main` before the
signed tail, to `d44b1581` and `a53149d1`, and back: `docs/reports/sealer-upgrade-live-2026-12-24.md`, with what that does
not prove.

Run it only for an upgrade that you know about. If a start asks for it at any other time, the records of this store
were removed: find out why first. A new store needs nothing.

## What exists

| File | What it does |
|---|---|
| `main.py` | The entrypoint (WP-2b). Startup order: the prod gate; the signing key from a file; the production allow-list; the store lock; then the `Sealer`, which opens every log fast (`defer_verify=True`); then the tenant allow-list (after the lock: it keeps its last good copy in the store). Then the shared runner consumes `seal.leaves` at once, a timer thread runs the checkpoint tick, and a verify thread checks every log in full before anything is signed for it, then re-checks every log every `SEAL_REVERIFY_S` (see Deferred signing). Exit codes: 1 prod gate, 2 startup refused, 3 stopped (no log is left that could be sealed, the signer fails, or the verify thread ended). |
| `service.py` | `SealerService`: the `seal.leaves` handler (single and batch) and the checkpoint tick. Validation, dedupe, append, fsync, receipts, checkpoint publishing, poison handling, health and metrics. Details below. |
| `store_lock.py` | `StoreLock`: an exclusive, non-blocking OS lock on `<store>/.lock` (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows), held for the life of the process. A second sealer on the same store gets `StoreLocked` (design note DN-3). |
| `keygen.py` | Writes the signing key once: a new Ed25519 key as a PKCS#8 PEM, mode 0400, via an O_EXCL temporary file and a hard link that never overwrites an existing key. Prints only the key id and the public key. Runs as the one-shot compose service `ws10-seal-keygen`. |
| `tail_file.py`, `services/shared/tail_record.py` | The signed tail record (The signed tail, below). `tail_record.py` is pure: the fields, the signed bytes, the slot format, which record counts. It lives in `services/shared/` because WS-10 will not be its only reader (ADR-013 Amendment 4); next to it is `seal_state.py`, which compares the records of two places (`tail_copy.py`). `tail_file.py` reads and writes `tail.sig` and the store's marker. |
| `accept_unsigned.py` | `main.py --accept-unsigned [--yes] [--tenant ID [--copy-size N]]`: gives the logs of an existing store their first record (Upgrading, above; The signed tail, below). |
| `tail_copy.py` | The second copy of the records (The second copy, below): reading it at a start, which record counts, and `CopyWriter`, the thread that writes each new record there while WS-10 runs. |
| `copy_command.py` | `main.py --copy set-up\|stop [--yes]`: sets the second copy up, or ends it. |
| `log_store.py` | Per-tenant log in a local append-only directory: `leaves.bin` (32-byte leaf hashes), `nodes.bin` (the tree's interior hashes, `tile_store.py`) and `checkpoints.jsonl` (signed checkpoints, read back on demand through `CheckpointIndex`). On open it streams the files and re-checks every checkpoint: canonical body, tenant, signature, store kind, order, and root against the stored leaves; a mismatch raises `LogIntegrityError`. `write_checkpoint` runs the same checks before writing. With `fast=True` it opens without streaming: sizes and the last checkpoint (against the frontier read from `nodes.bin`) are checked, the leaves after it are read from `leaves.bin` and compared with the signed tail record, as in the full open, the log is not `vouched`, and `verify_files` (lock-free, over a `verify_job` snapshot) later recomputes everything; anything unusual falls back to the full open. A write that fails part-way is truncated back to the last good size; if that fails, the log is poisoned (`LogPoisoned`) and refuses writes until reopened. Any failed fsync (`sync()`, which `write_checkpoint` runs first and the service runs per batch), and any failure after data has reached a file, poisons the log the same way, because a later fsync can report success over pages the kernel dropped. A failed fsync of `leaves.bin` also cuts it back to `durable_size` (the leaves the last successful fsync covered) and fsyncs the cut, so a reopen cannot read leaves whose write failed back from the page cache; if the cut fails, `cut_back_failed` says why. Opening a log compares it with its record before anything is written, and sets aside what lies past the record; what the record covers was fsynced before it. A write or fsync that fails at open refuses the log. It also writes the last checkpoint line again, the same bytes in place, and fsyncs it (`checkpoints.jsonl` is opened for writing in place at every open, so an append-only file attribute on it, `chattr +a`, refuses the start): after a failed fsync the line can be readable and not on disk. An error there is an I/O error (the start is refused, a reopen is retried), since a retry writes the bytes again. The `tenant` file is written under another name and renamed, so a failed first write does not block later opens; an empty one in a directory without leaves and checkpoints is replaced. After every batch and every checkpoint line the record is signed and written (`_record`), and a log that is only created gets its `tail.sig` before any other file has an entry. `close()` closes `tail.sig`. With `held` (a reopen) the files must hold exactly what the open log had fsynced: anything beyond it is cut, any other difference raises `LogChanged` and writes `HALT`. `published` holds how many checkpoints went out on the bus: a hint, not evidence (a lost value only republishes). Crash repair runs only after verification: a torn tail is moved to a `*.torn-<ns>` file, an unterminated line that is a complete signed checkpoint is kept, and every repair is listed in `repairs`. |
| `tile_store.py` | The tile store: `DiskTree`, the tenant's Merkle tree on disk. `leaves.bin` plus `nodes.bin`, which holds every complete interior subtree hash in the order appends complete them, at an offset computed from its height and index; roots and proofs read O(log n) hashes. In memory only the right frontier (one hash per set bit of the size). `nodes.bin` is derived: never fsynced, recomputed from `leaves.bin` at every open (`TreeStream`, 1 MiB reads) and rebuilt from the first hash that does not match, into a temporary file that is moved in only after the log has verified. |
| `sealer.py` | `Sealer`: opens every tenant log under its root at construction (`open_all`). One that fails is stopped and the others open (A log that is stopped, below); it raises for what concerns the whole store, and if not one log opens. By default each open verifies everything; with `defer_verify=True` (the service) each opens fast, and `tick` skips and `checkpoint` refuses (`NotVouched`) a log until its full verify has passed; leaves recovered without a checkpoint are due at once. An entry that looks like a tenant directory but is not one (upper-case hex, or a file) stops that tenant; other entries (such as `.lock`) are listed in `skipped_entries`. `tick` runs each tenant on its own and returns a `TickResult`: the checkpoints written and each failing tenant's error, so one bad tenant does not stop the rest. `reopen` drops a tenant's log and opens it again from disk, the only way past `LogPoisoned`; it passes on what the dropped log held (`log_store.Held`), and keeps that until an open succeeds. Without an open log and outside such a reopen, a tenant's log is only created (see First message). `open_all` checks the store's marker (The signed tail). Also the checkpoint policy (every 60 s or 10,000 new leaves, only when there are new leaves, and at most 10,000 of them in one checkpoint), and signing through `KeyMap` (one deployment key, and per-tenant entries possible later because every checkpoint names its `key_id`). The clock is passed in. |
| `insecure_test_signer.py` | `InsecureTestSigner`: **test only, not a signature**. It is an HMAC-SHA256 that stands in so the store can be tested without a crypto dependency. Anyone holding its secret can forge it, and nobody else can check it. |
| `ed25519_signer.py` | `Ed25519Signer` (from a seed, a PKCS#8 PEM or a generated key); it re-exports `TrustedKeys`, which lives in `services/shared/ed25519_trust.py` since WP-4 so `fengarde-verify` uses the same code (key id to public key; refuses the published small-order key encodings, non-canonical encodings (y >= p) and a second key under an existing id; `verify` returns False, never raises, for an unknown id, a non-bytes body or signature, or a wrong signature). |
| `Dockerfile` | python:3.12-slim (digest-pinned), hash-pinned requirements, runs as uid 10001. The image has `/var/lib/fengarde/seal` (the logs) and `/run/fengarde/seal-key` (the key), both 0700. |
| `test_sealer_core.py`, `test_ed25519_signer.py` | Core tests (WP-2a). |
| `test_service_e2e.py` | WP-2b, memory bus: a `seal.leaves` message in through the shared runner, a signed `seal.checkpoints` message out. It checks the signature from the message fields and the public key alone, an inclusion proof built from `leaves.bin` on disk against the signed root, and a consistency proof between two checkpoints. Also receipts, dedupe, dead letters, chunking and metrics. |
| `test_tile_store.py` | The tile store: the same layout, roots and proofs as the in-memory reference (`shared.sealing.MerkleLog`); a restart restores size, roots, proofs and checkpoints; `nodes.bin` missing, cut, too long or changed is rebuilt at open; a refused log is left as found; checkpoints read back from the file (a line changed after open is refused); memory measured with `tracemalloc` stays flat at 4x the leaves (open, reopen, append); the service rebuilds its dedupe map from disk and republishes a lost backlog at most `PUBLISH_MAX_PER_TICK` per tick. |
| `test_deferred_verify.py` | Deferred signing and the tenant allow-list: a stored log opens without streaming; leaves sent during the background verify are acked and get receipts while nothing is signed or published; `/health` and `/metrics` split ingesting from vouching and show the progress; a changed leaf halts and writes `HALT`, and a consistent rewrite of `leaves.bin` and `nodes.bin` is refused by the fast open; a changed `nodes.bin` alone is rebuilt; the periodic re-check halts on a changed leaf or node; torn files fall back to the full open; unknown tenants are dead-lettered without a log, and a 20,000-id flood costs no memory or disk. |
| `test_seal_index.py` | The per-document index: the map on disk against a reference map, `map_from`, catch-up, tampering refused at open, by the verify and by a checkpoint; what a reopened log must hold (section 12). |
| `test_tail_record.py` | The record alone: golden bytes, the slot states (cut at every byte), which of two counts, size limits, and that no checkpoint passes as a record or the other way round. |
| `test_tail_start.py` | What a start does with every combination of record, files and marker, in the fast and the full open; tampering while stopped; the limits of one batch; the known limits, pinned; a first message; a record that cannot be written; `checkpoints.jsonl` changed while WS-10 runs; more logs than files may be open. |
| `test_tail_crash.py`, `fault_disk.py` | The product's code on a fault layer that keeps what the process sees and what is on disk apart: stopped or failed at every write, fsync, rename and directory fsync, with the page cache kept or lost; and random runs (`--every` and `--runs N` for longer ones). |
| `test_tail_command.py` | The command on a store that the code before the signed tail wrote (from the git history), stopped at every call and run again; what it lists and refuses; that the next start runs what it accepted; going back to the older code. |
| `test_copy_start.py` | A start with a second copy: every row of the design's tables in the fast and the full open, every combination of a record in the store, one in the copy and the files against a second formulation of the rules, a store changed while stopped; a refused start changes no byte in either place; known limits pinned. |
| `test_copy_run.py` | WS-10 running with a second copy: killed or failed at every call in both places, a copy that is full, read-only, unmounted, exchanged, linked into the store, slow or hanging, the real thread, a counter that starts again, and random runs against a model. The gate runs a thinned crash sweep; `.github/workflows/nightly-sealer.yml` runs all of it (`--every`) and the random runs (`--runs N --seed N`). |
| `test_damaged_log.py` | One tenant's files damaged, unreadable or replaced, at a start (with and without a second copy) and while WS-10 runs: that tenant stops, two others are sealed; repair and restart; read errors that go away; what a crash leaves; catch-up records behind one that failed. `--table` prints what happens in each case. |
| `test_copy_command.py` | `--copy set-up`, `--copy stop` and `--accept-unsigned` with a copy: lists, refusals, a crash at every call and the same command again, the options and messages of `main.py`. |
| `bench_tail.py` | Measures the record per batch, also with a second copy, and a start with waiting leaves (not in the gate). |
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
- **Ack only after fsync and record.** Per batch and tenant: append, `TenantLog.sync()` (fsync the inputs and the
  leaves, then write and fsync the signed tail record that counts them), publish the receipts, and only then
  return success, so the runner acks. A failure anywhere leaves that tenant's messages unacked. With a second copy the
  receipts, the checkpoint messages and the acks also wait until the copy has the record, or the tenant is `behind`
  (The second copy, below).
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
  from `nodes.bin`) are checked; a `nodes.bin` that is too short or a last checkpoint that does not match falls back
  to the full open, which repairs or refuses as before. The leaves after that checkpoint are read from `leaves.bin`,
  and the whole log must be what its signed tail record says (The signed tail). Leaves are then taken, fsynced, acked and
  receipted at once. A verify thread recomputes each log from `leaves.bin` without holding the lock (every node
  against `nodes.bin`, every checkpoint's signature, order and root, and the frontier in memory). Until a log
  passes, no checkpoint is signed for it and none of its stored checkpoints is published. Leaves or checkpoints
  that do not verify halt that tenant's log and write `HALT` into its directory, so it stays stopped also after a
  restart until an operator looks (A log that is stopped, below); a `nodes.bin` that alone differs is rebuilt by reopening the log in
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
  below). If the reopen finds a log that no longer verifies, that log is halted, also after a restart, until an
  operator looks, because a reopen verifies in full. A failed fsync
  whose cut-back fails too also halts the log, without a reopen, and writes a `HALT` file with the reason
  into the tenant's directory (fsynced): every later start keeps that log stopped, because the kernel
  reports a failed write once and the fsync at open would then succeed over the lost pages. A reopen that
  fails with an I/O error is logged (`reopen_errors`) and tried again after 5 s, then with the back-off above, by the
  tenant's next message or by the verify thread. A write that fails again after a reopen that worked backs off the same
  way. Until the pause ends, what failed (leaves, catch-up records or checkpoints) is not tried, and no message opens the
  log. The back-off ends only when the write that failed works again, not with a reopen or a verify that passes. If the
  same write fails again within 10 minutes after that, the next pause is twice the last one, but at most 5 minutes. The three
  kinds of write share one pause; when they fail in turn, and none twice in a row, it is at most 5 minutes as well.
  **The longest wait after the disk is well again:** the pause that is running, so at most one hour for a write that
  kept failing, even if others worked, and at most 5 minutes if writes failed only now and then and the last try did not fail too. Add up to 30 seconds
  until the messages come again, and the time of one full read of the log. What waits longer than
  `BUS_REFUSED_MAX_WAIT_HOURS` allows is a dead letter by then and has to be put back (What waits, below). A restart of
  WS-10 ends the pause at once.
  Until it succeeds the log is not open: `vouching` is
  false, the tenant counts in `tenants_unvouched` and in `tenants_awaiting_reopen`, and `leaves_total` and
  `leaves_pending_checkpoint` leave its leaves out.
- **First message.** Every log under the store is opened at a start, or stopped. While the service runs, a message for a
  tenant with neither may therefore only create one. If the tenant's directory already holds an entry (anything beyond the
  header in `inputs.log`, `leaves.bin`, `catchup.log` or `checkpoints.jsonl`), or a `tail.sig` that says more than an
  empty log or cannot be read as a record, nothing is opened: `HALT` is written there, and the tenant is stopped.
  A creation that failed halfway, without any entry, is retried by the next message. A reopen, and its retry, is not a first message.
- **What the cut-back cannot do.** It only removes leaves past the last successful fsync. Damage to leaves
  that were already fsynced (a torn durable block) is not repaired: if a checkpoint covers them, the reopen
  fails verification and the log is halted (fail closed). Leaves after the last checkpoint are checked against the tree
  the running sealer held, and by a start against the signed tail record. After a failed write or fsync of the record
  itself nothing is cut at once: the reopen first writes a record of what the sealer held, then cuts.
- **Fail closed, never dead-letter a valid leaf.** The shared runner normally dead-letters a message after 5
  failed deliveries, and its generic wrapper does not replay (only the sealer's own entries do, above). So
  `main.py` passes `MAX_REDELIVERIES`
  (unbounded): while a tenant's disk fails, its messages stay unacked and are redelivered until the log works
  again. Invalid messages reach `seal.leaves.deadletter`, and so do those that waited too long for a stopped log
  (next section).

## A log that is stopped

A damaged log stops the sealing of **its own tenant only**. Nothing is appended, signed, published or begun for that
tenant: no repair by itself, no new empty log, no opening "as far as it is good". The checks are the same as before; only
the others no longer wait for it.

**How it shows.** An error line `THIS TENANT IS NOT SEALED`, at once and again every hour, with the tenant, the directory,
the reason and what to do. `/health` stays 200 (a restart by an orchestrator would help nobody) and has `tenants_halted`,
`tenants_unreadable` and `vouching: false`; `/metrics` has the same two numbers. **Alert on either being above 0.** The
tenant's name is only in the log, since `/health` needs no sign-in.

| Found in one tenant's directory | Before | Now |
|---|---|---|
| Damage that a start sees: an entry, a line or the record changed, cut or missing, `HALT`, the `tenant` file missing or wrong, the directory a file or in upper case | No start for anybody (exit 2) | **Halted:** that tenant |
| Damage under a checkpoint, found by the full verify after the start, the daily one, a checkpoint or a reopen | The service stopped for everybody (exit 3) | **Halted:** that tenant, `HALT` written |
| A directory, a link or a device in place of a file | No start for anybody | **Halted:** that tenant. A log's files must be plain files |
| No permission, an input/output error, at a start | No start for anybody (exit 2) | **Not readable:** that tenant waits, the verify thread tries again after 5 s and up to an hour, and opens it with all checks of a start. No restart needed. If its directory is empty by then and there is no second copy, nothing shows that a log is missing: a warning says so, and the next message begins a new log |
| The same while WS-10 runs | Some of them stopped the service, some only this tenant's messages | This tenant's messages wait; nothing is signed for it until its files can be read, and after an error in a verify not before a full one has passed |
| Too many open files, at a start | No start (exit 2) | The same: it concerns every log |
| `nodes.bin` or `published` damaged | Rebuilt | The same: they are derived |

**Still a matter of the whole store,** so WS-10 does not start (exit 2): the second copy is not available; a log is bad while the store's
marker is missing or says `accepting`; a signer that does not sign or a key check that fails; too many open files; and a store
in which not one log opens, because then the mount, a backup or the keys are the likely cause. While it runs it stops
(exit 3) when the last log is halted, when the signer fails and when the verify thread ends.

**What a crash leaves, and what is damage.** The content decides, not the name:

| File | A remnant, if | Then | Otherwise |
|---|---|---|---|
| The end of `leaves.bin`, `inputs.log`, `catchup.log`, `checkpoints.jsonl` | It lies past the signed tail record and is no more than one batch and one line | Moved to `*.torn-<ns>`, as before | Halted |
| `.tail.sig.new` | Empty, cut short in its first record, or a record of this log that says no more than the log holds | Removed | A valid record that says **more** than the log is evidence of lost entries: halted, the file stays. A file of full length without a readable record, or one with a changed record, stays and is logged; the log opens |
| `.tenant.new`, `.inputs.log.new` | The beginning of what WS-10 writes there | Removed | Left alone, logged as `a file in a log's directory is not from WS-10` |
| `.nodes.bin.rebuild`, `.published.tmp` | Whole hashes of this tree or the beginning of them; a number | Removed | Left alone and logged |

They are removed only after the log has opened with every check, never from a log that is stopped and never by a dry run.

**What waits.** The tenant's `seal.leaves` and `seal.catchup` messages are not acknowledged. They wait beside those of the
others, without counting as failed deliveries, and are sealed when the log is open again. After half to all of
`BUS_REFUSED_MAX_WAIT_HOURS` the runner gives them up to `seal.leaves.deadletter` (`seal.catchup.deadletter`) if
more messages of others get through than wait, so that one halted log does not hold up the trimming of the stream for everybody. Nothing is lost by that: after the repair put them back with
`python tools/dlq_peek.py --requeue seal.leaves.deadletter`. If Redis has passwords, the command needs the operator's address in
`REDIS_URL` ([Redis users](../../docs/guides/redis-users.md), Commands for the operator). The dead letters have no limit of their own: they stay in Redis
until you put them back. If Redis is full, a message cannot become a dead letter: it stays where it is and is tried again,
and nothing is lost, but the others wait as well until Redis has room. The documents are sealed then, later than they
would have been. Until then their evidence blocks read `unsealed`.

**What to do.** The reason names the file, the checkpoint, the node or the map record.
1. Copy the directory before you change anything. It is evidence.
2. Find out who or what changed it, or whether the disk is failing.
3. Put the original files back (from a snapshot, or the file that was moved). Then remove `HALT`, if there is one.
   **Removing `HALT` alone repairs nothing:** the next start checks the log again and halts it again.
4. `docker compose restart ws10-sealer`. The log must show `log verified in full; signing checkpoints` for the tenant, and
   `/health` `tenants_halted: 0`. What waited is sealed; put dead letters back as above.
5. If the originals are lost: `--accept-unsigned --tenant ID` (The signed tail, below), or move the directory out of the store
   and keep it. The command needs a stopped WS-10. For one tenant it no longer refuses because **another** one is halted.

**What wrote `HALT`:** a failed cut-back, a background or periodic verify that failed, a checkpoint refused over
a changed leaf, input line or map record (`checkpoint refused: ...`), a reopen that found leaves or
inputs changed or gone (`... no longer what the open log had fsynced`), or a first message that found a
log already there (`... a first message may only create a log`). The file holds the reason.

After `tail.sig is no longer the file the open log writes`, something replaced or removed that file while WS-10 ran:
find out what, put the original back if you have it, and remove `HALT`; if it is lost, see `--tenant` (The signed
tail). After a first message that found a log, find out who
put the files there; move the directory aside if they do not belong there. If they do, remove `HALT`: the next
start opens them like every other log. After a failed cut-back, check the disk, then delete `HALT`: the next start sets
aside what lies past the signed tail record, and refuses the log if it holds less. If the error says
writing `HALT` failed too, nothing on disk stops a restart: stop the service (`docker compose stop
ws10-sealer`) and do the same check before starting it again.

**Capacity.** What the service keeps in memory on purpose no longer grows with the log (the tile store, `tile_store.py`). What one
checkpoint needs grows with the leaves it covers, at most 10,000 (below).
- **Before pull request 432 (2026-12-29)** each checkpoint left its map records in reference cycles, and only a full pass of Python's
  garbage collector freed them: 46 to 268-346 MB in 12 minutes at 500 events/s on the live stack, 46 to 96 MB at 100, and a test at about
  100 events/s under a 256 MiB limit was killed (`benchmark/loadtest.md` section 11h). Without Docker, after 1 million leaves in 100 checkpoints the process held 412 MB of its own before the fix and
  78 MB with it (section 11l). In the live runs of 2026-12-31 the process
  grew from 46 to 74 MB in 12 minutes at 100 events/s and from 46 to 102 MB at 500 (section 11n, one run each, none longer).
- **Per tenant in memory:** the tree's frontier (at most 64 hashes), the last checkpoint and one file offset per
  256 checkpoints (the one part that still grows: about 100 KB a year at one checkpoint a minute). The dedupe map takes about 200 bytes per remembered leaf, up to `SEAL_DEDUPE_WINDOW`: about
  19 MiB per active tenant at the default.
- **Proof:** `test_tile_store.py` measures it with `tracemalloc`. An open log holds the same few KiB at 40,000
  and 160,000 leaves; for bare hashes, reopening peaks at the 1 MiB
  read buffer either way. The records of a finished checkpoint are freed at once, not at the next full pass of Python's
  garbage collector, and the full check at a start needs the memory of its largest checkpoint, not of all of them.
- **One checkpoint covers at most 10,000 new leaves** and applies at most 10,000 catch-up lines
  (`seal_index.MAX_CHECKPOINT_LEAVES`, not a setting), because the memory to sign it, and to check it again at a start, grows with
  both. 1 million leaves that waited together needed 84 MB of the process's own memory to sign and 68 MB for the check at a start
  (two leaves per document, without Docker, one run, 2026-12-29). Without the limit it took about 0.8 KB and 1.3 KB per leaf when each
  leaf is a new document, about half with two leaves per document (1 million new documents: 795 and 1,332 MB, loadtest section 11l).
  Live in the homelab profile (256 MiB, 2026-12-30, one run) while 200 new leaves a second came in: 1 million waiting leaves were
  taken and signed in 289 s; after a restart with another million waiting, the full check and signing took 863 s. No restart
  by the memory limit, at most 121 MB of its own memory. A catch-up of 2 million lines took 267 s at the same input (without
  Docker, one run, test signer). Raw files: `benchmark/raw/sealer-checkpoint-limit-2026-12-30`.
  - **A backlog is signed in steps.** After a step that leaves enough for the next one, the timer waits only as long as the step
    took, not `SEAL_TICK_S`, so new leaves get as much time as signing. A full step is due at once, in new leaves or in catch-up
    lines, also while new leaves keep coming in. Every tenant gets at most one step per tick, so nobody waits for
    another's whole backlog, only for one step of each tenant that has one.
  - **After a restart** nothing is signed until the full check has passed, as before. Then the same steps follow: the open finds
    them again from `inputs.log`, and nothing about them is stored.
  - **The format is the same.** Up to 10,000 waiting leaves the files are byte for byte those of `main` at `8cf63c17`, which has no
    limit (three workloads). Tried in turns on one log: this version, `8cf63c17` and `08b57081` each opened what the others had written,
    checked it in full and went on. No other version was tried; for older ones see Upgrading, above. The root of a step is not taken from `nodes.bin`: it is computed from the last signed root
    and leaves that were checked against the tree in memory.
  - **Not covered: a log that already holds one very large checkpoint.** It stays valid, and every full check of it needs about
    1.3 KB of memory per leaf of that checkpoint, or half with two leaves per document.
- **Disk:** 64 bytes per leaf in `leaves.bin` and `nodes.bin`, plus about 600 bytes per checkpoint, 8,192 bytes per log for `tail.sig`, plus the
  per-document index (`inputs.log`, `map.bin`, below), which is most of it: 544 bytes per leaf in all at 100,000
  leaves with two leaves per document and 1,200 per checkpoint, 894 with every leaf a new document and 1,000 per
  checkpoint (`test_tile_store.py --bench-docs`). One more fsync per batch and
  per checkpoint (measured below, The signed tail). Nothing is pruned, as ADR-013 keeps the log.
- **Open files:** one per tenant log, because `tail.sig` stays open, two with a second copy, and a few more for a moment. The limit is `nofile`.
  Compose sets it to 16,384, enough for the 10,000 tenants that an allow-list may name; without Compose set it yourself
  (`ulimit -n`; not looked up on Windows). **With a second copy that is enough for 8,160 tenants. If you have more, set
  `SEAL_NOFILE`** where your other variables are, to at least two per tenant plus 64 (20,064 for 10,000). The host's own hard
  limit has to allow it: a container that asks for more does not start (`error setting rlimit type 7: operation not permitted`).
  On a host whose hard limit is below 16,384, set `SEAL_NOFILE` to that limit. WS-10 keeps 64 files free for the rest. With more
  logs than that allows, a start is refused (exit 2, `too many open files`, with the numbers). While it runs, the first message
  of one tenant too many is not acked and comes again; the other tenants go on. But `seal.leaves` cannot be trimmed past that message,
  so Redis grows until you raise the limit or remove a tenant.
- **After a large backlog the full check needs more memory:** up to 3.2 GiB were seen for a log of 3.2 million leaves that was
  mostly worked off in 11 minutes (2026-12-25). That was measured before finished checkpoints' data was freed at once; with that
  change a check of 3 million leaves in 218 checkpoints took 46 to 346 MB of its own memory, depending on the largest checkpoint, instead of
  616 to 2,625 (2026-12-30, loadtest section 11l). A log that holds a very large checkpoint from an older version
  still needs the memory; give the container 4 GiB in that case: `docs/guides/homelab.md`, Redis memory cap.
- **Start time:** the service takes leaves right after the fast open (sizes, the frontier and the last
  checkpoint: O(log n) reads plus one pass over `checkpoints.jsonl` and one over the leaves and inputs that wait
  for a checkpoint, see Deferred signing above): 30 to 60 ms
  at 100,000 document leaves (Windows laptop, before the signed tail record was built; about 1 ms with it on a shared Linux cloud machine, `docs/guides/sizing.md`). Below about 167 leaves/s the 60 s policy cuts more checkpoints than one per 10,000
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
  20,000 leaves and 21 to 33 MiB at 40,000 (bare hashes: 1 MiB). That was measured while the records of
  earlier checkpoints stayed until Python's garbage collector ran; they are freed at once now, not measured again this way.
- **The periodic re-check** takes as long again, plus its pauses, while signing goes on. One thread verifies one
  log at a time, and a log is due `SEAL_REVERIFY_S` after its last full verify **finished**, so a run longer than
  that neither overlaps nor queues nor is skipped: the re-checks just come less often, and every other log's waits
  for it (as does the retry of a log with an I/O error). At 10 events/s a run passes one day at about 360 million
  leaves, about seven months of history, or earlier **[estimate]**. How much the verify slows ingest meanwhile
  is not measured.
- **Reopening a poisoned log** (a failed write or fsync, above), and the reopen that rebuilds a `nodes.bin`
  found wrong at start, re-read and re-verify that tenant's whole log in full, while holding the service lock: every tenant's leaves wait for that time. A disk that keeps
  failing repeats it on each try, so the tries back off (5 s, doubling, at most one hour). Measured on a cloud machine (2026-12-29, real Redis, 150 s,
  485 leaves/s for another tenant, every fsync of one log's `inputs.log` failing, 100,000 leaves in it): the other tenant got
  485/s, and 49/s before; the log was read 9 times, and 169 times before. With 1 in 20 of these fsyncs failing and 1 million leaves in the log
  (180 s): 484/s, and 137/s when each success ended the back-off; read 6 and 15 times.
- **Checkpoints read back after open** (publishing, proofs) are re-parsed, re-checked for signature and tenant,
  and their sizes must not go back (as at open); they are not re-checked against the leaves. Only a writer on the host can
  change them after open (Storage guarantee, below).
- **The dedupe map** is filled from `leaves.bin` after the log has verified, without verifying again; a leaf
  changed in between can only make a delivery look new (a second leaf) or a duplicate of a leaf the host
  writer changed. A leaf after the last checkpoint that changes while the sealer runs is refused by the next
  checkpoint or reopen; one that changed while it was stopped is refused by the start (The signed tail).
- **Watching it:** `/metrics` reports `leaves_total` (all tenants), `vouching` and the verify progress.
- **Tenants:** only allowed tenants get a log (above), so memory and disk grow with the allow-list, not with
  what arrives on the bus. At the default dedupe window, the dedupe maps of about 10 active tenants fill the
  homelab profile's 256 MiB limit; under load one tenant can (Capacity, process memory).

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
- ws3 needs **verify** only, with public keys from `WS3_SEAL_TRUSTED_KEYS`: it checks a checkpoint before it calls
  a block `sealed` (roadmap C4), and holds no signing key. It reads the tiles read-only
  (`services/shared/seal_tiles.py`) to compute inclusion proofs and to pick a checkpoint whose root they reproduce.

## Storage guarantee

The store kind is `local`, every checkpoint signs `"store": "local"`, and a checkpoint naming any other store
is refused at load and at write. The owner's warning applies word for
word (`shared.sealing.LOCAL_STORE_WARNING`): **"local, not write-once: detects changes made through OpenSearch,
not by the host admin"**. The tests pin the concrete limit: a host admin who puts back an earlier state of the
directory together with its `tail.sig` leaves a log that opens cleanly. A second copy on another drive (The second copy, below; off by
default) refuses that for whoever cannot write to both places; a host admin can. The planned copy in an object-lock bucket (WP-6)
and the TSA/Rekor opt-ins (WP-7) are to show that from outside; the warning stays also with them (ADR-013 Amendment 4,
answer 5). The service logs this warning at startup and reports it in `/metrics`.

In compose the logs live on the named volume `seal-log` (`SEAL_STORE_DIR=/var/lib/fengarde/seal`), separate from
the key's volume. A named volume is exactly as safe as the host: the warning above applies to it word for word.

New files and directories are fsynced into their parent directory on POSIX. Windows is for development only:
a directory cannot be fsynced there, so the durability of a new file (`HALT` included) is not guaranteed.
One writer per store root: `StoreLock` refuses a second.

## The signed tail (ADR-013 Amendment 3)

A checkpoint signs the log about every 60 s or 10,000 leaves. What waits in between is covered by a small signed record
that WS-10 writes after every batch and every checkpoint, before the receipts and the ack.

- **The record** (`shared/tail_record.py`) signs, under the tag `fengarde.seal.tail.v1` and with the deployment key: the tenant,
  the store kind, the key id, a counter, the number of leaves and their root, where `inputs.log` and `catchup.log` end,
  the highest gap, the number of checkpoint lines and the hash of the last one. It cannot pass as a checkpoint, nor a
  checkpoint as a record. It is not evidence and is never published; packages and `fengarde-verify` do not know it.
- **`tail.sig`** in the tenant's directory has 8,192 bytes, two slots of 4,096. A new record overwrites the older one in
  place, so a crash while it is written leaves the other. A signature is checked before it is written; one that does not
  verify stops the service (exit 3, for every tenant: the signer is at fault) without `HALT`, and nothing is acked.
- **The marker:** a file named `00000000000000000000000000000000` in the store's root says `fengarde.seal.tail.v1 ready`,
  or `accepting` while the command runs. An older WS-10 refuses a file with such a name before it opens anything. Every
  checkpoint line also has `tail: 1` in its unsigned `local` object, which an older WS-10 refuses too. Both guard
  against mistakes, not against an attacker. **A backup must include the marker.** Copy a snapshot, or stop WS-10
  first: a copy made while it runs can mix moments, and a start then refuses it or sets its last entries aside.

**What a start does** (a refused log is not changed; its tenant is stopped and the others open: A log that is stopped, above):

| It finds | It does |
|---|---|
| Exactly what the record says | Opens |
| The same, and at most one batch (500 leaves, 1,000 catch-up lines) and one checkpoint line more | No crash leaves more. Those leaves and lines are not covered by the record: they are moved to `*.torn-<ns>`, logged, and counted in the metric `tail_cut_leaves` (leaves set aside since WS-10 started, at that start or a reopen). After a crash they were not acknowledged, and their messages come again; after an older `tail.sig` was put back they may have been (below). A whole checkpoint line is kept and counted, a torn one set aside |
| More than that; fewer entries; an entry, a gap or the last counted checkpoint line changed; a record older than the newest checkpoint | Refuses |
| No whole record, two with the same counter, a record of another tenant or store, or of a key that is not configured | Refuses. After a key rotation the retired key must be in `SEAL_TRUSTED_KEYS_FILE` |
| A checkpoint line without `tail: 1` after the last counted one | Refuses: an older WS-10 wrote it |
| No entry in any file | A new log, or one whose creation did not finish: creates it |
| An I/O error | Not a verdict: nothing is changed, that log is tried again while the others are sealed |

A fast open does not read the entries and the lines below the last checkpoint: a change there is found by the full
verify that follows, before anything is signed as a checkpoint (`HALT`, that tenant is stopped). That includes a checkpoint line
replaced by a copy of another one: two lines in a row that sign the same are refused, since WS-10 never writes them, and
any other copy goes backwards. Without the marker a store opens only if it is new, or if every log holds exactly what
its record says (the marker is then written again).

**The command.** `main.py --accept-unsigned` is for the upgrade (top of this file). It refuses a store that already had
records (a marker `ready`, a `tail.sig`, or a line with `tail: 1`), and one with a `HALT` or a log it cannot read.
`main.py --accept-unsigned --tenant ID` accepts **one** log that a start refuses because of its record, or that has lost
it. It is for an incident whose original files are gone, or after an older WS-10 was started by force. It first prints
why a start refuses the log. With `--yes` the log is taken as it stands on disk, as far as leaves, inputs and
checkpoints fit together, and the old record is kept as `tail.sig.refused-<ns>`. Compare the log with the receipts WS-3
stored before you use it: they name each leaf's document and hash. Both forms need the signing key and a stopped
service, and exit with 0, or 2 when they refuse.

Both forms make the checks of a fast open, so the next start opens what `--yes` accepted. They do not read what lies
below the last checkpoint: the full verify after that start does, before anything is signed as a checkpoint (`HALT`,
and that tenant is stopped, if it was changed).

**When the command refuses a log,** this run changed nothing, in no log of the store. The reason names the tenant, and the
file or the checkpoint. The tenant's directory is the one whose `tenant` file holds the id. Keep WS-10 stopped.

**If the reason is `signature does not verify (key id ...)`, check the trusted keys first,** and leave the log where it is.
Without a retired key in `SEAL_TRUSTED_KEYS_FILE` an intact log is refused too. The key id is the one that `keygen.py`
and the log line `sealer started` printed while that key was in use. Add its public key to the file and run the command
again. If that key is configured and the reason stays (the checkpoint line was changed), or if the key id was never yours,
go on as below.

For any other reason (`The files of this log do not fit together`; for example `inputs.log stops after 7 leaves, but
checkpoint 3 covers 8`, or `checkpoint 3 repeats the one before it`) there are two ways on:

- Put the original files of this log back, from a copy of the store, and run the command again.
- If they are lost, move the log's directory out of the store and keep it: it is the evidence. In an upgrade run the
  command again for the other logs; after `--tenant` just start WS-10. The tenant gets a new, empty log with its next
  document. Packages exported after that cannot prove what only the old log sealed: WS-3 reports those documents as
  `unsealed`, also one that was altered after it was sealed, which read `mismatch` before.

**What it does not stop** (ADR-013 Amendment 3, Part 5):

- An earlier state of the directory, put back together with its `tail.sig`: it opens, and nothing on this disk says that
  entries are gone. The receipts in OpenSearch do. With a second copy (below) the start is refused.
- The last batch, or the last checkpoint line: `tail.sig` also holds the record before it. A start then sets the batch
  aside and logs it, as after a crash.
- A store made to look as if it had never been upgraded, once somebody runs the command on it; and a tenant directory
  that is gone completely, which looks like a new tenant. With a second copy both are refused.
- A host admin with the key, and changes from before the first record of an upgraded store.

**Cost** (`bench_tail.py`, 2026-12-23, one Windows laptop: i5-8365U, NVMe SSD, NTFS, Python 3.13, `cryptography` 49;
other work ran at the same time; Linux below): the record took 3.2 ms in the median and 12.0 ms at worst
over 1,000 batches of 100 leaves, whose append and fsyncs took 10.7 ms without it; 3.1 to 3.5 ms in the median for
batches of 1, 13 and 500. The start of a log of a million leaves with 10,000 waiting took 0.43 s, and 0.44 s with half
a batch behind the record.

**On Linux, measured on a shared cloud machine** (`bench_tail.py`, 2026-12-24, 4 virtual CPUs of an Intel Xeon at
2.10 GHz, ext4 without a journal and mounted `nobarrier`, Python 3.13, `cryptography` 51; ten runs for the batches, five for the start): the record took 0.3
to 0.5 ms in the median and 10.4 ms at worst for batches of 100 leaves, whose append and fsyncs took 1.4 to 1.8 ms
without it; 0.2 to 0.6 ms in the median for batches of 1, 13 and 500. The start of a log of a million leaves with 10,000
waiting took 0.08 to 0.10 s, and 0.08 to 0.11 s with half a batch behind the record. **Do not size a server with these:**
a 4 KiB write with `fsync` there took 0.03 to 0.06 ms, because that machine never asks the disk to empty its write cache. About 0.2 ms of the
record is computing; one real `fsync` of your disk comes on top **[estimate]**. The table, the machine and what is not
proven: ADR-013, "Cost on Linux, measured later on a shared cloud machine".

## The second copy (ADR-013 Amendment 4, Part A)

**Off by default.** With `SEAL_COPY_DIR` WS-10 writes every newest tail record a second time, byte for byte, into a
directory on another drive, before the receipts and the ack. A start then compares each log with both places: the
record that says more counts, and the other one must be an earlier state of the same log. So an earlier state of the
store that is put back together with its records (a restored backup, for example) no longer opens. **It does not stop a
host admin,** who can change both places.

**If WS-10 refuses to start because of the copy, act at once: the whole pipeline depends on it.** Nothing is lost at
first, because what is not acknowledged stays on the bus. But Redis grows for as long as sealing stands still, by about 2.4
small leaf messages and 0.7 KB for each short event (measured, 2026-12-25); the events' own streams are still trimmed. At a memory
limit (homelab: 768 MB, `noeviction`) Redis then refuses writes, and **the whole pipeline stops**: new events wait in the
collector's spool if there is one, get a 503, or are dropped (`docs/guides/homelab.md`, Redis memory cap). The base compose
file sets no limit; there Redis grows until the host runs out of memory. Calculated from the 0.7 KB: 768 MB last about 13 hours at
24 events per second, if nothing else used them.

**If Redis is at its limit,** the sealer gets going again by itself once the copy is back: the intake stops at 92 % of the limit, so there is
room for its receipts (run live once with the sealer stopped, 2027-01-01, `docs/reports/redis-full-recovery-2026-12-25-cloud.md`).
**If Redis was filled by an older version, mounting the copy is not enough:** the sealer starts, but cannot write its receipts
(`"waiting_for": "Redis: OutOfMemoryError"` in its log), and stands still. Raise the limit for a while (homelab; stay below the
container's 1 GiB), and give the sealer 4 GiB of memory before it starts: `docs/guides/homelab.md`, Redis memory cap, has the steps.

```sh
docker compose <your -f files> exec redis sh -c 'redis-cli --user admin -a "$REDIS_PASSWORD" CONFIG SET maxmemory 900mb'
docker compose <your -f files> exec redis sh -c 'redis-cli --user admin -a "$REDIS_PASSWORD" XINFO GROUPS seal.leaves'     # done at lag 0, pending 0
docker compose <your -f files> exec redis sh -c 'redis-cli --user admin -a "$REDIS_PASSWORD" INFO memory' | grep used_memory_human
```

**A higher limit alone works in steps.** Finished messages make room only when WS-3 trims the streams, every 5 minutes
(`STREAM_REAP_INTERVAL_S`). In between, new events and receipts can use up the new room, and then nothing moves until the next trim.
Set the old limit (`768mb`) again only when `used_memory_human` is well below it. Stopping the senders is no
substitute: if nothing is left to trim, the sealer does not get going again (not run; this follows from how the clean-up works).

The message after `refusing to start:` (exit 2) begins with one of these, and says at its end what helps:

| It begins with | It means | Do |
|---|---|---|
| `copy not available` | The copy is not mounted, not set up, cannot be read (wrong owner), holds a link or a file in place of a tenant's directory, or gave no answer for 30 s; or the store has a copy and the setting is gone. **Nothing was compared: this says nothing about the logs** | Do what the end of the message says: mount the copy, put the setting back, or give uid 10001 the directory and everything in it. A link or a file that WS-10 did not write: find out who put it there, and put the tenant's own directory back. **Do not only remove it:** a tenant that is missing in the copy is not compared. Then start again. Only if the copy is lost for good: "The copy is lost", below |
| `the log does not hold what its copy says` | A verdict on **every** log of the store (a single one is stopped alone, with the same text as its reason), with the tenants, how many leaves are missing, and SIZE and ROOT of the copy's record. Neither the store nor the copy was changed | If a backup of the store was restored: "Restore a backup", below. **If it says `tail.sig in the copy … is refused`, look at the copy, not at the store:** a link, a FIFO or a directory in place of that file gives this message too. Otherwise find out first who or what changed the store |

### What is written, and when

- `<SEAL_COPY_DIR>/<tenant directory>/tail.sig`: the bytes of the store's record, in the same two-slot format. No second
  signature. `copy.mark` in the copy and in the store, one fixed line: in the copy it tells the copy from a directory that is not
  mounted, in the store it says that there is a copy. The marks are not signed; they guard against mistakes, the records against
  changes.
- The store's record is written first, then the copy's, in a thread of its own. Receipts, acks and checkpoint messages wait for
  the copy, without the service lock. WS-3 reads checkpoint lines directly from the store, so a package can name a checkpoint a
  moment before the copy counts it.
- **A copy that is slow, full, read-only or gone does not stop the sealing** (owner decision). A batch waits at most 2 s for the
  copy, all its tenants together. A tenant whose record is not there by then, or whose write fails, is `behind`: its receipts and
  acks go on without waiting. While a call to the copy hangs, no tenant waits. Tenants behind are tried again, after an error
  every 5 s, and are `ok` when the copy has their newest record. What is acknowledged while a tenant is `behind` has no second
  copy until then.
- **A slow copy slows the sealing,** by up to those 2 s per batch, and as long as it keeps within them `/health` says `ok`. Measured
  with an artificial delay for each write to the copy and batches of 100 leaves (Windows laptop, 2026-12-24): one tenant and 0.3 s
  gave about 300 leaves/s with `ok`; ten tenants and 0.3 s gave 46 leaves/s with `behind`, against 456 without the delay.
- A file of the copy that is opened again while WS-10 runs needs `copy.mark`, and must hold an earlier state of the open log,
  in a directory of its own (no link). Otherwise it is left alone, only that tenant stays `behind`, the log says so, and the next start stops that tenant. (If only the
  older of the file's two records is foreign, and its signature is good, the next start opens: there the newest one decides.)
- **Watch it:** `/health` stays 200 and has `copy: off | ok | behind` and `copy_behind_tenants`. `/metrics` has
  `copy_behind_tenants`, `copy_behind_s` (the longest), `copy_errors`, `copy_repairs` and `copy_same_device`. An error is logged when
  the first tenant falls behind and every hour, also while a call to the copy hangs, and one line when all are up to date.
- **`ok` means that the last write worked, not that the copy is there now.** Without new entries or checkpoints nothing is
  written, and nothing looks at the copy: if it vanishes while the sealer is idle, `/health` says `ok` until the next record.
- **Stop the sealer before you unplug the drive** (`docker compose stop ws10-sealer`, then `umount`). A container keeps the
  mounts of the moment it started: while it runs, `umount` on the host succeeds, but the sealer goes on writing to that drive,
  and `/health` goes on saying `ok`.
- **After the drive itself was lost** (pulled out, failed, back as a new device) **mount it and restart the container**
  (`docker compose restart ws10-sealer`): a running one does not see the new mount and stays `behind`. After a plain `umount`
  and `mount` of the same drive, or a call that hung for a while, it goes on by itself (seen on Linux with a loop device in place
  of the drive, 2026-12-25). A sealer that runs without a container goes on by itself.
- **After a reboot, or a restart of Docker, without the drive** the container is `Exited (127)`, and Docker does not try it
  again, also when the drive is back: mount it and run `docker compose up -d`. (If the directory is there but empty, the sealer
  refuses in a loop instead, and goes on by itself once the drive is mounted.)
- A copy that WS-10 may read but not write (wrong owner) does not stop a start; it stays `behind`, with `PermissionError` in the
  log.

### What a start does

It reads all of the copy first (8 KB per tenant; while it waits, a log line every 5 s says so), then the store's marker, then compares every log, and only then changes
anything. A log that the copy speaks against is stopped, its files and the copy's stay as they were, and the others open.
"Refused" in the table means that. If the store's marker is missing, or no log is left, the start is refused as a whole.

| It finds | It does |
|---|---|
| The same record in both places, or the copy's is an earlier state of the log | Opens. The log says by how many leaves the copy was behind. A crash between the two writes leaves this |
| A record in the store only | Opens, logged: the tenant was new while the copy failed, or the copy's file is damaged |
| No whole record in the store, or an earlier one | Opens with the copy's record, if the files hold **exactly** what it says; it is put back into the store. Otherwise refused |
| A tenant that is only in the copy | Refused: its log is missing. (Only the record of an empty log makes a new one) |
| Each record says more than the other in some number; a record that is no earlier state; a record in either place that fails a check | Refused. For an unknown key in the copy the message names two causes: the copy of another store is mounted, or a retired key is missing from `SEAL_TRUSTED_KEYS_FILE` |

"Earlier state" is shown with a consistency proof from `nodes.bin` against the two signed roots. If the proof does not hold, the log
is opened in full and the root computed from the leaves; only that is a verdict. After each log the copy gets the record that
counts. If that write fails, the tenant is `behind` and the start goes on.

### The operator's steps

Every command needs the signing key and a **stopped** WS-10, lists first, and changes something only with `--yes`. If it is interrupted,
run it again. `docker compose` stands for your usual command with **all** your `-f` files, the overlay last.

**Turn it on**
1. Make a directory on **another drive** or machine, owned by uid 10001, mode 0700: `install -d -o 10001 -g 10001 -m 0700 <dir>`.
2. Set `SEAL_COPY_HOST_DIR=<dir>` (an absolute path) where your other variables are, and add
   `-f infra/docker-compose.seal-copy.yml` to **every** compose command from now on (`make up-hardened SEAL_COPY=1`; the same for
   `down-hardened` and `rotate-hardened`). It mounts the directory into `ws10-sealer` only. With more than 8,160 tenants set
   `SEAL_NOFILE` too (Capacity, above). Compose stops if the variable is empty, and is told not to create a directory that is
   missing. **So if that directory is missing because its drive is not mounted, `docker compose up` fails, and from a stopped
   stack no other service starts either:** they stay `Created`. In the hardened profile they are not even created, because the
   volume guard mounts it too. Mount the drive, then run the command again.
3. `docker compose build ws10-sealer`, then `docker compose stop ws10-sealer`. **An older image does not know
   `--copy`:** one with the signed tail stops with a usage error; one from before it ignores the option and starts as the service
   (`sealer started` in the log). Stop that with Ctrl-C and get the new image.
4. `docker compose run --rm ws10-sealer python main.py --copy set-up`, read the list, and answer its questions: is it another drive, who can
   write there, does one backup job restore both, did this store have a copy before?
5. The same with `--yes`, then `docker compose up -d ws10-sealer` (not `start`, which takes the old container without the copy).
   `/health` says `copy: ok`.
   If a command here ran as root (with `--user 0`, for example), the files it made belong to root, and WS-10 cannot open them.
   Then run `chown -R 10001:10001` on the store and on the copy before the start.

**Upgrade a store from before the signed tail:** first `--accept-unsigned` (top of this file), then step 4. `set-up` refuses a store without
records and names that command. **A new store** needs `--copy set-up --yes` before its first start too; WS-10 never sets a copy
up by itself.

**Restore a backup of the store.** Leave the copy alone: **never put it into the backup job that saves the store**, because both restored
together are one earlier state, and nothing shows it. The start refuses and names, per tenant, how many leaves are missing (if only some logs are behind the copy, those are stopped and the log says it for each). That is right.
List what is lost from the receipts in OpenSearch, with SIZE and ROOT from the message, in WS-3's container:
`python seal_lost.py --tenant ID --upto SIZE ROOT` (`services/ws3-indexer/INTERFACE.md`, "The list of lost entries"). Keep the
list, then accept each tenant:
`docker compose run --rm ws10-sealer python main.py --accept-unsigned --tenant ID` prints why a start refuses the log and the number N that
`--copy-size` needs: the size in the copy's record, 0 if there is no record or one that fails a check. With `--yes --copy-size N` the log gets
a record of what its files hold now, and then the copy's file is kept as `tail.sig.refused-<ns>`. The log goes on from there and gives
the lost numbers a second time; WS-3 keeps both receipts. **The lost entries are not sealed again:** in an evidence package
their documents read `unsealed` from then on, and one that was stored in more than one version can read "changed after sealing",
so that its export answers 409. Your list of lost entries explains both. With an unknown key in the copy no N is accepted:
correct the mount or `SEAL_TRUSTED_KEYS_FILE`.

**A log that `--accept-unsigned` itself refuses** (The signed tail, above): after its directory was moved out of the store, the copy still
says what is missing. Run the command with `--tenant` and `--copy-size` for it; without files in the store it only sets the copy's file aside.

**Move the copy:** stop WS-10, copy the whole directory, change `SEAL_COPY_HOST_DIR`, `docker compose up -d ws10-sealer`.

**The copy is lost for good:** make a new directory, change the variable, and give the old copy up with `--copy stop`, then with
`--yes`. Then `--copy set-up`, and with `--yes`. **`set-up` alone refuses,** also with `--yes`, as long as the store's `copy.mark` says
that there is a copy and the directory is not it: the drive could only be missing, and a store that was put back to an earlier
state would pass for good. What the old copy held cannot be compared any more. If it turns up later, a start compares it like
any other.

**Turn it off:** stop WS-10, `--copy stop`, then with `--yes`, remove the overlay and the variable, `docker compose up -d ws10-sealer`. It removes only the store's
`copy.mark`. Without this step WS-10 refuses to start without the setting, so that a forgotten `-f` does not switch the protection off
in silence. **Do it before you go back to an older version, too:** an image from before the second copy does not know
`copy.mark`, seals without a copy and says nothing about it.

### What it does not stop

- **A host admin,** and anyone else who can write to both places: both can be changed to matching earlier states.
- Entries acknowledged while their tenant was `behind`.
- **A command that is run on a changed store.** Three accept what is there with nothing to compare it with: `stop` while the copy
  cannot be read, `set-up` in an empty directory if the store has no `copy.mark` (after such a `stop`, for example), and `--accept-unsigned --tenant`. So the answer to `copy not available` is to
  mount the copy, never a command.
- A start without the setting on a store whose `copy.mark` was removed. `/health` then says `copy: off`: check that.
- An older copy that comes back together with a store of that time or later: what was removed since does not show.
- Two WS-10 on two copies of one store that share a second copy: the next start refuses one of them.
- One drive for both. If both directories are on one file system, WS-10 warns, sets `copy_same_device` and goes on, because even that
  catches a store that is restored alone. Different file systems prove nothing: two partitions, a virtual disk or a share can sit on one
  drive.

**Cost** (2026-12-24, the laptop named under The signed tail, other work ran at the same time, both directories on one drive; Linux and a
second drive or a share are not measured): a batch of 100 leaves takes 4.1 to 4.2 ms longer in the median (24 instead of 20 ms;
`bench_tail.py --copy`, two runs of 1,000 batches each way, in turn). The start of 100 logs of 2,000 leaves took 5.4 to 6.8 s with the copy
and 2.8 to 5.4 s without it (three starts each), because every log but the first is opened twice.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SEAL_STORE_DIR` | `/var/lib/fengarde/seal` | The per-tenant logs. |
| `SEAL_COPY_DIR` | unset | The second copy of the tail records, a directory on another volume (The second copy). In Compose: `infra/docker-compose.seal-copy.yml` with `SEAL_COPY_HOST_DIR`. |
| `SEAL_NOFILE` | `16384` | Compose only: how many files the container may open (soft and hard limit; Capacity). |
| `SEAL_KEY_FILE` | `/run/fengarde/seal-key/signing-key.pem` | The signing key (PKCS#8 PEM). |
| `SEAL_TRUSTED_KEYS_FILE` | unset | Retired public keys that still verify. |
| `SEAL_TICK_S` | `5` | Seconds between checkpoint ticks (finite, above 0, at most 30 days). |
| `SEAL_DEDUPE_WINDOW` | `100000` | Leaf hashes remembered per tenant for dedupe. |
| `SEAL_REVERIFY_S` | `86400` | Seconds between the periodic full re-checks of every log (after the start pass); finite, above 0, at most 30 days. |
| `SEAL_REVERIFY_PAUSE_S` | `0.1` | Sleep after each 1 MiB read of a periodic re-check (the start pass does not pause); 0 to 60. |
| `FENGARDE_TENANTS` | unset | Allowed tenant ids, comma-separated; overrides the file. |
| `FENGARDE_TENANTS_FILE` | `contracts/tenants/allowed-tenants.txt` | The allow-list file; if missing, `default` plus `TENANT_ID`. |
| `TENANT_ID` | `default` | Added to the built-in list when no file or variable names the tenants. |
| `PORT` | `8010` | `/health` (bus reachability, plus a stopped service or a stale tick; `ingesting`, `vouching` and `copy` when healthy) and `/metrics`. |

The prod gate (`FENGARDE_PROFILE=prod`) also requires the Redis password, like every bus service, and refuses any
`OPENSEARCH*` variable in the sealer's environment (ADR-013 decision 1: the sealer has no OpenSearch access).

## Per-document index (ADR-013 Amendment 1, WP-4b)

Beside `leaves.bin` and `tail.sig` each tenant directory holds (`seal_index.py`; read by WS-3 through `shared/seal_tiles.py`):

| File | What |
|---|---|
| `inputs.log` | `#from N`, then one line per leaf from N on: `<index> <leaf input>`, or `<index> -` (a gap: no storable input). Fsynced before `leaves.bin`; what lies past the signed tail record is set aside at every open (the record does not cover it). |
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
after a failed verify (`HALT` with the reason, `tenants_halted`, `verify_failures`). An I/O
error while reading is no verdict: no `HALT`, that tenant gets no checkpoint and the next tick tries again. WS-3's lookup (`IndexReader.map_lookup`) makes the
same check of map records from the signed `map_root` down; when it fails, the package marks the block `unsealed` and
gives the reason.

- **Not checked by a checkpoint:** map records it does not read (off the changed paths), and a pointer it only copies
  into a new record (a node's hash covers its children's hashes, not where they are stored). Neither can change
  what is signed. A lookup through such a record is refused, and the next background verify halts the log.
- **When the running sealer reopens a log** (a failed write or fsync, a file of an unexpected size, `checkpoints.jsonl`
  included, a `nodes.bin` to rebuild), the leaves, inputs and caught-up inputs on disk must be exactly those the open
  log had fsynced, which it keeps in memory (`log_store.Held`: the leaves' root, where the lines end, the highest gap,
  the checkpoint lines and the hash of the last one). This also
  holds before the verify after a start has passed, and when a reopen that failed with an I/O error on `leaves.bin`
  is tried again. An I/O error on the index files during a reopen is retried the same way. What lies beyond them was never fsynced, so never acknowledged: it is moved to a `*.torn-<ns>` file,
  not signed, and its messages are delivered again. Any other difference halts the log and nothing is signed.
  `HALT` is written too, unless a leaf no longer fits its stored input: every start refuses such a log as long as
  the two do not fit. The record on disk makes later starts refuse it too. Stored checkpoint lines are verified, and
  their number and the last one compared.
- **A change to leaves and inputs that no checkpoint covers yet,** made while the sealer is stopped, is refused by the
  next start: they must be what the signed tail record says (The signed tail, with its limits).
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
`catchup_no_log`, `catchup_not_allowed`) and acked. All but duplicates also leave a line in the log.

**Not acked, so they come again:** records of a tenant whose log is stopped, waits to be opened again or fails, and
everything behind them. The catch-up sends a log's records in falling order, and each needs the one before it. So a
record that finds a gap waits (`catchup_waiting`) while the one that would close it can still be on the bus, and for two
minutes after a start, because the last run may have left it there. The wait ends when every waiting record was tried again
and the gap is still there (the missing one is a dead letter, for example). Then a gap is a gap: counted, logged and acked. Before, one batch that failed for a moment made WS-10 acknowledge and drop every record behind it.
The catch-up can also be run again at any time.
Accepted lines are applied by the next checkpoint. A replay that stops at the same leaf (a refused or missing record)
logs one warning per stop, not one per batch.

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
