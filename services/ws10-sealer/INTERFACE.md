# WS-10 Sealer: interface (ADR-013)

**Status: core only (WP-2a). Not a running service yet.** There is no `main.py`, no Dockerfile, no compose or
helm entry, and it consumes and produces no bus topic. Nothing in the pipeline calls it. The evidence package
and `fengarde-verify` are unchanged. The claim row `evidence-tamper-evident` stays NOT TESTED.

## What exists

| File | What it does |
|---|---|
| `log_store.py` | Per-tenant log in a local append-only directory: `leaves.bin` (32-byte leaf hashes) and `checkpoints.jsonl` (signed checkpoints). On open it re-checks every checkpoint: canonical body, tenant, signature, store kind, order, and root against the stored leaves; a mismatch raises `LogIntegrityError`. `write_checkpoint` runs the same checks before writing. A write that fails part-way is truncated back to the last good size; if that fails, the log is poisoned (`LogPoisoned`) and refuses writes until reopened. Any failed fsync (`sync()`, which `write_checkpoint` runs first and WP-2b runs per batch), and any failure after data has reached a file, poisons the log the same way, because a later fsync can report success over pages the kernel dropped. Crash repair runs only after verification: a torn tail is moved to a `*.torn-<ns>` file, an unterminated line that is a complete signed checkpoint is kept, and every repair is listed in `repairs`. |
| `sealer.py` | `Sealer`: opens and verifies every tenant log under its root at construction (`open_all`) and raises if any one fails, so it does not start on a log it cannot vouch for; leaves recovered without a checkpoint are due at once. An entry that looks like a tenant directory but is not one (upper-case hex, or a file) is refused; other entries are listed in `skipped_entries`. `tick` runs each tenant on its own and returns a `TickResult`: the checkpoints written and each failing tenant's error, so one bad tenant does not stop the rest. Also per-tenant logs, the checkpoint policy (every 60 s or 10,000 new leaves, only when there are new leaves), and signing through `KeyMap` (one deployment key, and per-tenant entries possible later because every checkpoint names its `key_id`). The clock is passed in. |
| `insecure_test_signer.py` | `InsecureTestSigner`: **test only, not a signature**. It is an HMAC-SHA256 that stands in so the store can be tested without a crypto dependency. Anyone holding its secret can forge it, and nobody else can check it. |
| `ed25519_signer.py` | `Ed25519Signer` (from a seed, a PKCS#8 PEM or a generated key) and `TrustedKeys` (key id to public key; refuses the published small-order key encodings, non-canonical encodings (y >= p) and a second key under an existing id; `verify` returns False, never raises, for an unknown id, a non-bytes body or signature, or a wrong signature). |
| `test_sealer_core.py`, `test_ed25519_signer.py` | The tests. |

Leaf inputs, tree hashing, proofs and the checkpoint body come from `services/shared/sealing.py` (WP-1).

## The signing key

`Signer` is an interface (`key_id`, `sign(body)`). The production signer is `ed25519_signer.Ed25519Signer`.
It uses PyCA `cryptography`, hash-pinned in `requirements.txt` and in the CI lock; nothing is hand-rolled.
`TrustedKeys` maps a key id to a public key and is the verify function. The tests pass RFC 8032 test
vector 1. Key loading for a deployment (file permissions, KMS) is WP-2b.

**Test-signer guard.** `Sealer` refuses a signer marked test-only (`InsecureTestSigner`, or any signer with
`test_only = True`) unless it is constructed with `allow_test_signer=True`, the bool. Only tests pass that. The
check runs at construction, over the default key and every per-tenant key, and again at signing time, in
case `keys` is swapped later. It is a deny-list on that marker, not proof that a signer is real: WP-2b's
`main.py` adds the production allow-list (every signer an `Ed25519Signer`, the verify function
`TrustedKeys.verify`).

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
opt-ins (WP-7) close that gap.

New files and directories are fsynced into their parent directory on POSIX (NTFS journals that metadata).
One process per store root is assumed: two writers on one root are not prevented here; the lock lands with
the service in WP-2b.

## Not built here (WP-2b)

WP-2b covers the bus wiring:
- `raw.events` (`cg-seal`) and `seal.leaves` in;
- `seal.checkpoints` and `seal.receipts` out;
- the tile store that ws3 reads.

Their exact shapes are among ADR-013's derived points, which the owner accepted on 2026-12-03 (roadmap decision 4).
