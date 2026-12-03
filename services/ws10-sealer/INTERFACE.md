# WS-10 Sealer: interface (ADR-013)

**Status: core only (WP-2a). Not a running service yet.** There is no `main.py`, no Dockerfile, no compose or
helm entry, and it consumes and produces no bus topic. Nothing in the pipeline calls it. The evidence package
and `fengarde-verify` are unchanged. The claim row `evidence-tamper-evident` stays NOT TESTED.

## What exists

| File | What it does |
|---|---|
| `log_store.py` | Per-tenant log in a local append-only directory: `leaves.bin` (32-byte leaf hashes) and `checkpoints.jsonl` (signed checkpoints). On open it re-checks every checkpoint: canonical body, tenant, signature, order, and root against the stored leaves. A mismatch raises `LogIntegrityError` and the sealer must not start. A crash-torn tail (a partial leaf or a partial checkpoint line, never covered or acknowledged) is cut back. |
| `sealer.py` | `Sealer`: per-tenant logs, the checkpoint policy (every 60 s or 10,000 new leaves, only when there are new leaves), and signing through `KeyMap` (one deployment key, and per-tenant entries possible later because every checkpoint names its `key_id`). The clock is passed in. |
| `test_sealer_core.py` | The tests, with a test-only HMAC signer defined in the test file. |

Leaf inputs, tree hashing, proofs and the checkpoint body come from `services/shared/sealing.py` (WP-1).

## The signing key

`Signer` is an interface (`key_id`, `sign(body)`). The production Ed25519 signer needs a crypto dependency,
which waits for the owner's decision. Until then no production signer exists, and nothing can seal in
production.

## Storage guarantee

The store kind is `local`, and every checkpoint signs `"store": "local"`. The owner's warning applies word for
word (`shared.sealing.LOCAL_STORE_WARNING`): **"local, not write-once: detects changes made through OpenSearch,
not by the host admin"**. The tests pin the concrete limit: a host admin who removes the newest checkpoint and
the leaves after the previous one leaves a log that opens cleanly. The object-lock store (WP-6) and the TSA/Rekor
opt-ins (WP-7) close that gap.

## Not built here (waits for the owner)

WP-2b covers the bus wiring:
- `raw.events` (`cg-seal`) and `seal.leaves` in;
- `seal.checkpoints` and `seal.receipts` out;
- the tile store that ws3 reads.

Their exact shapes are among ADR-013's derived points, which the owner has not accepted yet.
