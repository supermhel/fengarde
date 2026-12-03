# WS-10 Sealer: interface (ADR-013)

**Status: core only (WP-2a). Not a running service yet.** There is no `main.py`, no Dockerfile, no compose or
helm entry, and it consumes and produces no bus topic. Nothing in the pipeline calls it. The evidence package
and `fengarde-verify` are unchanged. The claim row `evidence-tamper-evident` stays NOT TESTED.

## What exists

| File | What it does |
|---|---|
| `log_store.py` | Per-tenant log in a local append-only directory: `leaves.bin` (32-byte leaf hashes) and `checkpoints.jsonl` (signed checkpoints). On open it re-checks every checkpoint: canonical body, tenant, signature, order, and root against the stored leaves. A mismatch raises `LogIntegrityError` and the sealer must not start. A crash-torn tail (a partial leaf or a partial checkpoint line, never covered or acknowledged) is cut back. |
| `sealer.py` | `Sealer`: per-tenant logs, the checkpoint policy (every 60 s or 10,000 new leaves, only when there are new leaves), and signing through `KeyMap` (one deployment key, and per-tenant entries possible later because every checkpoint names its `key_id`). The clock is passed in. |
| `insecure_test_signer.py` | `InsecureTestSigner`: **test only, not a signature**. It is an HMAC-SHA256 that stands in so the store can be tested without a crypto dependency. Anyone holding its secret can forge it, and nobody else can check it. |
| `ed25519_signer.py` | `Ed25519Signer` (from a seed, a PKCS#8 PEM or a generated key) and `TrustedKeys` (key id to public key; `verify` returns False and never raises). |
| `test_sealer_core.py`, `test_ed25519_signer.py` | The tests. |

Leaf inputs, tree hashing, proofs and the checkpoint body come from `services/shared/sealing.py` (WP-1).

## The signing key

`Signer` is an interface (`key_id`, `sign(body)`). The production signer is `ed25519_signer.Ed25519Signer`.
It uses PyCA `cryptography`, hash-pinned in `requirements.txt` and in the CI lock; nothing is hand-rolled.
`TrustedKeys` maps a key id to a public key and is the verify function. The tests pass RFC 8032 test
vector 1. Key loading for a deployment (file permissions, KMS) is WP-2b.

**Startup guard.** `Sealer` refuses a test-only signer (`InsecureTestSigner`, or any signer with
`test_only = True`) unless it is constructed with `allow_test_signer=True`, the bool. Only tests pass that. The
check runs at construction, over the default key and every per-tenant key, and again at signing time, in
case `keys` is swapped later. So nothing outside tests can write a checkpoint "signed" with something that is
not a signature.

**Where the crypto dependency lands:**
- ws10 needs Ed25519 **sign** and **verify**: sign to cut checkpoints, verify to re-check stored checkpoints at
  startup.
- `fengarde-verify` needs **verify** only, for evidence package v2 (WP-4). The proposal is an optional extra
  (`pip install fengarde[sealed]`), so v1 verification keeps its single PyYAML dependency. A v2 signature that
  cannot be checked because the extra is missing is reported as not verified, never as a pass.
- ws3 needs nothing: it carries signatures and never checks them.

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
