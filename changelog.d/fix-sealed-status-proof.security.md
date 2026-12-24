- `GET /incidents/{id}/evidence` says `sealed` only after checking it (roadmap C4). Until now WS-3 passed on what WS-10's
  files stated: with a changed signature, a checkpoint signed by another key, or a damaged tree node it still said
  `sealed`, and only `fengarde-verify --trusted-key` noticed. WS-3 now runs that verifier's own check first (content
  hash, leaf, inclusion proof, map lookup, checkpoint signature), once per package. Two new statuses, both with HTTP 200, a
  `reason` and the proofs: `invalid` (checked, does not hold) and `unverified` (the signature could not be checked).
  Proven by `services/ws3-indexer/test_seal_status.py` on the memory bus with real WS-3, WS-10 and Ed25519 keys; not run on
  a live stack.
- **Action needed to see `sealed`:** set `WS3_SEAL_TRUSTED_KEYS` on `ws3-indexer` to the value after `public_key=` in the log
  of `ws10-seal-keygen`. Without it, blocks read `unverified`. Exported packages verify offline either way.
- `ws3-indexer` now installs `cryptography` (with `cffi` and `pycparser`), at the versions and hashes WS-10 already uses.
- A checkpoint in WS-10's store whose signature is cut short no longer answers 409 (the answer for a changed document):
  the blocks read `unsealed` with the reason.
