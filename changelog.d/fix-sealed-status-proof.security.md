- `GET /incidents/{id}/evidence` says `sealed` only after checking it (roadmap C4). Until now WS-3 passed on what WS-10's
  files stated: with a changed signature, a checkpoint signed by another key, or a damaged tree node it still said
  `sealed`, and only `fengarde-verify --trusted-key` noticed. WS-3 now runs that verifier's own check first (content
  hash, leaf, inclusion proof, map lookup, checkpoint signature), once per package, and says `sealed` exactly where the
  verifier passes with the same key. Two new statuses, both with HTTP 200, a `reason` and the proofs: `invalid`
  (checked, does not hold) and `unverified` (the signature could not be checked, or the version is not proven the
  newest). `superseded` is checked the same way.
  Proven by `services/ws3-indexer/test_seal_status.py` on the memory bus with real WS-3, WS-10 and Ed25519 keys; not run on
  a live stack.
- The console and the incident report state two things apart: whether the package's hash chain is intact, and for how
  many of its alerts and events the seal is proven. The single word "Verified" is gone. In the report, `evidence_verified`
  is now true only when the chain is intact and every alert and event is `sealed`, so **it is false on an installation
  without sealing**; the new `evidence_chain_intact` says what it said before, and `evidence_seals` counts the statuses.
  `tools/migrate_opensearch.py` applies the new `reports` mapping (version 3).
- **Action needed to see `sealed`:** set `WS3_SEAL_TRUSTED_KEYS` on `ws3-indexer` to the value after `public_key=` in the log
  of `ws10-seal-keygen`. Without it, blocks read `unverified`. Before a change of the signing key, add the new public key to
  that list first; otherwise genuine checkpoints read `invalid` until it is there. Blocks sealed before the per-document
  map existed read `unverified` until the opt-in catch-up (`services/ws3-indexer/seal_catchup.py`) has run.
- A package with one of the new statuses needs this version of `fengarde-verify`, which checks its proofs with your key; an
  older one refuses the file.
- `ws3-indexer` now installs `cryptography` (with `cffi` and `pycparser`), at the versions and hashes WS-10 already uses.
- A checkpoint in WS-10's store whose signature is cut short, or one signed over an empty log, no longer answers 409 (the
  answer for a changed document): the blocks read `unsealed` with the reason, or `pending`.
