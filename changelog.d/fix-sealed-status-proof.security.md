- `GET /incidents/{id}/evidence` says `sealed` only after running the offline verifier's own check (content hash, leaf,
  inclusion proof, map lookup, checkpoint signature), once per package, and exactly where `fengarde-verify` passes with
  the same key (roadmap C4). Two statuses, both with HTTP 200, a `reason` and the proofs: `invalid` (checked, does not
  hold) and `unverified` (the signature could not be checked, or the version is not proven the newest). `superseded` is
  checked the same way.
  Proven by `services/ws3-indexer/test_seal_status.py` on the memory bus with real WS-3, WS-10 and Ed25519 keys; not run on
  a live stack.
- The console and the incident report say: whether the package's hash chain is intact, for how many of its alerts and
  events the seal is proven, whether every alert the incident names and every event those alerts cite is in the
  package, and whether a cap cut the incident. In the report, `evidence_verified` is true only when the chain is
  intact, nothing is missing, the incident is not cut and every alert and event is `sealed`, so **it is false on an
  installation without sealing**. New report fields: `evidence_chain_intact`, `evidence_seals`, `evidence_complete`,
  `evidence_gaps`, `evidence_cut`. A package with a missing member
  alert carries `missing_alerts`, and `fengarde-verify` reports it INCOMPLETE (exit 1 under `--require-complete`).
- **A cut incident is incomplete:** one that reached the member cap, whose older alerts left WS-8's time window (a heuristic: a tactic without an
  alert, or 24 h or more and no alert at the first time; not every loss can be noticed), or has events its alerts did not cite, reads
  so in the report, the console and `fengarde-verify`; `--require-complete` now fails it (it passed uncited events
  before).
  `tools/migrate_opensearch.py` applies the new `reports` mapping (version 3).
- **Action needed to see `sealed`:** set `WS3_SEAL_TRUSTED_KEYS` on `ws3-indexer` to the value after `public_key=` in the log
  of `ws10-seal-keygen`. Without it, blocks read `unverified`. Before a change of the signing key, add the new public key to
  that list first; otherwise genuine checkpoints read `invalid` until it is there. Blocks sealed before the per-document
  map existed read `unverified` until the opt-in catch-up (`services/ws3-indexer/seal_catchup.py`) has run.
- A package with `invalid`, `unverified` or `missing_alerts` needs this version of `fengarde-verify`, which checks its proofs with your key; an
  older one refuses the file. If you run from `main`: tools built from `main` before this change refuse a package
  with `missing_alerts` and say it was "edited after the build"; rebuild them.
- `ws3-indexer` now installs `cryptography` (with `cffi` and `pycparser`), at the versions and hashes WS-10 already uses.
- A checkpoint in WS-10's store whose signature is cut short reads `unsealed` with the reason, and a signed checkpoint
  over an empty log leaves received versions `pending`, both with HTTP 200.
