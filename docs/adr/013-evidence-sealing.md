# ADR 013: Sealing evidence at ingest (proving stored data is unchanged since arrival)

**Status:** Proposed (2026-12-02). Roadmap S1. Design only: this document changes no file in `services/`,
`contracts/` or `eval/`. Every option below needs the owner's decision and its own work package and PR.
**Builds on:** the evidence package of WP-3-B (`services/ws3-indexer/evidence_package.py`), the offline
verifier of roadmap R3 (`tools/verify_evidence.py`, `fengarde-verify`) and the `missing_events` field of
roadmap S11 (its PR is open at the time of writing; where this ADR says "S11" it means that change).

**How to read the claims.** Code facts cite files on `origin/main` as of 2026-12-02. Anything I did not run
or could not check is marked **[UNVERIFIED]**. Prices and third-party service limits are not quoted as facts;
they are flagged where they matter.

## Context

### What the evidence package proves today

`GET /incidents/{id}/evidence` builds a package on request from the store
(`triage_api._build_incident_evidence`, `now_ms=int(time.time() * 1000)`). Its blocks (incident, alerts,
events, graph) form a linear hash chain, and `verify_evidence_package()` recomputes every content hash, every
`prev_hash` link, the head, the block count and the `package_id` digest. `fengarde-verify` runs the same check
offline.

That proves **internal consistency of what was exported**, nothing more:

- **The package is rebuilt from the store each time.** Whoever can write the store (OpenSearch) can change an
  alert or event and the next package hashes the changed document and verifies. The chain has no anchor
  outside the system that built it.
- **Not hashed today** (pinned as a known limit in `tools/test_verify_evidence.py`): top-level `tenant_id`,
  `primary_alert_id`, `built_at_ms`, `provenance`, extra top-level keys and extra keys inside a block. S11 adds
  `missing_events`, which the verifier recomputes from the chained blocks, so it cannot be faked, but the
  other envelope fields stay editable.
- **Nothing is signed.** There is no key, no timestamp from outside, no public or write-once copy.

The claim register states this as the guard row `evidence-tamper-evident` (NOT TESTED) and the README
qualifies "verified" accordingly.

### Who can write what (the threat model's starting point)

| Actor | What they can do today | Source |
|---|---|---|
| Holder of the ingest token | Send any raw record to ws1. ws1 has ONE shared bearer token; `X-Fengarde-Source` is a self-label | ADR-012 s.1, `http_json_collector.py` |
| Anyone who reaches Redis | Publish to any bus topic (raw, normalized, alerts, incidents) | `infra/docker-compose.yml`: `REDIS_PASSWORD` is opt-in, unset by default = no auth (Track S3) |
| Anyone who reaches OpenSearch | Read, change and delete any index: the default compose runs it with `DISABLE_SECURITY_PLUGIN=true` | `infra/docker-compose.yml` |
| A compromised or modified ws3 | Index anything, build any package | by construction |
| The operator / host admin | Everything above, plus the code and any key on the host | by construction |

Retention (`contracts/opensearch-mappings/ism-*.json`): `events-common-*` and `events-dc-*` delete after 90 d,
`events-bank-*` after 400 d, `alerts-*`, `incidents-*` and `reports-*` after 365 d. An incident therefore
outlives its events: after 90 d a rebuilt package cannot contain them (S11 now lists them as missing instead
of verifying silently).

### What "sealed at ingest" has to mean

A verifier holding a package (and nothing from the operator except a public key or an external reference)
should be able to check:

1. every event and alert in the package is byte-identical to what FENGARDE recorded when it arrived;
2. when that was (an upper bound from a clock FENGARDE does not control, if the owner wants that);
3. the package envelope (tenant, primary alert, build time, provenance, missing events) is covered too;
4. what is missing, and why (aged out, never stored), stays visible.

It cannot prove that a source told the truth, that nothing was dropped before ws1, or that an operator
who holds every key did not rewrite history before the first external anchor. Those limits go into the
Consequences, not under the rug.

## Options

### A. Per-tenant append-only hash log with signed checkpoints, stored outside OpenSearch

Each tenant gets a Merkle log (the shape of a Certificate Transparency log, RFC 9162 **[UNVERIFIED which
revision to follow]**). A **sealer** appends a leaf for every document at the moment it is first recorded:

- **raw leaf** at ws1: `sha256(canonical([tenant, ingest_id, received_at, sha256(raw bytes)]))`;
- **document leaf** at ws3 index time for events and alerts:
  `sha256(canonical([tenant, doc_type, doc_id, sha256(canonical(doc))]))`.

Every N seconds (proposal: 60 s, or every 10,000 leaves) the sealer signs a **checkpoint**
`{tenant, tree_size, root_hash, time, key_id}` and writes it to storage outside OpenSearch (option D for the
medium). A package then carries, per block, the leaf index and an **inclusion proof** against a checkpoint,
plus that signed checkpoint. A later checkpoint plus a **consistency proof** shows the log was only appended
to.

- Detects: any change to a stored event or alert after its checkpoint (the document hash no longer matches
  the leaf), any rewrite of the log (consistency proof fails), any substitution of documents across tenants
  (tenant is in the leaf).
- Does not detect: a change made before the checkpoint is signed (window = checkpoint interval), or a
  rewrite by whoever holds the signing key AND can replace the stored checkpoints (that is what B, C and D
  are for).
- Cost: one sha256 per document and O(log n) hashes per append; the log stores 32-byte hashes, not content
  (1 M documents/day is about 32 MB/day of leaves plus tree nodes **[estimate, not measured]**); checkpoints
  are a few hundred bytes each. The sealer is a new component or a new duty of ws3 (see Decision).

### B. RFC 3161 timestamps on checkpoints

Each checkpoint root is sent to a Time Stamping Authority; the signed timestamp token is stored with the
checkpoint. It proves the root existed no later than the TSA's time, from a clock and key FENGARDE does not
hold.

- Adds: an external upper bound on time, and an anchor the operator cannot re-issue.
- Needs: a TSA (public free ones exist with no availability promise; commercial ones cost per request
  **[UNVERIFIED: no prices quoted]**), network egress from the sealer, and the TSA's certificate chain in the
  verifier. A timestamp per checkpoint, not per document, keeps the request count at about 1,440/day/tenant at
  60 s.
- Does not add: protection against a TSA that colludes, or against a backdated rewrite before the first
  timestamp.

### C. Sigstore / Rekor anchoring

Checkpoint roots (hashes only, no content) are logged to a public transparency log such as Rekor. Anyone can
check that a root was published and when.

- Adds: a public, append-only witness; the strongest "the operator cannot rewrite this" property of the four.
- Costs: data leaves the deployment (only hashes plus a signature and key, but a public log reveals that a
  given deployment publishes roots and how often), dependence on a public service's availability and rate
  limits **[UNVERIFIED]**, and verifier code for Rekor entries. Many operators of a self-hosted SIEM will not
  accept outbound publication; it must be optional and off by default.
- Note: the project already signs its release artifacts with Sigstore (`SECURITY.md`), so the tooling is
  familiar, but release signing and evidence anchoring are different trust questions.

### D. WORM / object-lock storage

S3 Object Lock (compliance mode), Azure immutable blobs, MinIO object lock or a local append-only volume store
objects that cannot be changed or deleted before their retention date, even by the account owner (in
compliance mode).

- As the **medium for checkpoints and sealed packages**: small, cheap, and it closes the "replace the stored
  checkpoints" gap of option A without any external service.
- As the **medium for all events**: strongest, but it duplicates the store, its cost grows with volume, and it
  collides with deletion duties (GDPR erasure, the 90 d event retention): data under compliance-mode lock
  cannot be erased early. Not proposed for raw data.
- Needs: an object store with lock support in the deployment; the default Docker compose has none.

### Rejected outright

- **Sign every document individually.** Same key-holder problem as A without the append-only property, and a
  signature per event costs more than a hash per event.
- **Rely on OpenSearch's own audit log / security plugin.** Lives in the system it would audit; the default
  compose runs with the security plugin off.
- **A blockchain.** Option C gives the public-witness property without operating or paying for one.

## Decision (proposed)

**A + D as the base, B as an opt-in, C as an opt-in.**

1. **Sealer.** A small library in `services/shared/` (pure functions: leaf hashing, Merkle append, proofs) used
   by ws1 (raw leaves) and ws3 (document leaves), plus a checkpoint writer. Keeping the tree in one process
   per tenant avoids distributed ordering problems: proposal is that ws3 owns the log (it already sees every
   document it stores), and ws1 only records raw-leaf hashes onto `raw.events` for ws3 to append.
   **[Owner decision: ws3 duty vs. a separate ws10-sealer service.]**
2. **Checkpoints** signed with Ed25519, every 60 s or 10,000 leaves, written to an object-lock bucket (D) when
   configured, else to a local append-only directory with a loud "not write-once" warning in the package.
3. **Package v2** (`fengarde.evidence-package.v2`): per block `{leaf_index, inclusion_proof}`, the checkpoint
   and its signature, optional TSA token (B) and Rekor entry (C), and a **manifest block** that hashes the
   envelope fields (`tenant_id`, `primary_alert_id`, `built_at_ms`, `provenance`, `missing_events`,
   `schema`) into the chain, closing today's NOT COVERED list.
4. **Sealed packages at incident close.** When an incident is closed (or on demand), the built package is
   written to the object-lock store with the incident's retention (365 d), so evidence survives the 90 d event
   deletion as content, not just as hashes.
5. **Opt-ins.** `FENGARDE_SEAL_TSA_URL` (B) and `FENGARDE_SEAL_REKOR=1` (C), both off by default.

### What the verifier checks (v2)

| Check | Today (v1) | Proposed (v2) |
|---|---|---|
| Block content hashes, `prev_hash` links, head, count, `package_id` | yes | yes |
| Envelope fields (`tenant_id`, `primary_alert_id`, `built_at_ms`, `provenance`, `missing_events`) | only `missing_events` (recomputed, S11) | all, via the manifest block |
| Each event/alert block equals what was recorded at arrival | no | inclusion proof of its document leaf against a signed checkpoint |
| Raw record unchanged since ws1 | no | raw-leaf inclusion proof, when the package carries the raw fragment |
| Checkpoint signature | no | Ed25519 against a pinned key id; unknown or revoked key = FAIL |
| Log only appended to | no | consistency proof between the package's checkpoint and a later one, when supplied |
| Time from outside | no | RFC 3161 token (B) or Rekor entry (C), when present; absent = stated, not failed |
| Missing events | listed (S11) | listed, plus for each: "leaf present (existed, content deleted by retention)" vs. "no leaf (never recorded)" |

`fengarde-verify` keeps printing exactly what a PASS does and does not cover; a v1 package keeps verifying as
v1 with the current NOT COVERED text.

### Key management

- One Ed25519 signing key per deployment, `key_id` = first 16 hex of the public key's sha256. Per-tenant keys
  are an option for MSPs whose tenants want their own trust root **[owner decision]**.
- Storage, best to worst: cloud KMS / HSM sign API (key never on the host); a file readable only by the sealer
  user, outside the OpenSearch volume and backups of it; never in the repo or an env file that ships with the
  compose.
- Rotation: new key id per period (proposal: yearly); old public keys stay in the verifier's trust list so old
  packages keep verifying; checkpoints name their key id.
- Revocation: a signed revocation list (key id, revoked_at); checkpoints signed after `revoked_at` with that key
  FAIL.
- Distribution: public keys published out of band (release notes, `SECURITY.md`, the deployment's own docs) and
  pinned with `fengarde-verify --trusted-key`. A key that only comes inside the package proves nothing.

### Retention interplay

- Events delete at 90 d (400 d for `events-bank-*`), incidents at 365 d. The log keeps leaves (hashes) for the
  incident retention or longer, so a package rebuilt after 90 d can still prove "this event existed with this
  hash at this time" and say "content deleted by retention" instead of "missing".
- Sealed packages at incident close (decision 4) keep content for 365 d in write-once storage. They carry
  personal data: their retention must follow the operator's legal basis, and compliance-mode lock means they
  cannot be erased early. Proposal: governance mode by default (an admin with a separate permission can
  delete), compliance mode as an explicit operator choice. **[Owner decision; legal review recommended.]**
- Hashes of low-entropy fields (a username alone) can be brute-forced; leaves hash whole documents with the
  tenant and ids, never single fields.

### Migration

- Data stored before the cutover has no leaves. Packages mark those blocks `sealed: false`; the verifier
  reports "N blocks unsealed (recorded before sealing was enabled)" and does not fail on them.
- An optional one-time backfill appends leaves for existing documents with a checkpoint labelled
  `backfill`. It proves the state at backfill time, not at arrival, and the verifier must say so.
- `fengarde.evidence-package.v1` stays readable; v2 is additive (new block type `manifest`, new optional
  per-block fields), and ws7's evidence view shows the sealed/unsealed split.

### Cost and effort (estimates, not measurements)

| Item | Estimate |
|---|---|
| Hashing on the hot path | one sha256 per document at ws3, one per raw record at ws1; microseconds each **[estimate]** |
| Log storage | 32 bytes per leaf plus tree nodes; about 32 MB/day at 1 M documents/day **[estimate]** |
| Checkpoints | about 1,440/day/tenant at 60 s, a few hundred bytes each |
| TSA (B) | about 1,440 requests/day/tenant; free TSAs carry no availability promise **[UNVERIFIED pricing]** |
| Rekor (C) | same count; public service limits **[UNVERIFIED]** |
| Object-lock storage (D) | checkpoints: negligible; sealed packages: package size x closed incidents |
| Work packages | WP-1 shared library + tests (S); WP-2 ws3 log + checkpoints + package v2 (L); WP-3 verifier v2 + manifest (M); WP-4 ws1 raw leaves (M); WP-5 sealed packages at close + object-lock adapter (M); WP-6 B and C opt-ins (S each); WP-7 ws7 view (S); WP-8 migration/backfill (S) |

## Consequences

- A PASS can then say "these blocks equal what FENGARDE recorded at arrival, as of checkpoint T signed with
  key K", which today it cannot.
- The limits that remain, stated in the verifier and the README: a source lying, records lost before ws1, and
  a change made inside the checkpoint interval are not detected; an operator holding the key and the
  checkpoint store can rewrite history up to the first external anchor (B or C); without D, checkpoints on a
  local disk are only as safe as that disk.
- New moving parts: a signing key to protect and rotate, an object store to run, an outbound dependency if B
  or C are enabled.
- The "verified" wording in the README and claim row `evidence-tamper-evident` move to PASS only for packages
  that carry a valid checkpoint signature against a pinned key, and only for the sealed blocks.

## Open questions for the owner

1. Sealer placement: duty of ws3, or a separate service?
2. One deployment key, or per-tenant keys?
3. Default storage for checkpoints when no object store exists: local append-only directory with a warning,
   or refuse to enable sealing?
4. Governance or compliance mode for sealed packages, and their retention?
5. Are B (TSA) and/or C (Rekor) wanted at all, and which TSA?
6. Is a backfill wanted, given that it only proves the state at backfill time?

## Owner sign-off checklist

- [ ] 1. Threat model and the four "what sealed means" properties accepted.
- [ ] 2. Base design A + D approved; B and C as opt-ins (or dropped).
- [ ] 3. Package v2 shape (per-block proofs, manifest block covering the envelope) approved.
- [ ] 4. Key management (algorithm, storage, rotation, revocation, out-of-band distribution) approved.
- [ ] 5. Retention and erasure policy for leaves and sealed packages decided.
- [ ] 6. Migration rule (unsealed blocks reported, optional labelled backfill) approved.
- [ ] 7. Work package order approved.

## Status

Proposed 2026-12-02. Design only. No code, contract, schema or eval file is changed by this document.
