# ADR 013: Sealing evidence at ingest (proving stored data is unchanged since arrival)

**Status:** Accepted (2026-12-03), with the owner's answers to the six open questions (see "Owner answers").
Proposed 2026-12-02. Roadmap S1. This document changes no file in `services/` or `eval/`; it adds the planned
sealing topics to `contracts/bus-topics.md` (marked planned, nothing produces them yet). Each work package
below is its own PR with a deep review and the owner's per-PR merge OK.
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
| A compromised ws10-sealer (after this ADR) | Sign any checkpoint with the deployment key; it holds no OpenSearch credentials | Decision 1 |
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
- Legal weight (owner answer 5): only a timestamp from an **eIDAS-qualified** trust service provider carries the
  presumption of accuracy in EU law; a free or non-qualified TSA gives a technical time bound, not that legal
  weight. The docs must say so where the opt-in is configured.

### C. Sigstore / Rekor anchoring

Checkpoint roots (hashes only, no content) are logged to a public transparency log such as Rekor. Anyone can
check that a root was published and when.

- Adds: a public, append-only witness; the strongest "the operator cannot rewrite this" property of the four.
- Costs: data leaves the deployment (only hashes plus a signature and key, but a public log reveals that a
  given deployment publishes roots and how often), dependence on a public service's availability and rate
  limits **[UNVERIFIED]**, and verifier code for Rekor entries. Many operators of a self-hosted SIEM will not
  accept outbound publication; it must be optional and off by default.
- Privacy (owner answer 5): the docs must state plainly that enabling Rekor **publicly reveals that the
  deployment exists and when it is active** (entry times and frequency), even though no content is published.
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

## Decision (accepted 2026-12-03)

**A + D as the base, B and C built as opt-ins, both off by default.**

1. **A separate `ws10-sealer` service holds the only signing key** (owner answer 1). It keeps one append-only
   Merkle log per tenant and is its only writer (one replica; HA is a later question, not a reason to share
   the key). The key never sits next to the OpenSearch write credentials: ws10 has no OpenSearch access, and
   ws3 (which writes OpenSearch) never holds the key.
   - **Raw leaves:** ws10 reads ws1's raw records straight from `raw.events` (its own consumer group
     `cg-seal`), not via ws3. ws1 stamps `meta.raw_sha256` at receipt; ws10 recomputes it from `raw` and seals
     only a record whose hash matches (a mismatch is counted, not sealed).
   - **Document leaves:** ws3 publishes the hash of each event and alert it indexes, on the new topic
     `seal.leaves` (document hash only, never content). The leaf covers the document **as first recorded**;
     fields added later by triage (status, notes) are outside the leaf and are listed in the package as
     unsealed fields. WP-3 fixes that list.
   - **Back to ws3:** ws10 publishes each signed checkpoint on `seal.checkpoints` and, per checkpoint, the leaf
     indexes it assigned on `seal.receipts`. ws3 indexes both, so the package builder can find a document's
     leaf without asking ws10. Inclusion and consistency proofs are computed from the log's tiles (hashes
     only, no secret), which ws10 writes to the checkpoint store and ws3 reads read-only. Bus coupling stays
     the only service-to-service path (ADR-004); the tile store is a read-only data dependency like
     OpenSearch. Topic entries: `contracts/bus-topics.md`, "Evidence sealing (ADR-013, planned)".
   - The hashing, Merkle and proof code is a pure library in `services/shared/` (WP-1), shared by ws10, ws3,
     ws1 and the offline verifier, so all of them compute leaves the same way.
2. **Checkpoints** signed with Ed25519, every 60 s or 10,000 leaves, written to an object-lock bucket (D) when
   configured. Without an object store (owner answer 3) they go to a **local append-only checkpoint
   directory**, and every package built on such checkpoints carries, and `fengarde-verify` prints, exactly
   this warning: **"local, not write-once: detects changes made through OpenSearch, not by the host admin"**.
3. **Package v2** (`fengarde.evidence-package.v2`): per block `{leaf_index, inclusion_proof}`, the checkpoint
   and its signature, optional TSA token (B) and Rekor entry (C), and a **manifest block** that hashes the
   envelope fields (`tenant_id`, `primary_alert_id`, `built_at_ms`, `provenance`, `missing_events`,
   `schema`) into the chain, closing today's NOT COVERED list.
4. **Sealed packages at incident close.** When an incident is closed (or on demand), the built package is
   written to the object-lock store in **governance mode for 365 d** (owner answer 4), so evidence survives the
   90 d event deletion as content, not just as hashes. The legal-review note under "Retention interplay"
   stands.
5. **Opt-ins** (owner answer 5), both built, both off by default: `FENGARDE_SEAL_TSA_URL` (B, RFC 3161) and
   `FENGARDE_SEAL_REKOR=1` (C). Their docs carry the eIDAS-qualified-TSA note (B) and the "Rekor publicly
   reveals that the deployment exists and when it is active" note (C).
6. **Backfill** (owner answer 6) is an opt-in command, never automatic. Its checkpoints have
   `kind: "backfill"`, and the verifier labels every block sealed that way
   **"state at backfill time, not arrival"**.

### What the verifier checks (v2)

| Check | Today (v1) | Proposed (v2) |
|---|---|---|
| Block content hashes, `prev_hash` links, head, count, `package_id` | yes | yes |
| Envelope fields (`tenant_id`, `primary_alert_id`, `built_at_ms`, `provenance`, `missing_events`) | only `missing_events` (recomputed, S11) | all, via the manifest block |
| Each event/alert block equals what was recorded at arrival | no | inclusion proof of its document leaf against a signed checkpoint |
| Raw record unchanged since ws1 | no | raw-leaf inclusion proof, when the package carries the raw fragment |
| Checkpoint signature | no | Ed25519 against a pinned key id; unknown or revoked key = FAIL |
| Checkpoint storage | no | stated: object-lock store, or the "local, not write-once" warning (decision 2) |
| Backfilled blocks | no | labelled "state at backfill time, not arrival" (decision 6) |
| Log only appended to | no | consistency proof between the package's checkpoint and a later one, when supplied |
| Time from outside | no | RFC 3161 token (B) or Rekor entry (C), when present; absent = stated, not failed |
| Missing events | listed (S11) | listed, plus for each: "leaf present (existed, content deleted by retention)" vs. "no leaf (never recorded)" |

`fengarde-verify` keeps printing exactly what a PASS does and does not cover; a v1 package keeps verifying as
v1 with the current NOT COVERED text.

### Key management

- One Ed25519 signing key per deployment (owner answer 2), `key_id` = first 16 hex of the public key's sha256.
  The `key_id` plumbing is built per tenant from the start (each checkpoint names its key id; ws10 resolves a
  tenant's key through a tenant -> key id map that has one entry for now; the verifier's trust list is keyed
  by key id), so per-tenant keys for MSPs can come later without a format change.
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
  cannot be erased early. Decided (owner answer 4): governance mode, 365 d (an admin with a separate
  permission can delete, e.g. for an erasure duty); compliance mode only as an explicit operator choice.
  **Legal review is still recommended** before an operator relies on it.
- Hashes of low-entropy fields (a username alone) can be brute-forced; leaves hash whole documents with the
  tenant and ids, never single fields.

### Migration

- Data stored before the cutover has no leaves. Packages mark those blocks `sealed: false`; the verifier
  reports "N blocks unsealed (recorded before sealing was enabled)" and does not fail on them.
- An opt-in backfill command (owner answer 6; never run automatically) appends leaves for existing documents
  under checkpoints with `kind: "backfill"`. It proves the state at backfill time, not at arrival, and the
  verifier labels those blocks exactly "state at backfill time, not arrival".
- `fengarde.evidence-package.v1` stays readable; v2 is additive (new block type `manifest`, new optional
  per-block fields), and ws7's evidence view shows the sealed/unsealed split.

### Cost and effort (estimates, not measurements)

| Item | Estimate |
|---|---|
| Hashing on the hot path | one sha256 per document at ws3, one per raw record at ws1 (recomputed once at ws10); microseconds each **[estimate]** |
| Extra bus traffic | `seal.leaves`: about 150 bytes per document; `seal.receipts`: about 100 bytes per leaf, batched per checkpoint **[estimate]** |
| Log storage | 32 bytes per leaf plus tree nodes; about 32 MB/day at 1 M documents/day **[estimate]** |
| Checkpoints | about 1,440/day/tenant at 60 s, a few hundred bytes each |
| TSA (B) | about 1,440 requests/day/tenant; free TSAs carry no availability promise **[UNVERIFIED pricing]** |
| Rekor (C) | same count; public service limits **[UNVERIFIED]** |
| Object-lock storage (D) | checkpoints: negligible; sealed packages: package size x closed incidents |

### Work packages (order revised 2026-12-03 for the separate ws10-sealer)

Each WP is its own PR, a deep review follows each, and each merges only with the owner's per-PR OK. Nothing
changes the claim row `evidence-tamper-evident` before WP-4 lands and is proven.

| WP | Scope | Size | Needs |
|---|---|---|---|
| WP-1 | `services/shared/` hashing and Merkle library: canonical encoding, raw and document leaf hashes, RFC 9162 tree hash, inclusion and consistency proofs (generate and verify), checkpoint body encoding, `key_id`. Pure stdlib, no I/O, no key | S | - |
| WP-2 | `ws10-sealer` service: per-tenant log, tiles and checkpoints in the local append-only directory (with the decision 2 warning), Ed25519 signing, tenant -> key id map, `seal.checkpoints` and `seal.receipts`; compose and helm entries; the topic contract rows move from planned to produced | L | WP-1 |
| WP-3 | ws3: publish `seal.leaves` at index time, define the unsealed (later-mutable) field list, index `seal.checkpoints` and `seal.receipts` | M | WP-1, WP-2 |
| WP-4 | Package v2 (manifest block, per-block proofs from the read-only tiles) and `fengarde-verify` v2 (`--trusted-key`, the storage warning, unsealed blocks reported). Moves the claim row only for sealed blocks with a valid signature | L | WP-3 |
| WP-5 | Raw leaves: ws1 stamps `meta.raw_sha256`, ws10 consumes `raw.events` (`cg-seal`), ws2 carries the hash onto the event | M | WP-2 |
| WP-6 | Sealed packages at incident close and the object-lock adapter (governance mode, 365 d) | M | WP-4 |
| WP-7 | Opt-ins: RFC 3161 TSA (B) and Rekor (C), off by default, with the eIDAS and the Rekor-visibility notes | S each | WP-2, WP-4 |
| WP-8 | ws7 evidence view: sealed/unsealed split, storage warning, backfill label | S | WP-4 |
| WP-9 | Opt-in backfill command with `kind: "backfill"` checkpoints | S | WP-2, WP-4 |

## Consequences

- A PASS can then say "these blocks equal what FENGARDE recorded at arrival, as of checkpoint T signed with
  key K", which today it cannot.
- The limits that remain, stated in the verifier and the README: a source lying, records lost before ws1, and
  a change made inside the checkpoint interval are not detected; an operator holding the key and the
  checkpoint store can rewrite history up to the first external anchor (B or C); without D, checkpoints on a
  local disk are only as safe as that disk.
- New moving parts: a tenth service (`ws10-sealer`), a signing key to protect and rotate, a checkpoint and
  tile store that ws3 mounts read-only, an object store to run, an outbound dependency if B or C are enabled.
- Without an object store, the guarantee is only what the warning says: changes made through OpenSearch are
  detected, changes by the host admin are not.
- The "verified" wording in the README and claim row `evidence-tamper-evident` move to PASS only for packages
  that carry a valid checkpoint signature against a pinned key, and only for the sealed blocks.

## Owner answers (2026-12-03)

| # | Question (2026-12-02) | Answer |
|---|---|---|
| 1 | Sealer placement: duty of ws3, or a separate service? | A separate `ws10-sealer` holds the only signing key and reads ws1's raw-record hashes straight from `raw.events`, not via ws3; ws3 publishes document hashes for the sealer, so the key never sits next to the OpenSearch write credentials |
| 2 | One deployment key, or per-tenant keys? | One Ed25519 key per deployment; `key_id` plumbing ready for per-tenant keys later |
| 3 | Checkpoint storage without an object store? | A local append-only checkpoint directory; the package warning says exactly "local, not write-once: detects changes made through OpenSearch, not by the host admin" |
| 4 | Governance or compliance mode, and retention? | Governance mode, 365 d; the legal-review note stays |
| 5 | B (TSA) and/or C (Rekor)? | Both built as opt-ins, off by default; the docs say an eIDAS-qualified TSA is needed for legal weight, and that Rekor publicly reveals that a deployment exists and when it is active |
| 6 | Backfill? | An opt-in command whose checkpoints are labelled "state at backfill time, not arrival" |

## WP-3 implementation note (2026-12-15, confirmed by the owner 2026-12-15)

WP-3 (PR #319) reads "the document **as first recorded**" (decision, document leaves) as **each version
WS-3 writes from the bus**: an event's normalized copy and its scored copy (with `siem.score`) are two
leaves, and each alert re-emission WS-3 writes is one. In a batch, repeats of one id coalesce to one write
and one leaf, for the payload written. The unsealed fields are exactly `triage`. The owner confirmed this
reading on 2026-12-15.

Where the leaf comes from: WS-3 publishes a version's leaf **after** OpenSearch has stored it and before it
acks the bus message (write, then leaf, then ack). A failed write publishes no leaf, a failed publish leaves
the message unacked so it is redelivered, and in a batch only the payloads the bulk call stored are sealed
(`services/ws3-indexer/main.py`; `test_seal.py`: failed write -> no leaf, failed publish -> unacked, batch
seals only written versions). So every sealed version is one OpenSearch really held, and a stored copy that
matches an older sealed version is an older write, not a failed one.

Consequence: a document rolled back in OpenSearch to an EARLIER sealed version (the normalized copy of a
scored event; an earlier emission of an alert, with fewer `event_ids`) still has a receipt. "Has a
receipt" therefore proves only that the content was **sealed at some point**, not that it is the latest
version, and until WP-4 every claim says exactly that. WP-4's verifier reports a document's sealed versions
(receipts by `doc_id`, in leaf order) and gives a stored copy that matches an older sealed version its own
result, **superseded**: neither a pass nor tamper, and it names the hash (and leaf index) of the newest
sealed version. The package shows it the same way. Sealing only the first version instead would leave every
scored event and every re-emitted alert unverifiable.

## WP-4 implementation note (2026-12-16, awaiting owner review)

What WP-4 builds, and where it differs from the text above. The owner decided differences 1 to 4 in the review
of #335 (2026-12-16); each item states the decision.

**Built**

- `fengarde.evidence-package.v2` (`services/ws3-indexer/evidence_package.py`, `build_evidence_package_v2`).
  Every alert and event block carries a `seal` object with one of five statuses: `sealed` (leaf index plus
  inclusion proof against the package checkpoint), `superseded` (the stored copy is an older sealed version;
  `newest` names the newest sealed version's hash and leaf index, with its own proof when that leaf is inside
  the checkpoint), `pending` (a receipt exists but its leaf is not inside a checkpoint yet), `unsealed` (no
  receipt: recorded before sealing, or sealing is not running), and `mismatch` (the stored copy matches no
  sealed version; the package lists the sealed hashes it does know).
- `GET /incidents/{id}/evidence` builds v2 (`services/ws3-indexer/triage_api.py`, `evidence_seal.py`). WS-3
  reads WS-10's tiles read-only (`WS3_SEAL_TILES_DIR`; the compose mounts the `seal-log` volume `:ro`), picks
  the largest indexed checkpoint whose root the tiles reproduce, and computes the proofs from the tiles, not
  from anything in OpenSearch. A receipt whose leaf is not in the tiles, and a checkpoint whose root the tiles
  do not reproduce, are skipped (both indices are writable through OpenSearch).
- `fengarde-verify` v2 (`tools/verify_evidence.py`): `--trusted-key` (repeatable), `--trusted-keys-file`,
  `--require-sealed`, `--allow-unsealed`. It checks the Ed25519 checkpoint signature against the pinned keys,
  every inclusion proof (and the newer version's proof for `superseded`), and prints the storage warning, the
  backfill label, the pending and unsealed lists. With a pinned key, pending and unsealed blocks fail unless
  `--allow-unsealed` is given (external review of #335, F2). Exit codes: 0 pass, 1 fail, 2 unreadable input or
  bad key, 3 superseded (neither pass nor tamper). Without `--trusted-key` it checks the structure only and
  says "SEALS NOT CHECKED".
- v1 packages keep verifying as v1 with the v1 NOT COVERED text when no key is given (the committed sample is
  v1 and passes). With a pinned key or `--require-sealed` a v1 package fails: it carries no seals (F1).
- The manifest makes every envelope field hashed into the chain, which is consistency, not authentication:
  the signature covers the checkpoint only, so of the envelope only `tenant_id` is authenticated (it must
  equal the signed checkpoint's tenant).
- Tests: `services/ws3-indexer/test_evidence_v2.py` runs real WS-3 and WS-10 (memory bus, real Ed25519 key,
  real tile directory). Each tamper case fails with its own message, and each check is also removed by a
  source mutation in the test to show that test fails without it.

**Differences from the text above**

1. **Strict keys.** v2 is not "additive with optional fields": a v2 package with an unknown top-level, block,
   seal or checkpoint key fails. An extra field would otherwise be uncovered by any hash. Owner: accepted (a new
   field needs a schema bump).
2. **The manifest block is last and is not part of `package_id`.** It covers the envelope, the seal section and
   every block's `seal` object by sha256, and is chained like the other blocks. `package_id` is computed over
   the evidence blocks only, so a rebuild with new seal state (a pending leaf that became sealed) keeps the
   same id. The id names the evidence; the manifest and chain head name this build, so anything citing a
   package cites the chain head too. The manifest makes the envelope hashed (consistency), not signed. Owner:
   accepted.
3. **The API refuses a `mismatch` with 409**, like any other verification failure, and names the block. The
   package shows exactly which stored document no longer matches any sealed version. Consequence: a version
   WS-3 has written but whose receipt has not arrived yet (WS-10 down, or within the checkpoint interval) reads
   `mismatch` until the receipt arrives. This is an availability cost. Owner: keep the 409. Until WS-3 can tell
   the two causes apart, the 409 body (`detail`) and the console say "changed after sealing, or seal receipt
   pending; retry later", not "tamper evident". The next WP (below) lets the API answer "pending" only when
   WS-10 confirms it; anything else stays a 409 for tampering.
4. **`superseded` is stated by the package builder and is not signed.** Receipts are found by `doc_id` in
   `seal-receipts-*`. Someone who can write OpenSearch and deletes the newer receipt together with rolling the
   document back makes the older version read `sealed` (`test_known_limit_receipt_removed` pins this). Wider
   (external review of #335, F3): whoever holds the package file can relabel a `superseded` block `sealed`
   (drop `newest`, re-hash) and it passes; `test_store_tamper_and_rollback` pins this. Detecting a change still
   works; "is it the latest" is not proven, so `sealed` means "a version FENGARDE recorded", not "the newest".
   Owner: no code in WP-4; the limit stays stated here, in the claim row and in the verifier. Next WP (below).
   Path to yes: the signed checkpoint commits to a `doc_id` -> latest-leaf map root and the package carries a
   lookup proof. A `doc_id` index kept by WS-10 next to the tiles fixes only the builder side.
5. **Shared modules.** The read-only tile reader (`services/shared/seal_tiles.py`) and the trusted-key list
   (`services/shared/ed25519_trust.py`) moved to `services/shared/` so WS-3 and the verifier use the same code
   as WS-10 without importing WS-10. `fengarde-verify` loads them by file path; `cryptography` is an optional
   extra (`pip install -e ".[sealed]"`). Without it the verifier says the seals were not checked.
6. **Incident and graph blocks are not sealed.** WS-3 publishes leaves for events and alerts only (WP-3), so
   those blocks carry no `seal`. The manifest and chain cover them as in v1.

**Not built in WP-4 (each with its path to yes)**

| Item | Path to yes |
|---|---|
| Consistency proof between the package checkpoint and a later one | `fengarde-verify --later-checkpoint`; `shared/sealing.py` already generates and checks consistency proofs |
| Signed revocation list | a `revocations` file signed by the deployment key, read by `--trusted-keys-file` |
| Missing events: "leaf present" vs "no leaf" | look up receipts for each missing event id and list the leaf when one exists |
| Raw-leaf proof | WP-5 (raw leaves) |
| Changes made inside the checkpoint interval | not detectable by design; shorter interval, or WP-6/WP-7 anchoring |
| Live compose path (Docker) | the contract test runs WS-3 and WS-10 in one process; a live run of `make up` with the `seal-log` mount is open |
| "Is it the newest version" (difference 4), and "pending or tampered" for a 409 (difference 3) | **Next WP, an ADR-013 amendment:** a WS-10 per-document index holding each document's latest leaf and the hashes received but not yet checkpointed. With it the API answers "pending" only when WS-10 confirms the hash, and anything else stays a 409 for tampering. For offline files, the signed checkpoint commits to each document's latest version (a `doc_id` -> latest-leaf map root, with a lookup proof in the package) |

## Owner sign-off checklist

- [x] 1. Threat model and the four "what sealed means" properties accepted.
- [x] 2. Base design A + D approved; B and C as opt-ins (answer 5).
- [x] 3. Package v2 shape (per-block proofs, manifest block covering the envelope) approved.
- [x] 4. Key management (algorithm, storage, rotation, revocation, out-of-band distribution) approved, with one
  deployment key and per-tenant `key_id` plumbing (answer 2).
- [x] 5. Retention and erasure policy for leaves and sealed packages decided (answer 4).
- [x] 6. Migration rule (unsealed blocks reported, opt-in labelled backfill) approved (answer 6).
- [x] 7. Work package order: revised for the separate ws10-sealer (answer 1) as listed under "Work packages";
  WP-1 first. Each WP is its own PR with a deep review and the owner's per-PR merge OK.

## Status

Accepted 2026-12-03 (proposed 2026-12-02). No code, schema or eval file is changed by this document; the
planned sealing topics are added to `contracts/bus-topics.md` and marked as not produced yet. Implementation
starts with WP-1.
