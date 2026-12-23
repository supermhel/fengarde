# ADR 013: Sealing evidence at ingest (proving stored data is unchanged since arrival)

**Status:** Accepted (2026-12-03), with the owner's answers to the six open questions (see "Owner answers").
**Amendment 1** (accepted 2026-12-16, with the owner's answers): the newest version under the signature and a
WS-10 per-document index; see "Amendment 1" below. Built by WP-4b.
**Amendment 3** (proposed 2026-12-23, one owner question open, not reviewed, nothing built): signing the entries that
wait for a checkpoint; see "Amendment 3" below. (Amendment 2, compacting WS-10's map, is proposed in PR #358.)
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
| "Is it the newest version" (difference 4), and "pending or tampered" for a 409 (difference 3) | **Next WP, an ADR-013 amendment** (now "Amendment 1" below, WP-4b): a WS-10 per-document index holding each document's latest leaf and the hashes received but not yet checkpointed. With it the API answers "pending" only when WS-10 confirms the hash, and anything else stays a 409 for tampering. For offline files, the signed checkpoint commits to each document's latest version (a `doc_id` -> latest-leaf map root, with a lookup proof in the package) |

## Amendment 1: the newest version, signed (accepted 2026-12-16)

**Status:** accepted 2026-12-16 with the owner's answers ("Owner answers to Amendment 1" at the end of this
section). It follows the owner's decisions of 2026-12-16 on the WP-4 limit (differences 3 and 4 above) and
folds in the #335 review follow-ups F5, F6 and F7. Work package **WP-4b** below builds it, in one PR.

### What is wrong today

WP-4 seals content, not recency. Four concrete gaps, each pinned or reproduced:

| # | Gap | Who | Where |
|---|---|---|---|
| G1 | A rollback to an older sealed version reads `sealed` once the newer receipt is deleted from `seal-receipts-*` | OpenSearch writer | `test_known_limit_receipt_removed` |
| G2 | A `superseded` block relabelled `sealed` in the file (drop `newest`, re-hash) passes, exit 0 (#335 F3) | anyone holding the file | `test_evidence_v2.py`, KNOWN LIMIT at the relabel check |
| G3 | The receipts query takes at most 10,000 hits, sorted by `leaf_index` ascending, so the newest receipts are the ones cut: the current version reads `mismatch` (409) or a rolled-back one reads `sealed` (#335 F5) | no attacker needed: a busy document | `storage/opensearch.py`, `find_seal_receipts` |
| G4 | 20 forged checkpoints with a larger `tree_size` push the real ones out of `find_seal_checkpoints(limit=20)`, so every block reads `pending` (#335 F6) | OpenSearch writer | `evidence_seal._pick_checkpoint` |
| G5 | A version WS-3 wrote but whose receipt has not arrived reads `mismatch`, and the 409 cannot say whether that is tampering or lag (difference 3) | nobody (WS-10 down, or the checkpoint interval) | `triage_api.EVIDENCE_409_DETAIL` |
| G6 | `find_alerts` and `find_events` are not tenant-filtered: an incident that names another tenant's alert or event id puts that document's content in this tenant's package, marked `unsealed` (#335 F7, pre-existing) | whoever can make an incident name a foreign id (an OpenSearch writer, or a correlation bug) | `triage_api._build_incident_evidence` |

G1 to G5 share one cause: "which version is the newest" comes from OpenSearch or from the file, never from
WS-10 and never from anything signed.

### Threat model (changes only; the table under "Who can write what" stands)

| Actor | Can today | After this amendment |
|---|---|---|
| OpenSearch writer | G1, G4; delete receipts so a changed document reads `unsealed` | Recency, pending state and the checkpoint come from WS-10's own files, not OpenSearch. Deleting a receipt can only turn a rollback from `superseded` into a 409 (fails closed). For documents sealed before the index existed (below, `map_from`), today's limits remain unless the catch-up has run |
| Holder of a package file | G2 | A `sealed` block must carry a lookup proof against the signed map root; a relabel fails |
| Holder of an older, genuine package | Presents it as current | Unchanged: it passes as "newest as of checkpoint T", and the verifier prints T. Path to yes: `--later-checkpoint` plus a fresh lookup proof (not in WP-4b) |
| WS-10 down or lagging | G5: 409 that may be lag | A version WS-10 has received and fsynced reads `pending` (200; fails with a pinned key unless `--allow-unsealed`). A version WS-10 has not received is a 409, as decided: the API never infers "pending" from OpenSearch or from the document's own timestamps |
| Compromised WS-10, host admin | Sign anything; rewrite the local store | Unchanged (decision 1; the local-store warning) |

### Part 1: a per-document index kept by WS-10 (owner decision 1)

WS-10 already receives `doc_type`, `doc_id` and `doc_sha256` on `seal.leaves`, but keeps only the 32-byte leaf
hash. It will also keep, per tenant, in its store directory (the volume WS-3 mounts read-only):

- **`inputs`**: the leaf input of every leaf, in leaf order, so anyone with read access can recompute a leaf
  hash from it and check it against `leaves.bin`. A leaf WS-10 appends after the upgrade always has its input
  written in the same fsync as its hash.
- **The map** (Part 2): for each document, its newest leaf as of each checkpoint.
- Each checkpoint line in `checkpoints.jsonl` also records where that checkpoint's map root and its position
  in `inputs` are on disk. These are local pointers, not signed; a reader recomputes what it reads from them.

"Received but not yet checkpointed" is then exactly the `inputs` records at index >= the newest checkpoint's
`tree_size`. "The newest sealed leaf" is the map at the newest checkpoint. WS-3's evidence route reads both
through the read-only mount, the same way it reads tiles today. Per stored document (content hash `h`, the
newest checkpoint `C` whose root the tiles reproduce):

| WS-10 says (map at `C`, inputs after `C`) | Status | API |
|---|---|---|
| map entry with hash `h` | `sealed`, newest as of `C` | 200 |
| `h` among this document's inputs after `C` | `pending` (WS-10 has it, no checkpoint yet) | 200 |
| map entry with another hash, and `h` is an older leaf of this document (its leaf index found through a receipt, checked against the tiles) | `superseded` | 200 (CLI exit 3) |
| map entry with another hash, anything else | `mismatch` | 409, "changed after sealing" |
| no map entry, nothing after `C` | as WP-4 for leaves below `map_from` (Part 3); `unsealed` when no receipt exists | 200 / 409 as today |

The 409 text then splits: a `mismatch` reads "changed after sealing (WS-10 has no record of this version)",
and the console says so; the WP-4 wording "or seal receipt pending" goes, because a pending version no
longer reaches 409.

This also removes G3 and G4. The checkpoint is read from WS-10's `checkpoints.jsonl` (each line re-checked:
canonical body, tenant, size order, and its root against the tiles), so nothing in `seal-checkpoints-*` can
push it out (G4). Receipts are needed only to find an older version's leaf index for `superseded`, and are
then queried by `(doc_id, sha256)` pairs, newest first, so the cap no longer cuts the newest ones (G3). The
OpenSearch seal indices stay as they are (search, the console), but the evidence route no longer decides
anything from them alone.

### Part 2: the newest version under the signature (owner decision 2)

The signed checkpoint commits to each document's newest leaf, and a package carries a lookup proof per block,
so the offline verifier can tell `sealed` from `superseded` itself.

**Options compared** (D = documents in the tenant's log, which only grows: leaves are never pruned; K =
checkpoints signed since a block's leaf; B = leaves in one checkpoint, at most 10,000):

| | A. Sparse Merkle map keyed by document | B1. Per-checkpoint list of documents changed (delta) | B2. Per-checkpoint full latest-leaf list | C. Sorted Merkle tree rebuilt per checkpoint | D. Back-pointer to the previous version in each leaf |
|---|---|---|---|---|---|
| Checkpoint body grows by | 3 fields (`map_root`, `map_size`, `map_from`) | one root per delta | O(D) entries, or one root | 1 root | 0 |
| Proof per block | O(log D) hashes: about 25 at 30 M documents **[estimate]** | non-membership in every later delta: O(K log B). K is about 525,000 a year at one checkpoint a minute | O(log D) with a root | O(log D) | proves the past only |
| Verify cost per block | at most 256 + O(log D) hashes, bounded | grows with the package's age | bounded with a root | bounded | - |
| WS-10 work per checkpoint | O(B log D) hashes (only changed documents) | O(B log B) | O(D): every document, every minute | O(D) | 0 |
| WS-10 disk | about 2D live nodes, plus path copies until compaction | O(B) per checkpoint | O(D) per checkpoint | O(D) per kept snapshot | 0 |
| Detects G2 offline | yes | yes, at unbounded cost | yes | yes | **no**: nothing in a leaf can say "nothing came after me" |

B1 keeps WS-10 cheap but makes old packages expensive to verify (K is unbounded); B2 and C make every
checkpoint cost O(D), and D grows for as long as the log lives (at 10 events/s, about 2 leaves per event,
on the order of 300 M documents a year **[estimate]**). D does not solve the problem. **Choice: A.**

**The map (option A).**

- Key: `k = sha256(canonical(["fengarde.seal.mapkey.v1", tenant_id, doc_type, doc_id]))`, 256 bits.
- Value: the document's newest leaf below the checkpoint's `tree_size`, hashed as
  `v = sha256(canonical(["fengarde.seal.mapval.v1", leaf_index, doc_sha256]))`. "Newest" is the highest leaf
  index, the order WS-3 published the versions in (the WP-3 note). A re-sent older version that WS-3 really
  wrote again is a new leaf and becomes the newest, as it is in the store; one WS-10 deduplicates is not.
- Tree: a compact binary trie over the key bits, most significant bit first. An entry node is
  `sha256(0x02 || k || v)`, an inner node `sha256(0x03 || left || right)`, an empty subtree 32 zero bytes. A
  subtree holding one entry is that entry's node (collapsed), so the depth is about log2 D, not 256. The
  prefixes keep map nodes apart from the log's RFC 9162 nodes (0x00, 0x01). This is the shape of the Diem
  "Jellyfish" / compact sparse Merkle tree **[UNVERIFIED: no claim of byte compatibility with any of them]**.
- Lookup proof: the siblings from the entry up to the root, plus the end of the path: the entry itself
  (member), an empty subtree, or another entry whose key shares the prefix (non-member). The verifier
  recomputes the root and compares it with the signed `map_root`.
- **Checkpoint body v2** (`fengarde.seal.checkpoint.v2`): the v1 fields plus `map_root`, `map_size` and
  `map_from`. `map_from` is one more than the highest leaf index WS-10 holds no input for (0 when it holds
  every input). A block's leaf `L` is proven the newest as of the checkpoint exactly when `L >= map_from` and
  the map entry for its document is `(L, h)`. For `L < map_from` the map cannot exclude a newer version that
  sits in a leaf WS-10 has no input for.
- Storage: map nodes are written append-only, path-copied once per checkpoint, so each checkpoint keeps its
  own root and WS-3 can read the newest one while WS-10 writes the next. Older versions are only needed until
  no reader holds them; a compaction that rewrites only the live nodes keeps the file near 2D nodes.
  WP-4b measures the growth; compaction starts when a threshold below is crossed (owner answer 4).
- WS-10's start-up and background verify also re-hash every input against `leaves.bin` and replay the map,
  comparing each v2 checkpoint's signed `map_root`. That adds about O(N log D) hashes to the full verify
  (N leaves); measured: 70.8 s for 160,000 leaves and 200 checkpoints (owner answer 4 below).

### Part 3: migration of existing seals and packages

- **Logs.** WS-10 opens existing logs as today. v1 and v2 checkpoints coexist in one `checkpoints.jsonl`; the
  log verify accepts both schemes. The first v2 checkpoint after the upgrade has `map_from` = the log size at
  the upgrade, because older leaves have no stored input.
- **Catch-up (opt-in, gap-free; owner answer 2).** A one-shot WS-3 command reads `seal-receipts-*` and
  publishes the receipts below `map_from` on a new topic `seal.catchup` (`{v: 1, tenant_id, leaf_index,
  doc_type, doc_id, doc_sha256}`), newest leaf first. WS-10 records an input only if its leaf hash equals
  `leaves.bin` at that index, so a forged or edited receipt is refused; WS-10 still has no OpenSearch
  access. The receipts come from OpenSearch, so a deleted newer receipt would otherwise bake a rollback into
  the signed map: the map would name the older version as the newest. So `map_from` may only move back past
  a leaf when every leaf from there up to the current map start is matched by a verified receipt preimage.
  WS-10 takes a catch-up record only for leaf `frontier - 1`, where `frontier` is the lowest leaf it holds
  an unbroken run of inputs from; one unmatched leaf stops the catch-up there, and the documents below it
  keep today's limits. The next checkpoint applies the newly covered run to the map (an older leaf never
  replaces a newer entry) and signs the lower `map_from`; `map_from: 0` once every leaf is covered. A test
  deletes a newer receipt before the catch-up and checks that no map entry names the older version.
- **Packages.** WS-3 builds `fengarde.evidence-package.v3` when the checkpoint it cites is v2, and v2 (as
  today) when it is v1. v2 files already exported stay verifiable as v2.
- **Bus contract.** `seal.checkpoints` gains `map_root`, `map_size`, `map_from` and `scheme` (WS-3 stores
  them). `seal.catchup` is added as planned. `seal.receipts` is unchanged.

### Part 4: verifier v2 to v3

| Package | fengarde-verify v2 (today) | fengarde-verify v3 |
|---|---|---|
| v1 | as today (chain only; fails with a pinned key) | the same |
| v2 | as today, with the G2 limit | the same checks; every sealed block is "newest not proven (v2 package)", which with a pinned key fails unless `--allow-unsealed` (owner answer 3a) |
| v3 | "unknown schema", exit 1: fails closed, never a silent pass. Users upgrade `fengarde-verify` | below |

v3 per block, with a pinned key:

- `sealed`: the inclusion proof as in v2, and the lookup proof gives exactly `(L, h)` under the signed
  `map_root`. If the signed map names a newer leaf, the file was edited: FAIL, exit 1, naming the newer leaf
  (owner answer 3b). For `L < map_from` (no map entry): "newest not proven (sealed before the per-document
  index)", which with a pinned key fails unless `--allow-unsealed` (owner answer 3a).
- `superseded`: the block's own inclusion proof, and the lookup proof gives `(L', h')` with `L' > L` and
  `h' != h`; the newer version's inclusion proof is kept, as in v2. Exit 3, as today.
- `pending`, `unsealed`, `mismatch`: as v2.
- Strict keys stay (difference 1): a v3 block without its lookup proof fails.

What a PASS then says: "these blocks equal what FENGARDE recorded, and each is the newest version FENGARDE
had recorded of its document as of checkpoint T (signed with key K)". It still does not say the newest
**now**: a package built before a later change carries an older T. The verifier prints T in the headline.

### F7 (pre-existing): another tenant's documents

`_build_incident_evidence` keeps only the alerts and events whose `tenant_id` is the incident's tenant. A
member id of another tenant gets no block: an event shows in `missing_events` as it does when it aged out,
and an alert stays visible as a member id in the incident block without an alert block. No content of
another tenant enters the package. This closes a cross-tenant read, not only a verification gap.

### WP-4b

| Item | Where |
|---|---|
| Map, lookup proofs, checkpoint body v2, entry and inner node hashing (pure, no I/O) | `services/shared/sealing.py` (or a sibling `seal_map.py`) |
| `inputs`, the on-disk map, checkpoint v2 signing, verify and reopen of both | `services/ws10-sealer/` |
| `seal.catchup` consumer, gap-free (owner answer 2), and the WS-3 catch-up command | `services/ws10-sealer/service.py`, `services/ws3-indexer/seal_catchup.py` |
| Read-only reader for `checkpoints.jsonl`, `inputs` and the map | `services/shared/seal_tiles.py` |
| Planner on WS-10's files (G1, G3, G4, G5), receipts by `(doc_id, sha256)` newest first | `services/ws3-indexer/evidence_seal.py`, `storage/*` |
| Package v3, 409 text split, F7 | `evidence_package.py`, `triage_api.py`, console strings |
| fengarde-verify v3 | `tools/verify_evidence.py` |
| Tests that fail on today's code: G2 relabel fails, G1 rollback with the newer receipt deleted reads superseded (not sealed) and with every receipt deleted is a 409, G3 with more than 10,000 receipts, G4 with forged larger checkpoints, G5 pending only when WS-10 has the input, G6 foreign id gives no block; plus a source-mutation sweep over every new check. **Built (WP-4b PR):** each probe fails on main at 2d213274 and passes on the branch | `test_evidence_v2.py`, `services/ws10-sealer/test_seal_index.py` |
| Claim row `evidence-tamper-evident`: moved only to what the tests prove | `docs/claims.yml` |

### What stays out, each with its path to yes

| Item | Path to yes |
|---|---|
| "Newest now", not "newest as of T" | `--later-checkpoint` with a consistency proof and a fresh lookup proof |
| Documents sealed only below `map_from` keep the WP-4 limits | the catch-up (owner answer 2); a deleted receipt stops it, and the gap is stated |
| Live compose run | the L1 lane with the `seal-log` mount |
| Host admin, compromised WS-10 | WP-6, WP-7 (unchanged) |

### Owner answers to Amendment 1 (2026-12-16, relayed by the coordinator)

1. **Commitment: option A.** A sparse Merkle map keyed by tenant, document type and document id; its
   `map_root`, `map_size` and `map_from` are signed in checkpoint v2.
2. **Catch-up: opt-in, and gap-free.** As in Part 3: `map_from` moves back past a leaf only when every leaf
   from there to the current map start is matched by a verified receipt preimage; one unmatched leaf stops
   it there, and the documents below keep today's limits. A test deletes a newer receipt before the
   catch-up and must not produce a map entry that names the older version.
3. **Verifier defaults with a pinned key.** (a) A block whose newest version is not proven (a v2 package, or
   a leaf below `map_from`) fails unless `--allow-unsealed` is given. (b) A v3 block stated `sealed` while the
   signed map names a newer version fails, exit 1.
4. **Map growth: measure in WP-4b against thresholds written here now.** Compaction work starts when either
   is crossed:

   | Threshold | Value | Measured by |
   |---|---|---|
   | `map.bin` size per tenant | above **1 GB** | the file size; the WS-10 metric `map_bytes` |
   | Time to cut one checkpoint at the projected one-year document count | above **1 s** | `test_seal_index.py --bench` |

   The owner's numbers are kept. **Measured in WP-4b** (`python services/ws10-sealer/test_seal_index.py
   --bench 120000`, one Windows laptop, Python 3.13, local SSD; one run, so the numbers are a scale, not a
   benchmark; two runs): 120,000 documents in 200 checkpoints of 800 leaves each (600 new documents and 200 new
   versions of older ones: about 13 leaves a second at one checkpoint a minute).

   | Measured | Value |
   |---|---|
   | `map.bin` | 113.3 MB, 944 bytes per document; the live map is about 19.4 MB of it (2 records of 81 bytes per document) |
   | Growth at that rate | about **816 MB a day**: the **1 GB threshold is crossed after about 1.2 days** |
   | Time to cut one checkpoint (800 changed documents, 120,000 in the map) | median 436 to 438 ms; max 946 ms in one run, **1,394 ms** in the other |
   | Full open of the log (re-hash every input, replay all 200 checkpoints' maps) | 70.8 s for 160,000 leaves |
   | Not in the figures above: `inputs.log` | a full copy of every leaf input, about 100 to 150 bytes per leaf (about 110 to 170 MB a day at that rate), on top of `map.bin`; it grows with the log like `leaves.bin` and is not reclaimed by map compaction (review of #340, N1) |

   **Both thresholds are crossed by measurement, so compaction work starts** (owner answer 4). The size
   threshold is crossed after about a day. The time threshold is crossed already at 120,000 documents in the
   worst checkpoint, and the median is expected to cross it at the projected one-year count (about 400
   million documents at this rate): the time grows with the documents changed per checkpoint times log2 of
   the map size, and log2 grows from 17 to about 29. The full open's replay grows with every checkpoint ever
   cut; the fast open (owner decision 2026-12-15) keeps start-up short, but the background verify inherits
   the cost, so compaction also needs a replay that starts from a verified compacted map.
   The growth comes from path copies: each checkpoint appends a new copy of the path of every document it
   changes, so earlier checkpoints stay readable for replay. Compaction cannot shrink the live part (2
   records per document); that part is disk sizing, like `leaves.bin`, and WS-10's INTERFACE.md states it.
   **Owner decision (2026-12-16): WP-4b is reviewed and merged on its own merits; compaction is the next work
   package, and no release is tagged until compaction lands.** Until then `map_bytes` (the largest tenant's
   `map.bin`, in bytes) is reported on WS-10's `/metrics` so an operator sees the growth (about 816 MB a day
   at the measured rate).

## Amendment 3 (proposed): signing the entries that wait for a checkpoint

**Status:** proposed 2026-12-23, **not accepted**. Nothing is built and no claim changes. The owner decided that WS-10
signs its waiting entries too, in a PR and a security review of their own, and that this blocks the next release. It
lands before step 2 of Amendment 2 (compacting the map; PR #358, also proposed).

### In short

- After each batch WS-10 signs one small **tail record**: how many leaves the log holds, their root, and where the
  input files end. It goes to disk after the batch and before the receipts and the ack.
- A start compares the files with the record. Entries that changed or are gone: the start is refused. Entries past the
  record were never acknowledged: they are set aside, and their messages come again.
- A log without a record is refused too, so a deleted record does not pass as an old store. An existing store needs one
  command after the upgrade (the owner question at the end).
- Cost on the test machine: about 3 ms more per batch. Checkpoints, packages and `fengarde-verify` do not change.
- **Not stopped:** an earlier state of the directory put back with its record, and a host admin with the key.

### What is wrong today

A checkpoint signs the log about every 60 s or 10,000 leaves. Until then nothing signed says what the waiting entries
were. A running WS-10 remembers what it fsynced (`log_store.Held`, #355); a new process has nothing to compare with and
takes the waiting entries as they stand on disk (INTERFACE.md, "Not seen"). The same holds for files that somebody put
into the directory of a tenant that has no open log yet: the tenant's first message opens them, and the next checkpoint
signs them. This needs write access to the store, which the storage warning excludes, so no claim is broken.

### Threat model (changes only)

| Actor | Today | After this amendment |
|---|---|---|
| Writer on the store, without the key | A change to waiting entries made while WS-10 is stopped, or not noticed before it stops, is signed later | The start is refused. The same for removed entries, a removed or edited record, and a record of another tenant |
| The same, files placed for a tenant without an open log | Opened by the first message and signed | At a start: refused, no valid record. While WS-10 runs: the first message may only create a log; one that is already there is refused, with `HALT`, because it could hold an old record that is valid |
| The same, putting back an earlier state **with its record** | Opens, hides everything since | **Not stopped.** Changed content does not get signed this way, but acknowledged entries can disappear (Part 4) |
| Compromised WS-10, or host admin with the key | Sign anything | Unchanged |
| OpenSearch writer, holder of a package | - | Unchanged: neither sees the record |

### Part 1: what is signed

The signed bytes are the tag `fengarde.seal.tail.v1`, a zero byte, and this canonical JSON:

| Field | Meaning |
|---|---|
| `tenant_id`, `store`, `key_id` | As in a checkpoint |
| `seq` | Counts the records of this log; tells the newer of two |
| `size`, `root_hash` | The leaves of the whole log, and their RFC 9162 root |
| `inputs_bytes`, `catchup_bytes`, `last_gap` | Where `inputs.log` and `catchup.log` end, and the highest leaf stored without its input |

The root fixes every leaf, and a leaf's hash fixes its input line. The numbers say what no hash shows: a line dropped,
added or turned into a gap. These are exactly the values of `Held`: the record is `Held`, signed and on disk.

- **Key:** the deployment key, through the same key map, production allow-list and test-signer guard as checkpoints.
  After a rotation the retired public key must be listed, as for old checkpoints. A signing service over the network
  (not built) would add its delay to every batch; since the record names its key, it could then use a local key of its
  own without a new format.
- **It cannot pass as a checkpoint:** a checkpoint body is JSON and starts with `{`, a record starts with the tag.
  Every check, `fengarde-verify` included, rebuilds the checkpoint body from its fields under a checkpoint scheme, so
  no field value gives the bytes of a record. The other way round, a checkpoint signature fails on a record.
- **It cannot be reused:** the tenant and the store kind are signed, and the root covers the log from leaf 0. A record
  fits only a log of the same tenant with exactly the same leaves and lines: a state of that log.
- **It is not evidence.** It says what WS-10 had stored, not that the log was verified. It is never published.

### Part 2: when it is written

`tail.sig` has a fixed size of 8 KB: two slots of 4,096 bytes, each with one record (about 500 bytes) and its
signature. A new record goes into the slot that does **not** hold the last good one. The file is created with its first
record before the log's first leaf, stays open with the log, and never grows. Per batch:

1. append the inputs, the leaves and the nodes (as today);
2. fsync `inputs.log`, then `leaves.bin` (as today);
3. **sign the record, write it, fsync it;** only then set `held`, and `durable_size` after it;
4. publish the receipts, then ack (as today).

Catch-up lines get a record after their own fsync, before they are acked. A record never says more than what is
fsynced, and a checkpoint, which syncs first, never covers more than the record.

| Crash | On disk | The next start |
|---|---|---|
| In step 1 or 2, or before step 3 | The record says the state before the batch; the files may be longer, torn, or filled with anything past it | Sets aside what lies past the record. The batch was not acked, so it comes again |
| While the record is written | That slot is torn, the other one is whole | The same |
| After step 3, before the ack | The record equals the files | Opens. The messages come again, are found as duplicates, and their receipts go out |
| During a start | As before that start | The same start again |
| While a new log is created | No leaf and no checkpoint | The creation is finished |

Two rules that are easy to miss:

- **A start writes the record it accepted again, byte for byte, into its own slot and fsyncs it.** After a failed fsync
  the page cache can show a record that never reached the disk. Writing the same bytes cannot damage a good one.
- **After a failed write or fsync of the record, the reopen first writes a record of what `Held` says, then cuts the
  files.** The other way round, a crash in between leaves a record that says more than the files: refused.

**Checked with a model, not with the product:** a scratch script ran 40,000 random sequences of batches, kills, power
cuts (any prefix of a file's unsynced writes survives) and failed fsyncs whose data is lost although later ones
succeed. No start was refused and no acked entry was lost. Without any one of these rules it fails: record after the
leaves' fsync, ack after the record, two slots, and the two rules above. The first draft wrote a new record into the
other slot at a start; the model showed that this can lose both. The model has no checkpoints and no catch-up lines.

**Windows and Linux.** The slot is overwritten in place, so no directory entry and no file size changes, and a power
cut cannot bring back an older file. A drive that damages neighbouring sectors when it loses power could hit both slots
**[UNVERIFIED]**; the start then refuses. Creating the file has today's Windows limit (a directory cannot be fsynced).

### Part 3: what a start does

It takes the valid record with the higher `seq`. Valid means: canonical, this tenant, this store kind, signed by a
trusted key.

| Record | Files | Start |
|---|---|---|
| Valid | Exactly what it says | Opens |
| Valid | What it says, and more (record older than the files) | Moves the rest to `*.torn-<ns>`, logs and counts it (`tail_cut_leaves`), opens |
| Valid | Fewer leaves or lines (record newer than the files), or a difference inside | **Refused** |
| Valid, but covers less than the newest checkpoint | Any | **Refused:** no crash leaves this |
| One slot empty or not valid | Any | The other one counts, as above |
| Missing, or no valid slot | No leaf and no checkpoint | A new log: created |
| Missing, or no valid slot | Leaves or checkpoints | **Refused.** The message names both causes, an upgrade or a removed record |

Refused means: nothing on disk is changed and WS-10 does not start (exit 2), for any tenant, as with every log that
does not verify today. It needs no `HALT`: the record stays, so every later start refuses too.

**Migration.** `main.py --accept-unsigned` lists every log without a record: its leaves, how many wait for a
checkpoint, and the time of the last one. With `--yes` it makes the checks a start makes today and writes the first
record. What waited is then accepted as it stands, once. With `--tenant ID` it does the same for one log whose record
does not fit, after an incident when the original files are lost; the old record is kept beside it. It needs the key
and the store lock, and refuses while `HALT` exists.

**Going back to an older WS-10.** An older version would append without a record, and a later start of the new one
would cut those acked entries. So checkpoint lines get `tail: 1` in their unsigned `local` object, and the first one is
due as soon as the log has passed its verify. An older WS-10 refuses a line with a key it does not know. This guards
against mistakes, not against an attacker, who could remove it: the table above does not rely on it.

### Part 4: what it cannot stop

- **An earlier state, put back with its record,** opens cleanly: the whole directory, or the files cut to a record that
  was true once. Entries since then are gone, and nothing on this disk says so. If the newest version of a document was
  among them, the next checkpoint names its **older** version as the newest. Only the receipts in OpenSearch tell.
- `tail.sig` itself holds the record before the last, so the last batch (at most 500 leaves or 1,000 catch-up lines)
  can be lost this way without an older copy. The start logs what it cuts.
- A tenant directory that is removed completely looks like a new tenant.
- **A host admin with the key** can sign any record and any checkpoint.
- Changes made before the first record of an upgraded store, and entries that never reached WS-10.

The storage warning stays word for word.

### Cost, measured

Scratch scripts (not committed) on one Windows laptop (i5-8365U, NVMe SSD, NTFS, Python 3.13, `cryptography` 49, not
the pinned 51), 2026-12-23, on cfb4eb34, with the real `Sealer` and `Ed25519Signer`, without the bus. Other work ran at
the same time. Two runs of 200 batches per size; a range gives both runs. Redis hands over at most 100 messages per
read, redeliveries up to 500.

| Leaves in the batch | Batch today, median | Record (sign, write, fsync), median | Record, worst | Leaves a second, today | With the record |
|---|---|---|---|---|---|
| 1 | 9.9 to 11.6 ms | 2.7 to 2.8 ms | 19.2 ms | 79 to 95 | 61 to 74 |
| 13 | 10.9 ms | 2.7 ms | 10.5 ms | 1,111 to 1,135 | 870 to 903 |
| 100 | 15.7 to 16.6 ms | 2.9 to 3.0 ms | 13.6 ms | 5,933 to 6,006 | 4,989 to 5,008 |
| 500 | 26.1 to 27.0 ms | 2.7 to 2.8 ms | 16.6 ms | 18,206 to 18,681 | 16,316 to 16,861 |

- **Signing is 0.2 ms of it** (median; worst 7.2 ms), the fsync is the rest. A check at a start takes 0.2 ms too.
- While one batch is written, the next one fills up, so a low rate has small batches and a high rate full ones. 5,000
  leaves a second is far above the 13 of Amendment 1, and above the about 200 that 100 events a second make.
- **The file must stay open.** Opening it for each record took 5 to 17 ms, depending on the run. Keeping WS-10's other
  files open too saved about 5 ms per batch of 100 (nothing at 13), more than the record costs: a possible follow-up.
- **Linux is [UNVERIFIED]**: not run for this proposal. Step 3 measures it.
- **Recommendation: sign every batch.**

### Effect on the rest

- **Packages, `fengarde-verify`, bus messages, signed checkpoints:** none.
- **WS-3's reader:** none. It does not open `tail.sig`, ignores the new `local` key, and `pending` means what it did.
- **`Held`:** stays. A running WS-10 trusts its memory more than the record. After a refused reopen, the record on disk
  now makes a later start refuse as well, also when `HALT` could not be written.
- **Fast open:** reads the waiting leaves and lines only up to the record, compares, and cuts what lies past it itself.
  A torn leaf or input line no longer forces the full open, which can take over an hour after a year **[estimate]**.
- **Deferred verify:** unchanged; nothing is signed as a checkpoint before it passes. Records are signed before it: the
  start has compared the tree with a signed root, and each new record adds only what this process appended.
- **Backups:** a copy made while WS-10 runs can mix moments; a start then refuses it or cuts its last entries. Copy a
  snapshot, or stop WS-10.
- **Amendment 2:** both add keys to `local`; its step 2 extends the list that `tail` starts. Its steps 4 and 5 build on
  the start above. A map update computed outside the lock (step 6) keeps the rule that a checkpoint never covers more
  than the record. It deletes only map files, so it never touches `tail.sig`.

### Options compared

| | Per batch | Why not |
|---|---|---|
| **1. Ed25519 record, two slots, every batch (recommended)** | about 3 ms | - |
| 2. A keyed MAC instead of the signature | 0.05 instead of 0.2 ms, the same fsync | Saves 5% and needs a second secret; the record can no longer be checked with the public key |
| 3. Sign at most every n ms and hold the acks back | Fewer fsyncs at a high rate | Batches already fill up by themselves. Every receipt waits up to n ms longer |
| 4. Write the record as a line of `inputs.log` | No extra fsync | The file is never pruned and would grow with every batch; WS-3 and the compaction read it; after a crash the leaves have to be rebuilt from it |
| 5. Replace the file each time (new file, then rename) | 7 to 8 ms, on Linux a directory fsync on top | Leaves no older record, but on Windows a power cut can bring one back **after** the ack |
| 6. A real checkpoint for every batch | About 0.5 ms per document for the map update, so 50 ms at 100 **[estimate from Amendment 1]** | Too slow, and a line, path copies and a bus message per batch |
| 7. A marker in the signed checkpoint, so that old stores need no command | - | A new checkpoint scheme: every `fengarde-verify` would have to be upgraded. An unsigned marker can be removed |

### Three smaller findings (step 1)

Confirmed on cfb4eb34 with synthetic data, the third by reading the code:

1. `log_store._index_replay` turns every `OSError` into an integrity error, so one read error on `inputs.log` during a
   reopen stops the service. Fix: an I/O error stays one, the reopen is retried and the comparison kept, as for
   `leaves.bin`. A missing file stays a verdict.
2. A failed first write of the `tenant` file leaves an empty file, and every later start is refused. Fix: write it
   under another name, then rename. An empty one in a directory without leaves and checkpoints is replaced.
3. `sync` sets `durable_size` before `held`. After an exception in between, a leaf counts as durable that a later
   reopen would cut. Fix: `held` first.

### Test plan

| Test | How |
|---|---|
| Crash at each step | A child process exits hard at each point of Part 2, and the record write is cut at every byte. The next start opens, every acked leaf is there with its input, redelivery gives each leaf once |
| Failed writes | An error at each write and fsync, and again during the reopen, then a crash. No start is refused |
| Every row of Part 3 | Both opens (fast and full), with and without a checkpoint, with catch-up lines and with a gap. A refused store is byte for byte as before |
| Tampering while stopped | A changed, removed, added, reordered leaf with its line; a line turned into a gap and back; a changed `#from`; a record from another tenant or an unknown key; both slots damaged. Refused each time |
| Not a checkpoint | A record's signature in a checkpoint line, a bus message and a package, and a checkpoint's in a record: refused each time |
| First message | Files placed before the start and while WS-10 runs, with and without a valid record |
| Migration | A store written by cfb4eb34: refused, listed, accepted, sealed; then an older WS-10 refuses it |
| Known limit, pinned | An earlier state with its record opens. The pinned test of today (checkpoint and leaves removed) becomes a refusal |
| Every check is needed | One source mutation per check: signature, tag, tenant, store, root, size, each of the three numbers, not older than the checkpoint, missing record, first message; and per ordering rule of Part 2. A test must fail for each |

**Pass criteria:** all of the above on Linux in the gate, the file tests also on Windows; packages exported before the
change verify after it, and `fengarde-verify` is not touched; 1,000 batches of 100 on an idle machine: record at most 5
ms median and 50 ms worst; the start of a log of a million leaves with 10,000 waiting takes at most 2 s, also after a
crash in the middle of a batch.

### Steps, each its own PR

| Step | Scope | Size |
|---|---|---|
| 1 | The three findings, and: a tenant's first message may only create a log (a retried reopen is not one). No format change | S |
| 2 | The record: signed bytes, slots, choosing the newer one. A pure module with tests, not used yet | S |
| 3 | Writing it, both opens, the reopen, `--accept-unsigned`, `tail: 1`, metrics, `INTERFACE.md`, the crash and tamper tests, the measured numbers. **Security review.** In one PR: writing without checking protects nothing | L |

All three come before the release and before step 2 of Amendment 2.

### What stays out, each with its path to yes

| Item | Path to yes |
|---|---|
| An earlier state put back with its record | A copy of the newest record on another volume (a setting, small) notices a restored store as long as only one of the two is restored. Against a host admin: WP-6, WP-7 |
| Entries lost that way, listed | A command that compares WS-3's receipts with the log's size |
| Host admin, compromised WS-10 | WP-6, WP-7 (unchanged) |

### Owner question

**What should happen at the first start after the upgrade, when an existing store has no record yet?** No tagged
release runs WS-10 (v0.13.0 holds only its library), so this concerns installations from `main`.

- (a) *Refuse, until the operator runs one command.* It shows how many entries wait and accepts them once. A record
  missing later always means that something is wrong.
- (b) *Accept by itself, with an error in the log.* No work at the upgrade. But whoever removes the record then gets
  the same treatment: the gap stays open for anyone who can write to the store.
- (c) *Start over:* move old stores aside. Nothing unsigned is accepted, but the documents sealed so far lose their
  proofs for new packages.

Recommendation: (a). Consequence: after the upgrade sealing stands still until somebody runs the command. New documents
wait on the bus and are sealed afterwards. The upgrade notes have to say it at the top.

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
