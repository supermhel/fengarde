# Changelog

All notable changes to FENGARDE will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.13.0] - 2026-12-04

_Headline: a hardened profile that CI boots and checks live on every PR; sender identity by credential,
with per-sender tokens and a signed sender id (ws1 -> WS-2); the evidence-sealing library and sealer
core (library and core only, not wired into the pipeline); retention for every WS-3 index (policies
installed; deletion not yet exercised); and outsider tooling to check the project without trusting it.
Every entry below says how it is proven and what it does not cover._

- **Proven live in CI:** the hardened profile, per-sender tokens and the signed sender id on the accept
  path. CI job `hardened-boot` issues two senders, indexes an event with `siem.sender.auth.id` (for
  example run 47371641427 on #283's head) and finds shared-token events unstamped. The refusal of
  forged or moved sender ids is proven zero-infra only (`test_sender_stamp.py`,
  `test_sender_trust_s2.py`).
- **Not wired:** ADR-013 sealing (`services/shared/sealing.py`, `services/ws10-sealer/`) has no bus
  topic, no `main.py`, no Dockerfile and no compose entry. Claim row `evidence-tamper-evident` stays
  NOT TESTED.
- **Synthetic:** the causal-key numbers (twin, seed 7) are synthetic, not a field measurement.
- **Measured, did not pass:**
  - **AI triage (#249):** with llama3.1:8b it got 7 and 9 of 54 in two runs, and called 35 and 38 of
    the 44 attacks benign. Register rows `why-ai-quality` and `cap-ai-triage` stay FAIL.
  - **`make demo` (#250):** the first alert came 78 s and 85 s after `compose up`, against the README's
    30-60 s. Row `try-make-demo` stays FAIL. #255 corrected the third run's stall, which was caused by
    the timing script, but the row is unchanged.

### Also in this release (no entry at merge time)

- #249: AI triage eval run with llama3.1:8b, recorded as FAIL against the bar.
- #250: L1 live-stack proof on 2026-12-02 (`cap-chaos` PASS, `try-make-demo` FAIL); #255 corrected the
  third-run stall (it was the timing script).
- #252: fresh-clone run. The README's full path took about 18 minutes, not ten; the stack part alone
  took 8.9 minutes. It also fixed the check and tour bugs it found.
- #253: README Prometheus panel row moved to Works.
- #254: LLM eval runs record git HEAD, a dirty flag and argv.
- #244: ADR-013 (evidence sealing at ingest) accepted.
- #240: lab demo scenario re-recorded on a live stack.
- #263: CI capacity envelope on a GitHub runner (S4; runner numbers, not server hardware).
- #219: README causal claim qualified per ADR-012.

### Upgrade notes

- **From v0.12.0 (no hardened profile at that tag):** `infra/docker-compose.hardened.yml` is new in
  this release, so for a v0.12.0 install the hardened profile is a fresh setup, not an upgrade. Write
  the secrets with `python tools/hardened_env.py --write` and start with `make up-hardened` on fresh
  volumes or under a new compose project. The volume guard refuses the demo-profile volumes a v0.12.0
  stack left behind. **Do not set `FENGARDE_ADOPT_VOLUMES=hardened` for them:** adopting demo data
  defeats the guard. The three bullets marked "main between releases", and step 5, apply only to
  installs that ran the hardened profile from `main` before this tag.
- **Breaks (main between releases; existing `infra/hardened.env`):** the profile now requires
  `FENGARDE_SENDER_AUTH_KEY` (passed to ws1 and ws2-normalization only, required even with no senders)
  and `OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD` (S3b a). A file written before these changes refuses to
  render, and `tools/hardened_env.py` never overwrites it. Append the missing lines, for example
  `echo "FENGARDE_SENDER_AUTH_KEY=$(openssl rand -hex 24)" >> infra/hardened.env` (the same form works
  for the cookie key). `FENGARDE_INGEST_SENDER_TOKENS` is optional: empty means shared-token ingest
  only. Add senders with `python tools/hardened_env.py --add-sender <id>`. `make check-surfaces` names
  anything still missing.
- **Breaks (per-sender tokens outside the hardened profile):** an install that sets
  `FENGARDE_INGEST_SENDER_TOKENS_FILE` must also set `FENGARDE_SENDER_AUTH_KEY` (at least 32
  characters, 8 of them distinct, the same value in ws1 and ws2-normalization). Without it ws1 exits
  with status 2. If the key is missing or different in WS-2, keys stay `asserted`. Installs without
  per-sender tokens need nothing.
- **Breaks (main between releases; hardened volumes from before the volume guard):** the guard refuses
  data volumes it did not mark. For volumes from a hardened run made before S3b, start once with
  `FENGARDE_ADOPT_VOLUMES=hardened` (command line only). Demo-marked volumes are never adopted.
- **Changed (main between releases; secrets starting with `-`):** generated secrets now start with a letter or digit. An
  existing env file whose Dashboards password starts with `-` keeps Dashboards from starting, and
  `check_open_surfaces --strict` reports it as OPEN `dashboards-password-option`. Fix it on a running
  stack with
  `python tools/rotate_hardened.py --env-file infra/hardened.env --only OPENSEARCH_DASHBOARDS_PASSWORD`.
  On a stack that never started, write a fresh file with `tools/hardened_env.py --write`.
- **Changed (keys and ids):**
  - a host-less flow from a token-authenticated sender is now keyed by sender, so an incident that spans
    the upgrade does not key-link on such a flow;
  - under a per-sender token with an idempotency key the `ingest_id` changes, so drain or finish
    in-flight retries before upgrading, or the accepted part of a batch resent afterwards is indexed
    twice;
  - `FENGARDE_WS1_DIRECT` is retired: it is ignored and a warning is logged.
- **Migrates (manual, optional, S7b index layout):** new `entities` and `incident-graphs` ids go into
  day buckets (`entities-<YYYY.MM.DD>`) under a 365-day ISM policy. The existing flat `entities[-<tenant>]`
  and `incident-graphs[-<tenant>]` indices are still read and updated, but no policy matches them, so
  they never expire. `docs/sizing.md` ("Migrating the older flat indices") gives three options: leave
  them, reindex them into today's bucket, or delete them. Take a snapshot first; the reindex and delete
  steps have not been rehearsed on a live cluster.
- **New dependency (contributors):** `services/ws10-sealer` needs `cryptography==51.0.0` (with
  `cffi==2.1.1` and `pycparser==3.12`, hash-pinned in `services/ws10-sealer/requirements.txt`). The gate
  runs its tests, so install that file before `make test`. No running service uses it: ws10 has no
  Dockerfile and is not in compose.
- **New required check (contributors):** `hardened-boot` is now one of the 9 required status checks
  in branch protection on `main`, so every PR must boot the hardened profile and pass the live check.
- **Steps:**
  1. Back up (`tools/backup.py`, `docs/upgrade.md`).
  2. Finish in-flight HTTP ingest retries.
  3. Stop the stack with `docker compose ... down`. Never use `-v` or `make down`.
  4. `git checkout v0.13.0`.
  5. Hardened profile, main between releases only: update `infra/hardened.env` as above and run
     `make check-surfaces`. From v0.12.0, follow the first bullet instead.
  6. Start with `make up-hardened`, or `docker compose ... up -d --build`.
  7. Hardened profile only: check with
     `python tools/hardened_live_check.py --env-file infra/hardened.env`.
- **Rollback:** stop with `down` (no `-v`), check out v0.12.0 and start. v0.12.0's compose files ignore
  the extra env lines. v0.12.0 looks entities and graphs up by wildcard (`entities*`,
  `incident-graphs*`), so it still finds day-bucketed records, but it writes updates to the flat index.
  An id updated after a rollback can therefore end up in two indices. This was not tested; restore
  from the backup for a clean rollback.

### Added

- Hardened profile: per-sender HTTP ingest tokens (roadmap S3b item h). `tools/hardened_env.py --add-sender <id>`
  issues a token into `infra/hardened.env` and prints the id only; `--revoke-sender <id>` removes it. Both rewrite
  the env file owner-only. A one-shot `ingest-sender-tokens` service is the only container that receives the
  tokens; it has no network, checks every pair first (the tool's id and token rules, a subset of ws1's; no id or
  token twice) and on a bad list exits 1 without touching the file; compose then does not start ws1, so
  `check_open_surfaces --strict` (run by `make up-hardened` before compose) applies the same rules and reports a bad
  list as OPEN `sender-tokens`. It writes ws1's tokens file (uid 10001, mode 0400) into a named volume that ws1 mounts read-only, and `make up-hardened`
  re-renders it and restarts ws1 when the list changed. `tools/test_sender_tokens_hardened.py` (gate and the
  Windows env-file job) checks that no other container gets a token, also through `docker compose config`, the add
  and revoke rules, that tool, renderer, strict check and ws1 agree on the rules, and runs the renderer with `sh` on
  good and bad lists. Live run by hand on 2026-12-04
  (`docs/hardened-profile.md`): sender token 200 with `siem.sender.auth.id` indexed, revoked token 401, shared
  token unaffected. CI job `hardened-boot` now issues two senders and `tools/hardened_live_check.py` checks them on
  the running stack: tokens file `10001:999` `0400` with one line per sender, no token list in ws1's environment,
  only the renderer holds a token (`docker inspect`), the sender's token 200 with `siem.sender.auth.id` indexed,
  shared-token events without one (`tools/test_hardened_live_check.py` proves each of these checks can fail). Not
  covered yet: revoking on a running stack in CI, and rotation by `make rotate-hardened`.

### Changed

- **Changelog entries are now fragments.** A PR adds `changelog.d/<pr-or-branch>.<type>.md` and no longer edits
  `CHANGELOG.md`, so merges stop putting every other open PR into conflict. `tools/changelog.py --check` runs in the
  gate, `--build <version>` folds the fragments into `CHANGELOG.md` at release time, and the CI job
  `changelog-guard` (part of the required `contract-tests` check) fails a PR that edits `CHANGELOG.md` unless it is
  a release PR. PRs numbered up to #272 are only warned; PRs opened after #257 merges use `changelog.d/`. See
  `changelog.d/README.md`.
- README hero and intro follow positioning decision (d) (roadmap P2): FENGARDE's own category
  leads ("Security evidence pipeline for IT, OT and AI agents"), and "SIEM" is the comparison
  anchor ("An open-source SIEM alternative that keeps going after the alert"). A new intro
  paragraph says what it shares with a SIEM and where it falls short today: throughput measured
  at laptop scale only, and the repo's own 58 rules. Each limit names its next step, and the
  Performance section gets a "Next" line; the hero nav links "Try it". Two new
  register rows in `docs/claims.yml`: `hero-siem-anchor` (PASS, manual: the SIEM job, not scale or
  breadth; the pipeline core runs in the gate, OpenSearch and the console in the L1 live run) and `intro-limits`. The `siem.*` contract fields and `siem-*` container
  names are not renamed. `SSOT.md` describes the repo the same way. Two docstrings that still
  said "46 rules" in the present tense now say "every rule" or "most rules"; dated measurements
  on the 46-rule build keep their number. Proven by `claims.py --check`, `check_counts.py`,
  `test_claims.py`, `build_site.py --check` and `run_all_tests.sh`.
- README "What is real" covers the features merged since 2026-12-02, each backed by a register row
  (now 74): sender identity by credential (S2, row `sender-identity-by-credential`), the signed
  sender id (#283, `sender-auth-signed`), per-sender ingest tokens in the hardened profile (#279,
  `hardened-sender-tokens`, checked by CI job `hardened-boot`), day-bucketed entities and incident
  graphs with 365-day ISM policies (S7b #260, `ops-s7b-buckets`; the delete itself not yet
  exercised), the ADR-013 sealing library and sealer core (#259/#264, `sealing-core`, claimed as
  core only: nothing in the pipeline calls it yet, and `evidence-tamper-evident` stays NOT
  TESTED), agent
  session links (S12, `cap-agent-session`), the hardened profile (S3/S3b, `hardened-profile-config`,
  booted by the required CI job `hardened-boot`), ISM retention for every WS-3 index (S7,
  `ops-ism-retention`) and the release signature and provenance check (`release-verify`, green
  against v0.12.0). The Performance section adds the CI runner envelope (S4, `perf-ci-envelope`),
  labelled as runner numbers, not server hardware. Review fixes on #286: `hero-siem-anchor` is
  `manual`, because OpenSearch and the console are proven by the L1 live run and not the gate; the
  limits paragraph and Performance name their next steps; the hero nav links "Try it"; NIS2 is
  spelled out at first use.
- ADR-012 S2: ws1 now signs `meta.sender_auth` (`meta.sender_auth_sig`, HMAC-SHA256 under the new
  `FENGARDE_SENDER_AUTH_KEY`, `services/shared/sender_auth.py`) and WS-2 copies the sender id only with a
  valid signature. Before, WS-2 accepted any `meta.sender_auth` it read from `raw.events`, whoever wrote it.
  The signature covers the sender and the record it was stamped on (ingest_id, tenant_id, received_at,
  source_type, raw record), not the other meta fields (shipper_ip, source, shipper, trace_id and the like).
  WS-2 checks it on the payload as received, before a shipper adapter rewrites the record; a missing,
  malformed or wrong one is dropped and counted (`sender_auth_rejected` on WS-2's `/metrics`). A record ws1
  cannot sign is skipped like a malformed one, and the rest of the batch is accepted. Design note: ADR-012
  "Integrity on the bus" (signing chosen over Redis ACLs alone).
- Hardened profile: `tools/hardened_env.py` generates `FENGARDE_SENDER_AUTH_KEY` (48 characters, letter
  or digit first) and `infra/docker-compose.hardened.yml` requires it (`:?`) for ws1 and
  ws2-normalization only. `make rotate-hardened` rotates it only on request
  (`ROTATE_ARGS="--only FENGARDE_SENDER_AUTH_KEY"`): events signed with the old key and still queued then
  read `asserted`.
- **Upgrade notes:** an install that uses `FENGARDE_INGEST_SENDER_TOKENS_FILE` must set
  `FENGARDE_SENDER_AUTH_KEY` (at least 32 characters, 8 of them distinct, the same value in ws1 and ws2-normalization; the base
  compose file passes it to both). Without it ws1 exits with status 2 at start; with the key missing or
  different in WS-2, evidence keys stay `asserted`. Installs without per-sender tokens need nothing.
  **Hardened profile:** it now requires `FENGARDE_SENDER_AUTH_KEY` (also with an empty sender list), so an
  existing `infra/hardened.env` refuses to render until you add the line (`hardened_env.py` never
  overwrites), for example `echo "FENGARDE_SENDER_AUTH_KEY=$(openssl rand -hex 24)" >> infra/hardened.env`.
- `tools/check_open_surfaces.py`: new row `sender-auth-integrity` says which of these refusals a
  configuration triggers (never prints the key); per-sender tokens without the key in ws1, or without
  the same key in ws2-normalization, are OPEN, so `make up-hardened` stops first.
- Tests: `services/ws2-normalization/test_sender_stamp.py` (14 forged variants dropped and counted, a
  genuine value copied, also in each shipper shape an adapter rewrites, no key or a short key copies nothing), `services/ws1-collectors/test_http_json_sender_tokens.py`
  (section 10: the signature verifies for that record only and survives the spool's JSON round trip; a
  lone-surrogate record or a signing failure skips one record, never the batch; no key
  refuses per-sender tokens, and the real daemon exits with status 2), `tools/test_sender_trust_s2.py` (f):
  real ws1 -> WS-2 -> ws4, bus-written and moved values give `asserted` keys, with a WS-2 mutant that skips
  the check, `tools/test_check_open_surfaces.py` (the row's cases, the hardened profile with per-sender
  tokens reads CLOSED, the key reaches ws1 and ws2 only), `tools/test_rotate_hardened.py` (rotated
  only with `--only`). Not measured on a live stack.
- WS-3: `entities` and `incident-graphs` are now day-bucketed by first-seen time and have 365-day ISM policies
  (S7b); until now they were flat and grew without bound. One id stays one document: an existing record is updated
  where it lives, and is moved to today's bucket when its own bucket nears retention; a new id whose first-seen time
  is already that old (a backfill) starts in today's bucket. When the placement lookup fails for a message, every
  later message for the same id in that batch is left unacked too, so the redelivered older version cannot overwrite
  a newer one. Existing flat indices are not moved and get no policy; see the migration note in `docs/sizing.md`.
  Proven zero-infra
  (`test_canonical_bucketing.py`, `test_ism_coverage.py`) and in the live OpenSearch CI lane (patterns, lookup across
  buckets); the delete itself and the migration steps were not exercised.

### Fixed

- CI tool locks (`.github/ci-requirements/`): restored the environment markers Dependabot relocks had dropped
  (`librt` in `quality.txt`; the `typing-extensions` pin for Python below 3.13 in `cyclonedx.txt`). New offline
  gate check `tools/check_lock_markers.py` fails a lock whose markers differ from the recorded uv output.
- **Hardened secrets never start with `-`.** `tools/hardened_env.py` drew every character from letters, digits,
  `-` and `_`, so about one value in 64 started with `-`. OpenSearch Dashboards' image entrypoint passes
  `OPENSEARCH_PASSWORD` as `--opensearch.password=<value>`, its CLI splits that into two arguments and refuses a value
  starting with `-` (`Extra serve options "--opensearch.password" must have a value`, exit 64), so Dashboards did not
  start; CI job `hardened-boot` failed this way on #266. Reproduced with the 2.13.0 image and a forced leading-dash
  password; the same value without the dash parses. The first character is now a letter or digit; length, alphabet
  and the four character classes are unchanged, and `tools/rotate_hardened.py` uses the same generator.
  `tools/test_hardened_env.py` renders 2000 env files and checks every value (the old generator fails it).
- **Older env files are caught before compose.** `check_open_surfaces --strict` (run by `make up-hardened`) reports
  a Dashboards password starting with `-` as OPEN `dashboards-password-option`, naming the fix: on a running stack
  `python tools/rotate_hardened.py --env-file infra/hardened.env --only OPENSEARCH_DASHBOARDS_PASSWORD`, on a stack
  that never started a fresh `tools/hardened_env.py --write`. Tested as mutation 36 in
  `tools/test_check_open_surfaces.py`, and the rotation of such a value in `tools/test_rotate_hardened.py` (fake
  stack). Only this secret is checked: it is the one known to break. Redis also gets its password on a command line
  (`--requirepass "$REDIS_PASSWORD"`), and `redis:7-alpine` takes a value starting with `-` there (tried by hand:
  an authenticated PING answers); the others reach their services through the environment or files.

### Added (2026-12-03, roadmap S1 / ADR-013 WP-2a: ws10-sealer core, no bus wiring, not deployed)

- `services/ws10-sealer/` (`log_store.py`, `sealer.py`, `INTERFACE.md`): the core of the sealer service that ADR-013 decision 1 makes the only holder of the signing key.
  - Each tenant gets its own log in a local append-only directory.
  - Checkpoints are cut every 60 s or every 10,000 new leaves, and only when there are new leaves.
  - Signing goes through a key map: one deployment key today, with a per-tenant `key_id` possible later.
  - The clock is passed in, never read.
- `services/ws10-sealer/ed25519_signer.py`: the production signer, `Ed25519Signer`, and `TrustedKeys` for verification, through PyCA `cryptography` 51.0.0 (with `cffi` and `pycparser`, hash-pinned in `services/ws10-sealer/requirements.txt` and the gate's CI lock; `sbom.json` regenerated). It passes RFC 8032 test vector 1, and a Sealer runs on it without the test flag. `TrustedKeys` refuses the published small-order public-key encodings, non-canonical encodings (y >= p), and a second key under an existing key id. The owner's sign-off on the `cryptography` dependency is tracked by the roadmap.
- Constructing a `Sealer` opens and verifies every tenant log under its root, and refuses to start if any one fails. Each stored checkpoint is re-checked: canonical body, tenant, signature, store kind, order, and root against the stored leaves. Leaves recovered without a covering checkpoint are due at once. An entry that looks like a tenant directory but is not one (upper-case hex, or a file) is refused; other entries are listed.
- `tick` checkpoints each tenant on its own and returns a `TickResult` (the checkpoints written, and each failing tenant's error), so one failing tenant does not stop the others or hide checkpoints already written.
- `write_checkpoint` runs the same checks before writing, so a checkpoint the next start would refuse is never written.
- A write that fails part-way (a full disk, an I/O error) is undone by truncating to the last good size; if that fails too, the log refuses further writes until it is reopened and re-verified. Before every append the file size must match the in-memory tree. Any failed fsync (`TenantLog.sync()`, which runs before every checkpoint), and any failure after data has reached a file, poisons the log too: a later fsync can report success over pages the kernel dropped, so nothing is signed over them.
- Crash repair runs only after verification. A torn leaf or checkpoint tail is moved to a `*.torn-<ns>` file, not deleted. An unterminated last line that is a complete, correctly signed checkpoint is kept. Every repair is listed in `TenantLog.repairs`.
- Tenant ids with control characters are refused, and the tenant file is read and written as bytes. New files and directories are fsynced into their parent directory on POSIX.
- The store signs `"store": "local"`, refuses a checkpoint that names any other store, and carries the owner's warning word for word: "local, not write-once: detects changes made through OpenSearch, not by the host admin".
- `insecure_test_signer.py` holds `InsecureTestSigner`, labelled **test only, not a signature** (an HMAC). `Sealer` refuses a signer marked test-only unless `allow_test_signer=True` is passed, which only tests do; the check runs at construction and again at signing time. It is a deny-list on that marker; WP-2b's `main.py` adds the production allow-list.
- Not yet:
  - no `main.py`, Dockerfile, compose or helm entry;
  - no bus topic in or out (WP-2b);
  - one process per store root is assumed; the lock lands in WP-2b.

  Nothing in the pipeline uses it. The claim row `evidence-tamper-evident` stays NOT TESTED.
- `services/ws10-sealer/test_sealer_core.py` and `test_ed25519_signer.py` (run_all_tests.sh; ws10 added to the CI mypy loop). They cover:
  - the test-signer guard: refused by default, refused for a truthy non-bool flag, refused for another class marked `test_only`, refused when hidden in the per-tenant map or swapped in after startup, and no checkpoint written;
  - append, checkpoint and reopen; the checkpoint policy;
  - startup: every log opened at construction, a tampered log of a quiet tenant stops the sealer, recovered leaves checkpointed by the next tick;
  - a full disk mid-append and mid-checkpoint (undone, then a retry reopens cleanly), an undo that fails (the log refuses further writes), and a file that changed size underneath the log;
  - a failed fsync of the leaves, of a checkpoint line or of a new file's directory entry: the log is poisoned, a retry is refused, and the reopen keeps whatever is on disk and valid;
  - one poisoned tenant in the middle of a tick: the others are checkpointed and returned, its error reported;
  - write-time validation (an untrusted key, time going back, a wrong root, an object-lock label);
  - crash repair (quarantined torn bytes, a kept whole checkpoint, an unterminated checkpoint with a bad signature quarantined, nothing changed before a refusal);
  - tamper cases refused at startup (a changed leaf, a root changed with or without re-signing, an unknown key, an object-lock label with or without re-signing, reordering, time or size going back alone, another tenant's directory (also for a `TenantLog` opened directly) or checkpoint, an upper-case tenant directory, truncation, garbage, non-canonical and non-object lines);
  - the documented local-store limit (a host-admin rollback still opens cleanly);
  - proofs from a reopened log against the stored checkpoints;
  - all 14 small-order encodings refused; every one the library accepts is confirmed small-order with the library itself (the identity signature verifies under it).
- Hand mutation checks: 20 mutants on the first version, 19 killed (the survivor is equivalent). After the external review, 14 more mutants, one per review fix, all killed; after the second review, 10 more, all killed.

### Added (2026-12-03, roadmap S1 / ADR-013 WP-1: evidence-sealing hash and Merkle library, library + tests only)

- `services/shared/sealing.py`: the pure, standard-library primitives ADR-013 (evidence sealing at ingest, accepted 2026-12-03) builds on. It covers raw and document leaf encodings (scheme-tagged canonical JSON arrays, so a raw leaf never equals a document leaf and field boundaries are unambiguous). It also has an append-only `MerkleLog` with RFC 9162 tree hashing, inclusion and consistency proofs (generation and verification), the exact bytes of a checkpoint body (tenant, kind, store, size, root, time, key id), `key_id`, and the owner's exact wording for the local-store warning and the backfill label.
- Not wired into any service yet. Nothing signs, stores or publishes a checkpoint, and no evidence package changes. The claim row `evidence-tamper-evident` stays NOT TESTED until ADR-013 WP-4.
- `services/shared/test_sealing.py` (run_all_tests.sh, and the shared coverage tier) checks:
  - the Certificate Transparency reference roots for the standard eight test leaves;
  - parity with a naive implementation of the RFC's recursive definitions up to 70 leaves;
  - all 820 inclusion and 820 consistency proofs up to 40 leaves verify, and 20,566 tampered variants are rejected;
  - input validation, and that the module uses the standard library only.
- A hand mutation check (11 mutants: hash prefixes, split point, proof orientation, size checks, the signed `store` field) was killed in full.
- Review fixes (external review of #259):
  - a hash, root, key id or proof element must be exactly the lowercase hex alphabet at full length; `bytes.fromhex` skips embedded whitespace, so a 64-character value containing a space used to pass and decode to 31 bytes;
  - text fields with a lone surrogate are a `ValueError` with a clear message;
  - the `raw_sha256` docstring says what is hashed: the text ws1 published after UTF-8 decoding with replacement and line-ending strip, not the bytes on the wire.
  Each fix has a test, and reverting either validator fails it.

### Added (2026-12-03, roadmap S12: ADR-012 agent_session key scope)

- `services/ws2-normalization/parsers/mcp_agent.py`: stamps `siem.key_scope = {sensor: "mcp_agent", runtime: <agent id>}` when the record's MCP session id passes `canon_agent_session` and an agent id string (at most 128 chars) is present. Before this the parser stamped no scope, so WS-4 dropped every agent key and no `agent_session` link could form. No agent id, no key (a bare session id is not unique across agent runtimes); `unmapped.mcp.session_id` is unchanged.
- `services/ws4-detection/causal_alert.py`: the `agent` key's scope is canonical JSON `[siem.key_scope.runtime, siem.sender ip or source]` (ADR-012: "tenant + agent runtime"; the runtime is the agent's self-reported name, so the sender keeps two machines apart), only for `key_scope.sensor == "mcp_agent"`, never the host; no sender, no agent key. Agent keys stay `declared`. Contract A gains the additive `siem.key_scope.runtime`.
- Test `tools/test_agent_session_keys.py` (gate): raw MCP records through the real WS-2 -> WS-4 -> WS-8 code put one `declared` agent key on each alert and form an `agent_session` link that `evidence_kind.link_verdict` and `causal_path_label` grade `key-linked`, declared by the agent, never `causal` (also with the link forced to `observed`/`forward`); controls: another agent runtime with the same session id, a second session, or no agent id give no link. Removing the parser stamp fails 12 checks. Parser and ws4 unit tests added.
- `fixtures-ai-ot.json` regenerated: its three MCP alarms now share one agent key and each incident carries one `agent_session` link (key-linked, declared by the agent); `docs/console-demo.md` says so.
- On top of the twin logon fix below, keyed coverage on the twin (seed 7) moves from 144 to 161 of 297 attack alerts (0.4848 -> 0.5421) and keyed_linkable from 126 to 143 (0.4242 -> 0.4815): source `mcp_agent` and family `agent` 17/17, 0 `scope_missing`, unkeyed 136; the pooled causal gate is unchanged (agent links are never graded). `eval/SCORECARD.md` regenerated on the merged tree, the improved ratchet atoms recorded with one `eval/twin/ratchet.py refresh --reason`, B4 texts in README, `docs/claims.yml` / `CLAIMS.md`, ADR-012 and SSOT.md updated, and the wiring test's producer-id source set admits `mcp_agent`.
- Review fixes (PR #266): the agent key's scope is qualified by the sender, so two hosts with one agent name and session string never link (negative tests in `test_causal_keys_alert.py` and `tools/test_agent_session_keys.py`); `eval/twin/causal_links.py` excludes declared links (`DECLARED_BASES`: agent_session, or trust `declared`) from grading, so an agent_session basis can never become claimable and an unauthored agent link is no false positive (`eval/twin/test_causal_links.py` (e), with a mutation); the scorecard's no_keys blind spot names ai_to_ot and supply_chain_ci, whose 17 MCP alerts carry a declared agent key (the linkable headline row lands with #268). The twin's MCP records (ai_to_ot, supply_chain_ci and its decoy) now carry `meta.shipper_ip` as every real ws1 HTTP record does, since the agent scope needs a sender; `fixtures-ai-ot.json` regenerated (new agent key value, same links). `eval/llm_triage/build_labelled_set.py` projects `siem.sender` out of the model-visible payload (`POST_SNAPSHOT_FIELDS`), so the frozen labelled set and every committed model run stay byte-identical.
- With S2 merged (review SF4/N4): `tools/test_sender_trust_s2.py` gains an agent_session case through the real ws1 listener (one gateway address, one runtime, one session: the victim's per-sender token reproduces its agent key, a shared-token or other-token forger gets a different one; every agent key stays `declared`) and a mutant that hashes agent keys without the sender binding, which turns it red; `tools/test_agent_session_keys.py` drops the retired `FENGARDE_WS1_DIRECT` loop and adds the same two forgers at link level (no `agent_session` link).

### Fixed (2026-12-03, third review of #262: rotation state always reported)

- `tools/rotate_hardened.py` E6: a second Ctrl-C pressed while the failure line printed escaped without undo or report; that line now prints inside the protected undo loop (the unchecked services are reported as `STATE UNCERTAIN`, exit 3), and Ctrl-C is ignored while the final report prints. E7: replacing the env file after every change was checked could fail (a Windows file lock) or be interrupted and escape as a traceback; it now prints `STATE: the services use the NEW values`, keeps `.rotating` (which holds them) and exits 3; interrupted just after the replace it says the containers were not recreated (exit 4); with environment-only keys a failed replace changes nothing (exit 1).
- `tools/test_rotate_hardened.py`: one test per case (Ctrl-C during the failure line, a denied and an interrupted replace, Ctrl-C right after it, environment-only keys); six mutations caught. `docs/hardened-profile.md` and the claim row now say exactly this.

### Fixed (2026-12-03, re-review of #262: `make rotate-hardened` on any error)

- `tools/rotate_hardened.py`: Ctrl-C and unexpected errors (an `OSError` from docker, a `ValueError` in a check) after a change now run the undos like a failed check does, instead of escaping with the services on the new values. An error inside one undo is reported for that service and the other undos still run; a second Ctrl-C stops the undos and reports every unchecked service as `STATE UNCERTAIN` (exit 3, `.rotating` kept). The leftover-file message no longer suggests deleting `.rotating` before finding which value logs in. A failed restart after a complete rotation now exits 4, so exit 1 means only "rolled back and checked".
- `tools/test_rotate_hardened.py`: cases for an `OSError` and Ctrl-C after the PATCH, a `ValueError` in the Grafana check, an error inside the Grafana undo (OpenSearch still undone), a second Ctrl-C, exit 4, and `git check-ignore` for `infra/hardened.env.rotating`. Six mutations caught.
- `docs/hardened-profile.md`: the rollback paragraph names the uncertain cases, and the undo is documented to converge on the env file's values (a hand-changed OpenSearch password ends on the file's value; a drifted Grafana password is reported as uncertain).

### Added (2026-12-03, roadmap S3b items d and e: OpenSearch TLS on FENGARDE's own certificates, `make rotate-hardened`)

- Hardened profile: a one-shot `opensearch-certs` job (`infra/opensearch/hardened-certs.sh`, the OpenSearch image's JDK keytool) creates a FENGARDE CA, a node certificate (`CN=opensearch`) and an admin client certificate on first boot, and re-issues the leaves on a later start when they are missing, the CA changed, or they expire within 30 days. OpenSearch HTTP and transport TLS use them (`infra/opensearch/opensearch.hardened.yml`, demo installer off); HTTP is no longer plain. The CA key stays in a volume only the job mounts; clients get only `ca.pem`. Dashboards, provisioning and WS-3 verify the chain and host name (`OPENSEARCH_CA_FILE` in `services/ws3-indexer/storage/opensearch.py`, `cacert` in `infra/provision.sh`).
- `make rotate-hardened` (`tools/rotate_hardened.py`): changes the three OpenSearch passwords through the security API with the admin certificate (reserved users included), the Grafana admin password through the Grafana API, and the Redis and Dashboards cookie values; checks each new password by logging in, then replaces the env file and recreates the containers. If a step fails, the tool undoes the changes made so far. Each undo is registered before its change is sent, so a failed check or a lost answer is undone too. Each undo is checked by logging in with the old value. "Rolled back" (exit 1) is printed only when every undo was checked. Otherwise it prints `STATE UNCERTAIN`, keeps `<env>.rotating` (the only copy of the new values) and exits 3. These paths are tested with a fake stack only. Before any change, it refuses a fixed container name that another compose project already uses, if the restart would recreate that container; the names come from `docker compose config`. It also refuses `--no-restart` while the OpenSearch admin password rotates. API key and ingest token only with `--only`; the user-store pepper and the console admin password are refused. No value on a command line or in the output. `infra/hardened.env.rotating` is git-ignored.
- Tests: `services/ws3-indexer/test_opensearch_tls.py` (right CA passes; rogue CA, host name mismatch and system store refused), `tools/test_rotate_hardened.py` (including review cases R1-R3: PATCH applied then login 503, PATCH applied with its answer lost, Grafana PUT applied then its check failing), and 7 more mutations in `tools/test_check_open_surfaces.py` (rows `opensearch-transport-certs`, `opensearch-http-tls`, `opensearch-tls-keys`). The certificate script runs there with a stub keytool: only `ca.pem` reaches the public volume, keytool's errors are shown, and a half-replaced set of TLS files (`set.sha256` marks a complete one) is re-issued. Every compose file is checked for keys repeated in one mapping. Run by hand on 2026-12-03 (docs/hardened-profile.md "Live runs"); one failed restart there led to a clearer message. Known limits now: other internal traffic (Redis, nginx to WS-3, WS-3 to WS-6) is still plain, one OpenSearch node only.

### Added (2026-12-03, CI boots the hardened profile, roadmap S3b item g)

- `tools/hardened_live_check.py`: checks a running hardened stack from outside, with no secret on a command line
  (curl reads credentials on stdin or a mode-600 file, quoted so a `"` or `\` in a password still logs in; a control
  character is refused). It checks services healthy and no demo feeder; compose refusing to render without
  `FENGARDE_ADMIN_PASSWORD` or `FENGARDE_INGEST_TOKEN`; OpenSearch 401 for anonymous and the demo credentials, 200 for
  the three FENGARDE users, WS-3 as `fengarde_indexer`; host ports closed, Dashboards and inventory 401; the console
  over Caddy TLS (trusted only with Caddy's root, 401 anonymous and for a wrong password, admin login with a Secure,
  HttpOnly, SameSite=Strict cookie); HTTP ingest 401/401/200 and the ingested event indexed in `events-*`. Exit 0, 1
  (a check failed) or 2 (stack not up).
- CI job `hardened-boot` (ubuntu-latest, every PR): generates the run's secrets with `tools/hardened_env.py`, runs the
  strict open-surface check, boots the profile on fresh volumes and runs the live check. Every generated value is
  masked in the log before the failure step can dump service logs; checkout keeps no credentials. `tools/test_hardened_live_check.py`
  (gate, and the job's first step) drives it against a fake stack: a healthy stack passes, each of 15 regressions fails
  with its check named, a stack that is not up exits 2, and the ingest probe is a record the real `windows_eventlog`
  parser accepts (an EventID that parser does not map is dead-lettered by WS-2 after a 200 from WS-1).
- Docs: `docs/hardened-profile.md` ("Live check", Known limits: what CI does not cover), README hardened-profile line,
  claim row `hardened-profile-live` now `live-ci`.

### Fixed (2026-12-02, roadmap S11: alerts cite real events, and evidence packages say what is missing)

- **Root cause** of the demo package's 20 unresolved event ids for the port-scan alert: a distinct-count rule's
  window stores the counted distinct VALUES (dst ports), and WS-4 cited those values as the alert's `event_ids`
  (`"20"`, `"27"`, ...), so no event could be joined to the alert. The events were stored; the ids were wrong.
  A distinct-count alert now cites **one real event per distinct value** (that value's newest event, by ingest
  id), oldest value first, up to the per-alert cap of 50; `event_ids_omitted` counts the distinct values past the
  cap. Repeats of an already-cited value are not stored, so they are neither cited nor counted. An event without
  an ingest id is not cited (nothing is fabricated).
- **How:** a new keyed window primitive in `services/shared/window.py`, `record_keyed(key, now, window, tag,
  member)`: one member per tag, bounded like the distinct window (deque: compacted to about 2x the tag count;
  Redis: a zset tag -> time plus a hash tag -> member, trimmed together by one Lua script, `_RECORD_KEYED_LUA`;
  `hit_many` op `"keyed"`). WS-4 writes it as `<window>#ev` on both the batched and the unbatched path.
- **Two earlier versions on this branch, found and fixed before merge:**
  - The first version (5292eb05) wrote ingest ids into a plain count window through `hit()`. Each distinct event
    then ticked the deque counter's idle-key sweep twice, so sweeps ran on different (under shuffled arrival:
    late-stamped) hits. The eval ratchet caught it: **12 regressions** in `delivery/shuffle_arrival` (port scan
    T1046 in it_intrusion, AD brute force T1110 in flow_suricata_c2_exfil). d1c3eeda moved the write to a
    sweep-neutral `record()`.
  - Review of PR #251 (F1/F4): that count window kept every event (a 24 h credential-stuffing burst of 50k
    logins from one IP: 50,000 entries against 38 distinct values, each late event re-sorting all of them), and
    it cited the oldest 50, which could all carry one value (60 denies to port 443, then 15 new ports: the alert
    cited only port-443 events). `record_keyed` replaces it and `record()` is gone; `record_keyed` never ticks
    the sweep either.
- `services/ws3-indexer/evidence_package.py`: every package states `missing_events`
  (`{count, event_ids, by_alert, alerts_without_evidence, uncited_by_cap}`): events the chained alerts reference
  that the package does not hold (aged out by retention, never stored, or not found), and alerts that cite no
  event at all (`event_ids` absent, empty or not a list; review F3: those used to read as "complete").
  `verify_evidence_package()` recomputes the field from the chained blocks, so an edited field fails.
  `fengarde-verify` prints INCOMPLETE with the missing ids and the bare alerts; `--require-complete` makes either
  exit 1. Events WS-4 left uncited because of its per-alert cap (`uncited_by_cap`, an upper bound: summed per
  alert) are reported but do not fail it. The console's evidence view shows the same (DE/EN).
- Tests: `test_design_a_event_ids.py` (real ids; one event per port with a dominant port; the cap counts distinct
  values; the evidence window stays bounded), `test_window_pipeline.py` (both paths cite the same events; a
  revert of the evidence write to `hit()` fails it, checked by mutation), `test_window.py` (deque == Redis fake),
  `test_window_lua.py` (script dispatch), `test_window_redis_live.py` (real Lua on CI's Redis),
  `test_evidence_package.py`, `tools/test_verify_evidence.py`.
- The committed sample package and the demo's generated fixtures are regenerated; the sample is complete
  (36 blocks, the 20 ASA events included).

### Added (2026-12-03, roadmap S3b item c: TOTP required for admins in the hardened profile)

- WS-3 `FENGARDE_REQUIRE_ADMIN_MFA` (off by default; the hardened override sets it). An admin without active TOTP
  still logs in but gets an enrolment-only session: `/auth/me`, logout and own `/auth/mfa/{enable,verify}`. Every
  other route answers 403 `mfa_setup_required`, including the nginx `auth_request` gates `/auth/check` and
  `/auth/check-admin`. The second factor counts per session (`Session.mfa`, signed in the Redis backend): only a
  login with a code, or the session that verified the enrolment, is a full admin session, and verify ends the
  account's other sessions, so a password-only session opened before enrolment is never upgraded. A user-store
  error fails closed. Login and `/auth/me` return `mfa_setup_required`; `/auth/me` also returns `mfa_active`. Other
  roles and the machine key are unchanged (Known limits says the key has no second factor).
- `/auth/mfa/enable` while TOTP is active: 409 unless the body has a current `totp_code` (own account) or
  `"reset": true` (an admin resetting another user, audited as `mfa_reset`); both end the target's other sessions.
  Wrong codes at enable and verify lock out per account (429), in a namespace a correct password does not clear.
  A user-store error while enable checks the TOTP state answers 503 and changes nothing. In the Redis backend,
  marking a session as second-factor is one compare-and-set, so a session deleted meanwhile stays deleted. Run live
  on fresh volumes (docs/hardened-profile.md): per-session gate, replace, reset and the Account page.
- Console: such a session sees only the Account page, with a notice (EN/DE), stops polling the data routes, and
  reloads into the console after verify. With TOTP active the Account page offers "Replace authenticator", which
  asks for a current code.
- `tools/check_open_surfaces.py`: `console-mfa` moves from LIMIT to CLOSED when enforced, and is OPEN with RBAC on and
  no enforcement (so `--strict` now fails for such setups). New mutation (10 in total).
- Tests: `services/ws3-indexer/test_admin_mfa_required.py` (run_all_tests.sh). Docs: `docs/hardened-profile.md` (Start,
  design row, Known limits, live run of 2026-12-03), SECURITY.md, ws3 INTERFACE.md, OpenAPI `SessionIdentity`. Claim
  rows `hardened-profile-config` and `hardened-profile-live` cite it.

### Changed (2026-12-03, owner-only hardened.env from creation, roadmap S3b item f)

- `tools/hardened_env.py`: `infra/hardened.env` is now owner-only from the moment it exists and the secrets are written through the handle that was checked. POSIX: `O_CREAT|O_EXCL` with mode 600, owner and mode checked on the descriptor before writing. Windows (mode bits are ignored there): `CreateFileW(CREATE_NEW)` with a protected DACL granting only the current user's SID, share mode 0, and the owner and DACL read back from the handle before writing (compared with the SID as Windows writes it, which is an alias such as `LA` for the built-in Administrator on GitHub's Windows runners; the owner must be that user, an Administrators-group owner is refused); no subprocess, so no console code page to decode. Afterwards the path must still name the written file (same device and inode), so a file swapped in by someone with write access to the folder is reported and left alone, and our copy is wiped. An existing file is refused, and any failure deletes the file and exits 1 instead of a traceback.
- `tools/test_hardened_env.py` (gate tier fast): the access-list rules, the check before the first write (mutant M7), a swapped file, a refused access list, an API decode error and a write error, against a fake Win32 API; on Windows also the real API (folder name with non-ASCII characters, no second handle and no rename while writing); a refused file is removed only while the path still names it. 14 mutations caught. New CI job `env-file-acl-windows` runs it on `windows-latest`.
- `docs/hardened-profile.md` Known limits: the line describes the creation-time restriction and what it does not cover.

### Changed (2026-12-03, roadmap S2 follow-ups L3/L4: per-sender flow scope, ingest ids and rate buckets)

- ws4: a flow record with no host (every Zeek record) from a token-authenticated sender is scoped by
  (sensor, sender) instead of (sensor, peer ip), so a sensor whose address changes (gateway, DHCP, dual-homed) keeps
  its flow links. Unauthenticated flows keep the old fallback (peer ip, then self-label). Review L3 of PR #245.
  Upgrade note: such a flow's key changes with this release, so an incident that spans the upgrade does not
  key-link on that flow.
- ws1 HTTP ingest: under a per-sender token the idempotent `ingest_id` also hashes the sender, so another sender
  with the same `X-Fengarde-Idempotency-Key` and record cannot produce it, and the per-source rate bucket is keyed by
  (sender, label), so one sender cannot drain another's bucket by claiming its label. Shared-token and
  unauthenticated ids and buckets are unchanged. Review L4 of PR #245. Upgrade note: for a request with both a
  per-sender token and an idempotency key the `ingest_id` changes, so a batch partly accepted (429/503) before the
  upgrade and resent after it is indexed twice for its accepted part; drain or finish in-flight retries before
  upgrading.
- Tests: `services/ws4-detection/test_causal_keys_alert.py` (L3), `services/ws1-collectors/test_http_json_sender_tokens.py`
  section 9 (L4, including two identical records in one batch); seven mutants restoring the old behaviour turn them
  red. ADR-012 amendment S2 text updated (Proposed).

### Fixed (2026-12-03, ws3 login lockout counts TOTP failures)

- `/auth/login` clears the per-user failure count only after the whole login passed (password and, when active,
  TOTP), so wrong TOTP codes now reach the 5-failure lockout like wrong passwords. `/auth/mfa/verify` counts a
  wrong code against the same MFA re-auth bucket and clears it only after a valid code (a successful
  `/auth/mfa/enable` no longer clears it). Login and MFA re-auth count under separate limiter keys. Tests:
  `services/ws3-indexer/test_fix_mfa.py` section 3c.

### Fixed (2026-12-03, ws1 /health reports a dead ingest listener)

- ws1 `/health` stayed 200 while the syslog UDP listener was down (for example after a failed bind): the liveness
  handler raised, but the runner absorbs handler exceptions and `/health` read bus reachability only. `serve()` now
  takes an optional `health_check`; ws1 passes `listener_health_check`, so `/health` answers 503 `degraded` with the
  reason while a required listener is not running: syslog UDP (also when its receive or a worker thread died; the
  running flag alone stayed set), syslog TCP (a failed bind or construction is kept as a failed listener instead of
  "not configured"), HTTP/JSON when requested by a token or dev loopback (a failed construction, for example an
  unusable spool path, is kept as a failed listener too; with neither set it is not configured). Other services are
  unchanged (no check passed). Follow-up from review M2b of PR #245.
- Tests: `services/ws1-collectors/test_main_health_metrics.py` (the check, `serve()` 503 with a 200 positive control
  and a no-check control that still reads 200, a broken check answers 503 without the exception message, the real
  daemon with a failed UDP, TCP or HTTP bind or a failed HTTP construction (token or dev loopback) answering 503 while a bound one answers
  200 and an unrequested HTTP listener stays not configured, a real UDP server whose receive thread crashes turning
  `/health` 503, a dead worker thread reading down); fourteen mutants restoring the old gaps (including `main()`
  wiring only some listeners, and a reason that quotes the exception) turn it red.

### Changed (2026-12-02, project site redesign, roadmap P1)

- The GitHub Pages site (`docs/`) is now a small multi-page site: landing page (headline "security evidence pipeline", DE "Nachweis-Pipeline für IT-Sicherheit"; SIEM only as the comparison anchor), three audience pages (`/evaluators`, `/mittelstand`, `/mssp`), `/claims` (rendered from `docs/claims.yml`, register statuses PASS / FAIL / INSUFFICIENT / NOT TESTED / AHEAD-OF-EVIDENCE instead of the old train-status words), `/reproduce`, `/demo` (four chapters next to the claims they prove, view tiles, architecture boxes lit by a replay) and `/rules`. Same identity (Archivo + JetBrains Mono, self-hosted), light and dark, Star button kept, no third-party requests.
- `tools/build_site.py` generates every count (rules, parsers, views, claim tallies), the rule list, the claims page and the shared header/footer from the repo; German and English come from one file (`docs/site/strings.json`). `--check` (in `run_all_tests.sh`, tested by `tools/test_build_site.py`, 13 cases) fails on a stale page, a key missing in either language, a placeholder mismatch, an unknown key or claim id, a third-party load or a link to a repo file that does not exist. `/reproduce` links REPRODUCE.md and runs `fengarde-verify` as a step; TESTING.md stays marked "coming" until it exists.
- The console build moved from `docs/demo/` to `docs/console/` (`npm run build:demo`); old `demo/#/...` and `demo/?scenario=...` links forward. `tools/check_counts.py` checks the whole site; the `page-rule-count` FAIL exception (46/45/19) is gone and that row is PASS. `tools/console_e2e/pages.mjs` covers every page in both languages, light and dark at desktop and phone width.
- Wording held to the register (review of PR #232): the evidence package text now says the chain is rebuilt per request and unsigned, so only a copy edited without recomputing it fails (`evidence-tamper-evident` is NOT TESTED); the German audit log is "nur anhängend" (append-only), not "unveränderlich". `/reproduce`'s coming items name their target path and `build_site.py --check` fails once that path exists. The evaluator page and README add `apt install python3-venv` for Debian/Ubuntu. The embedded console follows the page's light/dark theme; the phone nav fades its right edge while links are off-screen.
- Fresh-clone fixes from `docs/fresh-clone-2026-12-02.md`: the live-stack steps (`/mittelstand`, `/reproduce`) drop the separate `make preflight` (`make demo` runs it), say that `make demo` stays in the foreground (second terminal, or `make up` detached), state the measured 534 s from clone to first alert instead of a promise, and link the README's Windows-without-`make` recipes; that list gains the `make demo` recipe. Syslog text matches claim row `notdone-syslog` (plaintext TCP 5515 ships, TLS planned). `tools/console_e2e/README.md` lists the RBAC and test-account setup `check.mjs` needs. The page checks' default static-server port moved from 8099 to 8737, because `services/shared/test_runner.py` binds health ports counting up from 8099. `docs/console` rebuilt (includes #242's Sources text).

### Added (2026-12-03, roadmap S3b items a and b: Dashboards cookie key, volume guard)

- Hardened Dashboards signs its session cookies with `OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD` (new in
  `tools/hardened_env.py`, 48 characters, required with `:?`) instead of the plugin's published default key. The new
  `infra/opensearch/opensearch_dashboards.hardened.yml` is mounted and reads the value from the environment; Dashboards
  refuses to start without it.
- `hardened-volume-guard` (busybox, `infra/hardened-volume-guard.sh`): a one-shot service that refuses to start the
  hardened profile on data volumes it did not create (`make up` shares the compose project). Every service that mounts
  a named volume waits for it. Fresh volumes get the marker `hardened` in `hardened-profile-state`; the base file's new
  one-shot `demo-profile-mark` writes `demo` there on every demo start, so hardened -> demo -> hardened is refused.
  The state volume is declared in the base file, so `make down` deletes it with the data.
  `FENGARDE_ADOPT_VOLUMES=hardened` (one start, command line only) adopts volumes from a hardened run made before the
  guard; it never adopts demo-marked volumes. Live, the refusal was run on pre-guard hardened volumes and on volumes
  a demo start marked; demo data files were refused on temp directories.
- `tools/check_open_surfaces.py`: `dashboards-cookie-password` moves from LIMIT to CLOSED and parses the mounted file;
  new row `volumes-from-demo`, which pins the guard's entrypoint, script and mounts, follows every named-volume
  service's dependencies, and opens when `FENGARDE_ADOPT_VOLUMES` is set. The hardened profile now has 3 LIMIT lines.
  Tests: 18 new mutations (27 in total; an optional `required: false` wait on the guard or the mark counts as none), and the guard script runs on temp directories, including the demo-mark
  sequence and an empty or unknown marker (refused, even with adoption).
- Docs: `docs/hardened-profile.md` gains "Volumes from another profile", updated Known limits and the live run of
  2026-12-03. Claim rows `hardened-profile-config` and `hardened-profile-live` cite the new checks.

### Fixed (2026-12-03, twin Windows logon ids, B4 follow-up)

- The twin's Windows 4624 / 4672 records now carry `TargetLogonId` / `SubjectLogonId` (`eval/twin/scenario_kit.logon_id`), as real Windows records do; before, 18 alerts counted as `source_emits_no_key` because of twin data, not the source (#234 review K1). Contract test: `eval/twin/test_keyed_coverage.py` (f), with a mutant that strips the ids.
- **Measured (seed 7, SYNTHETIC):** 144 of 297 attack alerts (0.4848) carry keys, 126 of them (0.4242) a key ws8 can link (`keyed_linkable`: proc / flow / agent); the 18 more are the twin's Windows 4624 (17) and 4672 (1) records, which now carry the TargetLogonId / SubjectLogonId real Windows records carry, so the parser maps a logon key that ws4 puts on the alert but ws8 cannot link (no logon basis). By source: `windows_eventlog` 18/51 (linkable 0), Sysmon 61/69, Suricata 34/34, Zeek 31/31, every other source 0; by rule family `common` 94/166 (linkable 76), `win` 50/77. Unkeyed 153: 95 `source_emits_no_key` (sources with no producer id: Active Directory 4625, syslog, ASA, DNS, CloudTrail, OPC UA, Modbus, vSphere, ...), 37 `no_producer_key_on_record` (33 Windows record types the parser maps no key for, 4104 / 1102 / 7045 / 4728 / 4732 / 4726 / 5136, which moved here from `source_emits_no_key` because the source now keys other records; and the 4 twin Sysmon EID 3 records without ProcessGuid), 17 `scope_missing` (mcp_agent), 4 `pid_only`, 0 `key_not_on_alert`. In the four flow storylines each lateral 4624 is now logged and shipped by the host it happened on (its own `meta.ip` / `meta.shipper_ip`, one per target host, no longer the source workstation's), so at observed scope its logon key carries that host's per-sender token identity and is `observed` like every other graded key (scope check holds at both scopes). No twin storyline has a real 4624 / 4672 session pair: all 47 twin 4624 / 4672 records at seed 7 carry distinct logon ids and neither 4672 shares a host with a 4624 of its storyline, so no two logon keys are ever co-held. Causal links, precision, recall, direction accuracy and the order controls are unchanged. One control number moved, by RNG noise: the `key_shuffle` negative control's gate-seed precision went 0.125 -> 0.1333 (recall 0.0984). The new logon key groups draw from the seeded shuffle before the process groups (`logon` sorts before `proc`); with logon held out of the draw it is 0.125 again and only `pdf_exploit_lateral` moves (1/8 -> 1/5), reproduced by `eval/twin/test_key_shuffle_rng_shift.py`. It still collapses at <= 0.25 x baseline and 19 of 20 sweep seeds collapse as before. The sweep worsts (precision 0.2745 -> 0.26, recall 0.2295 -> 0.2131) moved only because the worst seed changed, not because the control got stronger.
- Ratchet: recorded with `ratchet.py refresh --reason` (coverage value, `common` / `windows_eventlog` keyed and `source_emits_no_key` moved with the 18 logon keys; the linkable count is unchanged; the key-shuffle sweep worsts moved by the RNG reshuffle above). Two drops were accepted with `--lower`, each with its own evidence and reason in the history entry: `causal/coverage/unkeyed/no_producer_key_on_record` 4 -> 37 (evidence `eval/twin/test_keyed_coverage.py`; reclassification: the Windows source now keys some records, so its unkeyed record types are no longer a source property; no key was lost) and `causal/(observed/)key_shuffle/precision` 0.125 -> 0.1333 (evidence `eval/twin/test_key_shuffle_rng_shift.py`; RNG-stream reshuffle, still collapses at <= 0.25).
- Evasion floor: the `common_lateral_movement` reference burst is built from twin 4624 records, so their new `TargetLogonId` changed its measurement-input fingerprint. Refreshed with `evasion_cost.py --seed 7 --update-floor` (no `--allow-lower`): only the fingerprint line in `eval/adversarial/evasion_floor.yaml` changed; every measured cost value is identical.

### Changed (2026-12-02, roadmap S2: ADR-012 sender identity by credential, Proposed, owner decides)

- A causal key is `observed` only when ws1 verified a per-sender credential: `causal_alert.sender_binding` accepts
  `siem.sender.auth = {method, id}` with method `token` and hashes `[method, id]` as the sender. A peer address
  (Docker Desktop gateway, NAT, proxy, spoofed UDP source) and the shared `FENGARDE_INGEST_TOKEN` never give
  `observed`. `FENGARDE_WS1_DIRECT` is retired: it changes no key; ws4 logs a warning when it is set. No compose
  file on main set it, so the shipped default (`asserted` everywhere) is unchanged. Evidence: B8,
  `docs/live-verification-2026-12-02.md` section 5.
- ws1 HTTP ingest: optional per-sender tokens (`FENGARDE_INGEST_SENDER_TOKENS_FILE`, `<sender_id> <token>` per
  line, up to 4 tokens per id for rotation, constant-time comparison). Tokens are 32-512 printable ASCII and ids at
  most 31 characters, so a swapped line fails; errors name the line, never a value. A missing or invalid file, or a
  listener that does not start, makes ws1 exit with status 2 (it does not stay up looking healthy). Such a request gets `meta.sender_auth`; WS-2 copies it from `meta` only to
  `siem.sender.auth` (schema + `bus-topics.md` updated, additive).
- Twin: the observed pass gives each shipper its own token identity instead of `FENGARDE_WS1_DIRECT=1`. Same gate,
  seed and thresholds; numbers unchanged (61/61 gradable links, `key_shuffle` precision 0.125 / recall 0.0984, verdict pass). The
  scope negatives now run with the retired flag SET and include a shared gateway ip (must stay asserted; was an
  ungraded operator-error row) and the same gateway with per-sender tokens (must be observed, forger links 0).
- Tests: `tools/test_sender_trust_s2.py` (real ws1 -> WS-2 -> ws4, spoofed UDP / gateway HTTP / per-sender tokens,
  four mutants incl. the pre-S2 rule), `services/ws1-collectors/test_http_json_sender_tokens.py`.
- Not built: client-certificate identity (mTLS on ws1, syslog over TLS, proxy-verified cert); ws4 rejects those
  methods until a listener verifies them (next PR). ADR-012 gains section "Amendment S2" (Proposed).

### Added (2026-12-02, Windows Sandbox capture kit, roadmap RD1, lab files + one static lint test)

- `lab/windows/sandbox/`: `start-capture.cmd` (double-click) stages this repo's lab configs plus the Sysmon and Fluent Bit binaries the owner places under `tools\` (git-ignored, hashes printed, nothing is downloaded), writes a `.wsb` from `fengarde-capture.wsb.template` and starts Windows Sandbox with no network, clipboard, audio, video, printer or GPU, one read-only input mapping and one empty per-run read-write output folder. `sandbox-capture.ps1` (refuses to run outside the sandbox user) installs Sysmon, starts Fluent Bit and plays 19 marked steps: benign processes, a cmd -> powershell -> cmd process tree, a loopback connection between two processes, file writes, local account and logon activity (4720, 4625 x8, 4624, 4648), and a local attack simulation (discovery, encoded PowerShell, add to Administrators, scheduled task, account removal); it exports `records.ndjson`, `sequence-manifest.json` (steps, times, expected parent/child and connection pairs), `environment.json` and `SHA256SUMS.txt`, checks that the promised records exist (`DONE.txt` only when they do, otherwise `INCOMPLETE.txt` and the sandbox stays open), replaces the throwaway password in the output copy, then shuts down so everything else is wiped. The Administrators group name is resolved from its SID so the capture also works on a German Windows. README covers enabling the Windows Sandbox feature once (admin), the one double-click start, and that outputs are scrubbed and owner-reviewed before any commit. Not yet run: the owner runs it.
- `tools/test_lab_sandbox.py` (run_all_tests.sh tier fast): static checks only (wsb isolation and mappings, sandbox-only guard before any state change, no network or host-path access in the in-sandbox script, step markers, staging, `.gitignore`, README, and a PowerShell parse of both scripts where a PowerShell exists).

### Added (2026-12-02, ISM retention coverage test and sizing correction, roadmap S7, test + docs only)

- `tools/test_ism_coverage.py` (run_all_tests.sh tier fast): derives every index name WS-3 can write (`router.route()` for events of all three sectors, alerts, incidents, incident graphs and entities, default and a named tenant, plus the report index) and requires each to be matched by exactly one `ism_template` pattern of `contracts/opensearch-mappings/ism-*.json`, or to be listed in an explicit exemption with a reason. It also checks that `infra/provision.sh` installs exactly the policy files that exist, that a new `router.template_for` family is covered by the samples, that a stale exemption fails, and that the six policies keep their documented delete ages (90, 90, 400, 365, 365, 365 days).
- `incident-graphs*` and `entities*` were exempt when S7 landed: they were flat indices with one canonical document per id, updated in place, and ISM can only delete a whole index by age, so a 365-day policy would have deleted live graphs and entities a year after the index was created. S7b (`changelog.d/wp-s7b-date-bucket-graphs.changed.md`) date-buckets them by first-seen time and gives them 365-day policies, and the exemption is gone; only the pre-S7b flat `entities` / `incident-graphs` indices stay without a policy.

### Fixed (2026-12-02, docs/sizing.md retention note)

- `docs/sizing.md` listed `assets*` as an index WS-3 writes without a policy. WS-3 never writes `assets` (WS-6 keeps the inventory in SQLite; the `assets` template is unused). The section now lists only the two real unbounded indices, with the reason, and names the new test. The 2026-11-06 SSOT row carries the same correction.

### Added (2026-12-02, roadmap S3: hardened default profile for non-demo installs, includes console need C1)

- `infra/docker-compose.hardened.yml` + `make up-hardened`: base compose + the Caddy TLS override + this override.
  OpenSearch security plugin on (`infra/opensearch/hardened-entrypoint.sh` writes users `admin`, `kibanaserver`,
  `fengarde_indexer` with operator passwords before first boot; the image's demo users are not created; HTTP plaintext
  inside the compose network only, port not published), Dashboards login on, console login on (RBAC store in the ws3
  volume), `FENGARDE_PROFILE=prod` on all gated services, Caddy always on, Redis unpublished, syslog UDP on loopback
  (`FENGARDE_SYSLOG_BIND` to open it), API key pepper required, Grafana start-up guard refuses empty/`admin`/short
  passwords. Every required secret of the core stack (8, including the first console admin and the HTTP ingest token)
  is `${VAR:?}`: compose refuses to render without it; Grafana (opt-in profile) is checked by its start-up guard
  instead. Console session cookie `Secure`; the demo feeder never runs and ws1's mock seed is off (`WS1_SEED_MOCK=0`); OpenSearch healthcheck passes its password to
  curl on stdin. Needs Docker Compose 2.24+.
- `tools/check_open_surfaces.py` (+ `make check-surfaces`): renders the compose stack (docker compose config, or a
  built-in renderer) and lists every SECURITY.md surface as OPEN / CLOSED / ACCEPTED / LIMIT / INFO; `--strict` exits 1
  on OPEN and gates `make up-hardened` (with the observability profile). One line per published port with its reason
  (an unknown service's port is OPEN). Demo profile: 12 OPEN; hardened: 0 OPEN, 4 LIMIT (MFA opt-in, internal
  OpenSearch HTTP plaintext, demo transport certificates, default Dashboards cookie password).
- `tools/hardened_env.py`: writes `infra/hardened.env` (git-ignored, mode 600, never overwritten) from `secrets`.
- WS-3 `OpenSearchStore` sends HTTP basic auth when `OPENSEARCH_USERNAME` is set (none when unset: demo requests
  unchanged); `infra/provision.sh` authenticates every call through a curl config file.
- Tests (run_all_tests.sh tier fast): `tools/test_check_open_surfaces.py` (incl. 9 single-surface mutations and
  `--strict` exit codes), `services/ws3-indexer/test_opensearch_auth.py`.
- Docs: `docs/hardened-profile.md` (surface-by-surface design note, limits, manual live check), SECURITY.md demo vs.
  hardened note, secure-defaults pointer, README "Security" section and make targets, `make up` prints a DEMO banner.
  Claim rows `hardened-profile-config` (PASS, configuration) and `hardened-profile-live` (PASS, manual: booted by hand
  twice on 2026-12-02, the re-run on the review fixes; results in the doc; not in CI).

### Added (2026-12-02, release verification in CI)

- `.github/workflows/verify-release.yml`: after every Release run started by a tag push, and on demand for any tag,
  runs SECURITY.md's cosign commands against the published release (tarball bundle, SLSA provenance, every service
  image) and checks each image digest against the provenance subjects; fails on any mismatch. The image list comes
  from the verified tarball's `services/*/Dockerfile`, not a typed list. A PR that edits the workflow runs it against
  the latest release. REPRODUCE.md now cites this workflow instead of the 2026-10-22 manual check of v0.11.3.
- Every check is pinned to this repository and the exact tag: the tarball and image identity is the literal
  `release.yml@refs/tags/<tag>` (`--certificate-identity`), and the SLSA provenance, whose certificate names the
  shared generator, must also carry this repository and tag as the calling workflow
  (`--certificate-github-workflow-repository/-ref`) and in its `configSource`. Negative controls (another repository
  or another tag) must be rejected. SECURITY.md and REPRODUCE.md show the same pinned commands; the earlier
  documented regex accepted any version tag, and the provenance command accepted a file made by any repository using
  the same generator (review of PR #247).

### Changed (2026-12-02, OpTC dropped for causal grading, roadmap RD2, docs only)

- `docs/ungraded-data-licences.md` (B6 section), OpTC column and verdict: from "RUN, conditional" to **DON'T RUN for causal grading**. The owner and the planning session read the release note on 2026-12-02 (login) and a 2 GB head sample of the first file was read locally (nothing committed). The release note's eCAR example does not match the data: the records are ETW kernel traces (`MSNT_SystemTrace`), and Process Start carries `ProcessId` and `ParentId` integers plus `UniqueProcessKey` (a kernel object address, child only) but no process GUID and no parent key, so parent links are PID-only and cannot be causal under ADR-012 (condition (a) fails). Labels are per event, per host and a red-team timeline (fine, but moot). Size: `OpTC/24Sep19/Sys652.dat` is 12.3 GB for one host-day; 9.3 TB unpacked, 287.59 GB compressed. Licence: the page says CC BY, the release note says public domain / Distribution A. Detection-only use would need an ETW parser, not planned.

### Added (2026-12-02, ADR-012 keyed coverage by source and rule family, roadmap B4)

- `eval/twin/keyed_coverage.py`: keyed coverage per trigger source, rule family and rule, with one reason per unkeyed attack alert read off ws4's own key extraction (`source_emits_no_key`, `no_producer_key_on_record`, `pid_only`, `scope_missing`, `weak_value`, `key_not_on_alert`). Pooled in `report.causal_links_pooled`, checked to add up in the `scenario_matrix` self-check, ratcheted (`causal/coverage/...`) and on `eval/SCORECARD.md` next to precision. Test `eval/twin/test_keyed_coverage.py`; claim row `causal-keyed-coverage`. `report._chain_ingest_ids` is the one ingest-id scheme the alerts and the split share.
- **Measured (seed 7, SYNTHETIC builder-authored telemetry):** 126 of 297 attack alerts (0.424) carry keys, every one triggered by a Sysmon (61 of 69), Suricata (34 of 34) or Zeek (31 of 31) record; by rule family `common` 76/166, `win` 50/77, every other family 0 (agent 0/17, ot 0/13, dc 0/11, bank 0/8, n8n 0/2, cloud, email, m365 0/1). Unkeyed 171, reason read off ws4's own key extraction: 146 `source_emits_no_key`, which is CORPUS-relative (no record of that source in this corpus had a key): 18 of them are twin data, Windows 4624 (17) and 4672 (1) records authored without TargetLogonId / SubjectLogonId, which the Windows parser maps to a logon key when present; for the other Windows triggers (4104, 1102, 7045, 4728 / 4732 / 4726, 5136) the parser maps no key for that record type; the rest come from sources with no producer id (Active Directory 4625, syslog, ASA, DNS, CloudTrail, OPC UA, Modbus, vSphere, ...). 17 `scope_missing`: the mcp_agent parser stamps no key scope (the ADR-012 agent_session scope is not implemented), so no agent key reaches an alert. 4 `pid_only` and 4 `no_producer_key_on_record`: twin Sysmon records built without ProcessGuid (real Sysmon carries it). 0 `key_not_on_alert`. The twin has no Security 4688 or 4662 trigger. `keyed_linkable` beside `keyed` (owner decision 2026-12-02: only keys ws8 can link, proc / flow / agent; a logon key is keyed, never linkable): 126 of 297, equal to keyed, because no twin alert carries a logon key; on real Windows Security data the two differ (the B7 lab's keyed 4624 / 4648 carry logon keys only).
- Real lab slice (B7, measured locally on one machine, not in the repo): Sysmon 1 / 5 / 11 records always carry ProcessGuid, Security 4688 never (PID only), and the real Security 4624 / 4648 records were keyed (logon); only 2 of 12 alerts carried a key, and every lab key was scope trust asserted (no shipper_ip, FENGARDE_WS1_DIRECT unset).

### Added (2026-12-02, roadmap S13: proposal, accepted with amendments by the owner)

- `docs/proposals/2026-12-reconstructed-process-links.md`: ADR-012 amendment (accepted with amendments 2026-12-02) for a separately labelled
  `reconstructed` process-link tier (host + PID + start time, tracked over 4688/4689 and ETW process start/end) for
  sources without a producer process GUID; never causal, graded against Sysmon `ProcessGuid` on the same hosts; links a child to its nearest alerted ancestor. No code changed.

### Changed (2026-12-02, roadmap S5: benchmark refreshed at 58 rules, docs + synced nightly rows)

- `benchmark/README.md`: dated current snapshot on the 58-rule build, read from the existing lanes: nightly 2026-12-01 (Nightly Eval run 46738677661 on `cdddafd`, `rules loaded : 58`, Q13 subset: 3,346 records, macro-F1 0.875, `priv_grant` TP=3, `after_hours_admin` TP=4, `bruteforce_sourceless` TP=2, FP=FN=0, parser coverage 43.2%) and the full corpus 2026-12-02 (workflow_dispatch run 46898645052 on `362e4c2`: splunk 1,034 files / 263,261 records + EVTX 278 / 2,082, 0 mismatches, 0 dead letters, FP=FN=0 on all 6 graded rules, true positives identical to the 46-rule runs; blind recall 15 of 331 fetched techniques with a hit, up from 6). Still 6 of 58 rules graded on real data; 13 ungraded rules fire unlabelled; `password_spray` fixture-only. The 46-rule tables stay as earlier, not-comparable snapshots; parser count corrected to 21.
- `eval/trend.jsonl`, `eval/twin/report.json`, `benchmark/results.json`, `eval/trend_viewer.html`: synced from Nightly Eval run 46738677661's `detection-accuracy-trend` artifact (the documented no-auto-commit convention).
- Claim row `eval-detection`: note cites the dated numbers.

### Fixed (2026-12-02, README claim wording, roadmap D1, docs only)

- `README.md`: the hero line no longer says "verified incident" (it says "an incident with a hash-chained evidence package"); the intro says "a typed graph" instead of "a causal graph" (ADR-012: "causal" only for key-linked links); the syslog row now says plaintext TCP syslog (RFC 6587, port 5515) ships and TLS (RFC 5425) is planned, and the ports table lists 5515/tcp.
- `docs/claims.yml` / `CLAIMS.md`: `hero`, `intro-pipeline` and `notdone-syslog` move to PASS with the new wording; `why-evidence`, `cap-causal-graph` and `causal-key-linked` stay INSUFFICIENT with exit conditions updated for B3 (#221): what remains is a real capture graded through the gate (RD1/RD2). `perf-zero-infra` stays INSUFFICIENT: a re-measure on a contended host was discarded and is pending on an idle one.
- Not changed: `docs/index.html` and the console Sources text still say "verified incident" / UDP only.

### Fixed (2026-12-02, lab scrubber: profile-path user names with spaces, roadmap S8)

- `tools/alert_labeller.py` `_PROFILE_RE` cut the user segment of `C:\Users\<name>\...` and `/home/<name>/...` at the first space, so "Ann Marie Smith" became a pseudonym plus "Marie Smith" left in the path (found while scrubbing the B7 lab slice). A spaced name is now taken whole when a path separator, a quote or the end of the line follows; a name followed by plain text ("C:\Users\bob ran x") is still cut at the first space and the text kept. The same cut also pseudonymised the "All Users" public profile into "user-<hash> Users"; public profile directories with spaces (`All Users`, `Default User`) now stay readable. The publish re-scan gate uses the same pattern, so it flags an unscrubbed spaced name. Known limit: a spaced name that ends mid-sentence with no delimiter is still cut at the first space.
- Test `tools/test_alert_labeller.py::test_scrub_profile_path_user_with_spaces` (fails on the old pattern, passes on the new).

### Added (2026-12-02, roadmap R6: governance, docs + one consistency test)

- `GOVERNANCE.md`: roles; contributor ladder (first contribution via `good first issue`, regular contributor, reviewer)
  with written criteria per step; owner decision: the ladder is the only route, no paid or swapped review. Single-
  maintainer merge policy stated plainly: branch protection requires one approving review, nobody else qualifies yet,
  so merges use an admin bypass of that review, each with the owner's written OK for that PR given before the merge
  (a merge by the owner's account alone is not evidence of an OK, since AI sessions run `gh` with those credentials); required CI still has
  to pass; an independent (today usually AI) review is recorded but is not the qualified second reviewer; the bypass
  ends for routine merges when one person reaches the reviewer step. `author-verified` label convention for results
  only their author has run, from this PR on (existing numbers not marked yet), and how it becomes "reproduced by @name".
- `MAINTAINERS.md` (one maintainer, no reviewers yet). `.github/CODEOWNERS` gains a catch-all and the security-relevant
  paths (rules, ws4, sessions, evidence package, workflows, SECURITY/GOVERNANCE/MAINTAINERS); the eval ratchet entries
  are unchanged.
- `tools/test_governance.py` (run_all_tests.sh tier fast): CODEOWNERS owners are in MAINTAINERS.md, its paths exist,
  the catch-all comes first; GOVERNANCE.md states the policy, ladder and label; links resolve; CONTRIBUTING links it.
- CONTRIBUTING: governance section.

### Added (2026-12-02, roadmap R4: TESTING.md and issue forms, docs/templates only)

- `TESTING.md`: the paths an outsider can run (one-minute `fengarde-demo`, `make e2e`, `make test`, full stack, project
  page), what each shows and does not show, which issue template fits which result, what to redact, and that failed
  runs are welcome and counted (owner decision: run reports, failures included, are the first adoption measure).
- `.github/ISSUE_TEMPLATE/`: issue forms `run_report.yml` (OS, Python, Docker or not, which path, outcome, output),
  `install_problem.yml`, `demo_feedback.yml`, `detection_feedback.yml`, `evaluation_finding.yml`, and `config.yml`
  with a private security-advisory link. The five existing Markdown templates are unchanged.
- `tools/test_issue_templates.py` (run_all_tests.sh tier fast): every form parses against the issue-form fields used,
  ids and labels are unique, TESTING.md's local links resolve and it links every form, README links TESTING.md.
- README "Try it" and CONTRIBUTING link TESTING.md.

### Added (2026-12-02, roadmap R5: REPRODUCE.md, docs + one lint test)

- `REPRODUCE.md`: how an outsider checks the project without trusting it: release signatures and SLSA provenance
  (commands from SECURITY.md; v0.12.0 not re-verified for this page, last recorded check v0.11.3), the one-minute path
  and its stage test, the claim register check, the scorecard rerun, the causal-link gate, and the R3 offline evidence
  verifier, each with what a pass shows and does not show. Limitations: synthetic data, laptop-scale capacity, evidence
  rebuilt from the store and not sealed, stub AI, the project page is a stale recording. Snapshot dated 2026-12-02.
- `tools/test_reproduce_doc.py` (run_all_tests.sh tier fast): relative links and anchors resolve, every script, make
  target, console script and claim row it names exists, the snapshot is dated, the three required limits are present.
- README "What is real" links REPRODUCE.md.
- Review of PR #230: section 6 and the limitations say exactly what the verifier covers (the chained blocks) and what no
  hash covers (top-level `tenant_id`, `primary_alert_id`, `built_at_ms`, `provenance`, extra keys); the 150 events/s line
  carries its "lag flat only for the first 6 minutes" caveat; the report section names the existing `author-verified`
  label; `tools/test_reproduce_doc.py` also checks every status the page quotes for a claim row.

### Added (2026-12-02, roadmap R3: offline evidence verifier, tools/CI/packaging only, no services/ change)

- `tools/verify_evidence.py` (`fengarde-verify FILE` after `pip install -e .`): checks an exported evidence package JSON
  offline with WS-3's own `verify_evidence_package()`, loaded by file path (no stack, network, bus, store or service
  config; the module is stdlib-only). Prints `PASS`, or one line per failure naming the block (exit 1); exit 2 for an
  unreadable file or invalid JSON. Help text, output and README say what a PASS is not: proof that the stored data is
  unchanged since ingest (the package is rebuilt from the store, not signed or anchored; roadmap S1).
- `fengarde-demo --evidence-out FILE` writes the one-minute path's evidence package. Committed synthetic sample
  `fixtures/evidence/sample-evidence-package.json` (16 blocks) exported that way.
- `tools/test_verify_evidence.py` (run_all_tests.sh tier fast): the sample passes; a one-byte tamper inside an event
  block fails naming that block; an edited head, a dropped block and a swapped order fail; an isolated interpreter
  imports nothing outside the stdlib; a fresh demo export passes. CI job `one-minute-path` also runs the installed
  `fengarde-verify` on a fresh export and the sample.
- README: "Try it" row and a "Checking an evidence package offline" section. Claim register row `try-verify-evidence`
  (PASS, narrow); guard row `evidence-tamper-evident` stays NOT TESTED.
- Review of PR #228: coverage stated exactly. The chained blocks, head, block count and package_id are covered; the
  top-level `tenant_id`, `primary_alert_id`, `built_at_ms`, `provenance`, extra top-level keys and extra keys inside a
  block are hashed by nothing, so edits to them still pass. Help text, PASS output, README and claim row say so, and the
  test pins each as a known limit (roadmap S1 must flip it). The CLI answers valid non-object JSON with a failure line
  (`verify_evidence_package()` raises on it; not changed here), prints which `evidence_package.py` judged the file, and
  warns when that code comes from the current directory instead of its own checkout.

### Fixed (2026-12-01, docs truth pass, docs only)

- Stale status text corrected against the code and GitHub: `SSOT.md` (baseline note, branch rows for PRs #213, #214, #217, #218 and #131 now say merged, ADR count 12, the never-committed WS-8 build-plan row), `README.md` and `docs/deployment.md` (latest tag v0.12.0), `docs/upgrade.md` (0.12.0 dated 2026-11-19 as in this file), the edge-time proposal (superseded by ADR-011), ADR-012 (PRs #152/#153 merged 2026-11-19), `benchmark/README.md` (rule count at snapshot), the periodicity spec (`window.py` path). Not changed on purpose: `docs/index.html` counts and the `SSOT.md` split (both decided separately).

### Changed (2026-12-01, roadmap S10: NIS2 incident draft timeline wording)

- `services/ws3-indexer/nis2_template.py`: the incident draft's "Causal timeline" / "Kausaler Ablauf" is now
  "Timeline of the incident" / "Zeitlicher Ablauf". Each line names its ADR-012 kind: entity edges read
  `entity-linked` (tactic-derived kinds such as `caused_by` are marked as MITRE labels), ADR-012 links read
  `key-linked` or `causal` by the same rules as the console's evidence panel (new `evidence_kind.py`; owner-ratified:
  agent_session never causal, a tie keeps causal eligibility only on process_tree), and a member alert with no edge or
  link gets its own line (the one-minute path listed 1 of 2 alerts before). A short gloss is printed only for kinds
  the draft uses.
- New `test_nis2_timeline_kinds.py`: 200 drafts (every basis x trust x order, DE and EN) say "causal" iff a link is
  causal by ADR-012; 9 mutations of the template and the kind rules are caught. Claim row `nis2-draft-causal-heading`
  is now PASS. `fixtures-ai-ot.json` regenerated (its incident reports changed). The demo's lab scenario is a
  recording and keeps the old heading in its pre-recorded reports until it is re-recorded on a live stack.

### Added (2026-12-01, ADR-012 order controls and hop rule on causal links, roadmap B3)

- `eval/twin/link_order_controls.py`: the ADR-012 s.3 order controls `mirror`, `swap` and `shift_1h` on the causal links, run in the asserted AND the observed pass (alert times rewritten before the real ws8, keys untouched), pooled in `report.causal_links_pooled`, blocking in the `scenario_matrix` self-check, ratcheted (`causal/(observed/)order/...`, `controls/{mirror,swap,shift_1h}_ok`) and on `eval/SCORECARD.md`. Test `eval/twin/test_link_order_controls.py` (a ws8 ignoring time breaks mirror and swap, a frozen ws8 clock breaks shift_1h); the real-storyline mutants are in `eval/twin/test_causal_gate_wiring.py` (f).
- `services/ws8-correlation/correlator.py`: `causal_path_label` and `CAUSAL_PATH_MAX_HOPS = 8` (ADR-012 condition 3; pure, read-only, nothing in the emitted payload changes). Test `services/ws8-correlation/test_causal_hops.py`: a path through an entity edge or a tactic label is never `causal`, a 9-hop keyed chain is capped at `key-linked`, and each rule is mutation-tested on the real ws8. Owner-ratified ADR-012 amendments (2026-12-01), implemented here: `agent_session` links are never causal (at most `key-linked`, labelled declared by the agent), and a `concurrent` tie keeps causal eligibility only on `process_tree`.
- **Measured (seed 7, SYNTHETIC builder-authored telemetry, both passes identical):** mirror keeps precision and recall at 61/61 and takes direction accuracy from 61/61 to 0/61 (40 `conflict` links); swap takes it to 42/57 and `conflict` from 0 to 11; shift_1h changes nothing. Findings: under swap precision and recall fall to 57/61 because a `network_flow` group of 3+ members is chained by time; the 21 flow links count in direction accuracy only through that chain order (per basis: `process_tree` 40/40 -> mirror 0/40, swap 29/40; `network_flow` 21/21 -> 0/21, 13/17), so on the 4 flow-only storylines mirror and swap pass by construction and only the 5 `process_tree` storylines can fail them. Thresholds, pins and `eval/twin/baseline.json` unchanged.

### Added (2026-12-01, Windows lab capture scripts, no code change)

- `lab/windows/`: `run-lab.ps1` captures real Security, System and Sysmon records with Fluent Bit to a local file (the script behind the 2026-11-13 lab runs), with its Sysmon and Fluent Bit configs and a README. Run only on a dedicated lab VM (owner decision, roadmap B7). `-Undo` restores the audit policy from a backup taken on the first run, restores the prior `ProcessCreationIncludeCmdLine_Enabled` value, and uninstalls Sysmon only if the script installed it. Captures contain the throwaway lab user's password in command lines; scrub before sharing.

### Changed (2026-12-01, roadmap M3, docs only: twin oracle `process_anomaly` inconsistency closed in the record)

- `SSOT.md`: the OPEN 2026-09-03 item (oracle declares `process_anomaly` a `no_rule_exists` gap while the scenario emits a real FC6 write) is marked RESOLVED. The oracle change itself already shipped on 2026-10-01 (`5d2aacb3`): `process_anomaly` declares `ot_modbus_unauthorized_write` (high), `known_inconsistency` is gone. Re-measured on `main` (seed 7): severity confusion **7 correct / 0 over / 0 under / 0 unexpected** (was 6/0/0/1); the frozen `baseline.json` has no such cell and no baseline-delta number moves. Stale oracle counts in the SSOT claims table corrected (6 referenced rule ids, 2 declared gaps; were 8 and 3). No oracle, scenario, baseline, ratchet or threshold change.

### Added (2026-12-01, roadmap B5 = ADR-012 WP 9: console edge/link evidence panel)

- Incident view: every graph edge is a keyboard-reachable button and a new "Key evidence between alerts" list shows the
  ADR-012 `links`. Selecting either opens a panel with the kind in ADR-012's fixed vocabulary (`entity-linked`,
  `time-ordered`, `key-linked`, `causal`), basis, the hashed keys (shortened, with namespace and roles), the ADR-011
  evidence interval, scope trust, order and a plain "not causal because ..." list, in German and English. The kind is
  derived strictly (`services/ws7-dashboard/app/src/lib/evidence.ts`, 16 unit tests): causal only for a process-tree or
  network-flow link with order forward (a tie is allowed on process_tree only), scope trust `observed`; `asserted` caps
  at key-linked; agent sessions always read "declared by the agent"; unknown values fail closed; entity edges stay
  entity-linked; a path through an entity edge is at best time-ordered; paths over 8 hops are capped.
- WS-3 `GET /incidents/{id}/graph` adds `keys` and `from_alert_ids` / `to_alert_ids` to each link, looked up from the
  member alerts' `causal_keys` (response only; the stored doc and the `incident.graph` bus payload are unchanged; a
  foreign-tenant alert never contributes). `services/ws3-indexer/graph_links.py`, test `test_graph_links.py`.
- Demo: third scenario `keyed` (`tools/build_keyed_fixtures.py`, staleness test `tools/test_build_keyed_fixtures.py`):
  the twin's keyed storyline `endpoint_macro_c2` through the real pipeline at the shipped-default scope trust
  (`asserted`), so its 16 links show as key-linked with the reason. `tools/console_e2e/demo.mjs` checks the panel (lab
  edge, keyed link, keys, DE, keyboard); `check.mjs` gains read-only panel checks for the live stack (not run here).

### Changed (2026-12-01, roadmap B5)

- Console wording: "Causal graph" / "Kausalgraph" is now "Typed entity graph with event-time evidence" /
  "Typisierter Entitätsgraph mit Ereigniszeit-Belegen" (ADR-012 s.3 wording table: no "causal" until the gate passes
  at scope `observed` on real data and the owner decides).

### Added (2026-12-01, roadmap R2: one-minute path, tools/CI/packaging only, no services/ change)

- `tools/fengarde_demo.py` (`fengarde-demo` after `pip install -e .`, or `make one-minute`): one command runs 32 synthetic raw
  lines (Cisco ASA port scan + sshd brute force from one IP) through the real WS-2, WS-4, WS-5 (offline stub), WS-8 and WS-3
  code on the memory bus, builds the incident's evidence package with WS-3's own route helper, runs
  `verify_evidence_package()`, and prints the German and English NIS2 incident drafts. A few seconds; zero infra.
- `tools/test_fengarde_demo.py`: skipping any of the 8 stages fails naming it; a tampered package fails verification and
  yields no draft. Wired into `run_all_tests.sh` tier fast next to `make e2e`.
- `pyproject.toml` gains `[project]` (PyYAML only, `fengarde-demo` console script; version 0.0.0, not published). New CI
  job `one-minute-path`: clean ubuntu runner, fresh venv, `pip install -e .`, `fengarde-demo`.
- README "Try it" gets the command as its first row (in a venv, since system Pythons refuse a bare `pip install`), labelled
  synthetic input and stub AI. Claim register: new rows `try-one-minute` (PASS) and `nis2-draft-causal-heading`
  (AHEAD-OF-EVIDENCE); `hero` stays INSUFFICIENT. CI job `one-minute-path` is required through `contract-tests`.

### Added (2026-11-30, ADR-012 pooled gate at scope trust `observed`, W3c, eval only; stacked on PR #213)

- `report.grade_causal_links(..., scope="observed")` rebuilds the alerts with `FENGARDE_WS1_DIRECT=1` (ws4 puts `siem.sender.ip` into the key hash and labels the keys `observed`; the twin builders already ship every host under its own stable `meta.shipper_ip`, which ws2 copies to `siem.sender.ip`, so no `services/` file changed). The SAME `causal_links.gate`, seed 7 and thresholds run beside the unchanged `asserted` pass, stored under `scenario_matrix` `causal_links.observed`. `scope_trust` is verified on the keys of the graded alerts and on the links ws8 emitted, not read off the env.
- `key_forge` now runs on the real storylines at observed scope (raw key material from ws4's own `causal_alert._candidates`; a second sender replays a genuine event's scope and value, plus the delimiter-collision pair). Scope negatives: flag unset, flag set but no `siem.sender`, and a one-shipper-ip proxy with the flag unset must never read `observed`; the proxy with the flag set WRONGLY is recorded, not graded.
- Ratchet `causal/observed/...` atoms, 11 scorecard rows, 2 new controls, test checks in `test_causal_gate_wiring.py`.
- **Measured (seed 7, SYNTHETIC builder-authored telemetry; `observed` here means the pipeline was configured with ws1 directly reachable, not that any real deployment is):** observed pass = 61 gradable links (40 `process_tree` + 21 `network_flow`) over 9 keyed storylines, precision, recall and direction 61/61, `key_shuffle` precision 0.125 and recall 0.098, verdict `pass`; 171 of 171 graded keys and 61 of 61 emitted links carry trust `observed`; `key_forge` produced zero forged-to-genuine links on all 9 storylines, at the shared-hash level and (after the PR #214 review) as an event-level forgery through the real ws4 with a same-sender replay as positive control; a mutation test (ws4 labels `observed` but hashes without the sender) turns the event-level `key_forge`, the pooled controls, the lane self-check and the ratchet atom red, while `scope_verified` alone (labels only) stays green. Known gap (roadmap B3, closed by the B3 entry above): no mirror / swap / shift_1h order controls on causal links and no mixed-path hop test yet. Declared `agent` keys and `agent_session` links are counted apart from `scope_verified`. Limits: the shuffle seed sweep is the same as asserted (19 of 20); a forger behind the SAME proxy ip joins genuine events and is labelled `observed` if the operator wrongly set the flag behind the proxy (with the flag unset it is labelled `asserted`).

### Added (2026-12-01, roadmap R1: claim register + count check, tools and docs only)

- `docs/claims.yml`: one row per public claim (every README claim anchor: hero, intro, Why bullets, callouts, Try-it rows,
  capability and eval table rows, performance tables; plus the project page counts and the ADR-012 causal wording), each
  with status (PASS / FAIL / INSUFFICIENT / NOT TESTED / AHEAD-OF-EVIDENCE), evidence paths and commands, where it runs and
  its exit condition. 56 rows: 36 PASS, 4 FAIL, 8 INSUFFICIENT, 5 NOT TESTED, 3 AHEAD-OF-EVIDENCE. Review fixes (2026-12-01): README HA text corrected from "about 1 s promotion" to the measured 5-7 s; evidence-package rows state that the package is built and verified in the same call (no tamper evidence for stored data) and a NOT TESTED guard row records it; `hero`, `try-make-demo` and `cap-console` downgraded to INSUFFICIENT; the count sweep also catches `N MITRE-tagged` and case variants.
- `tools/claims.py` renders `CLAIMS.md`; `--check` fails on a stale file, a README claim without a row, a quoted claim that
  changed without a register edit, a missing evidence path or a bad status.
- `tools/check_counts.py` derives rule, stable/experimental, MITRE and parser counts from `contracts/rules/*.yml` and the
  parser registry and fails when README.md or `docs/index.html` disagree. The page's stale 46 rules / 45 MITRE / 19 parsers
  are a pinned exception on register row `page-rule-count` (FAIL): any other wrong number fails, and so does the page
  showing the true count while the exception is still registered.
- `tools/test_claims.py` (21 cases) plants each mismatch and asserts the checks fail. All three run in `run_all_tests.sh`,
  tier `fast`.

### Added (2026-12-01, B6 dataset desk check, docs only)

- `docs/ungraded-data-licences.md` gains a desk check of ATLASv2 and OpTC for ADR-012 process keys: licence, label granularity, process-key availability, run / don't-run verdict. Primary pages only, nothing downloaded. ATLASv2: arXiv paper text is CC BY 4.0 but no dataset licence is stated, DON'T RUN yet. OpTC: CC BY per the page, conditional RUN pending the owner reading `OpTC-data-release.md`; **superseded 2026-12-02, see the Changed entry above: DON'T RUN for causal grading (RD2 dropped).** Process-creation GUID presence is UNVERIFIED for ATLASv2.

### Added (2026-11-26, ADR-012 pooled causal-link gate wired into the harness, W3b, eval only; stacked on PR #205)

- `eval/twin/report.py` gains `grade_causal_links` (one storyline: real parsers, real ws4 alerts, real ws8 `Correlator`, `causal_links.grade_storyline` plus the `key_shuffle` / `key_drop` / `key_collide` controls and an informational seed sweep) and `causal_links_pooled` (the unchanged `causal_links.gate` plus pooled coverage and control verdicts). `report.py`'s own AI-to-OT row is the honest `no_keys` with its alert coverage.
- `eval/adversarial/scenario_matrix.py` writes a separate `causal_links` section (never pooled into a mutation pass rate); a `fail` verdict or a failing `key_drop` / `key_collide` control blocks the lane, `insufficient_n` does not. The ratchet gets 43 `causal/...` atoms (`causal/gate_pass` is True only for `pass`); `eval/SCORECARD.md` gets 12 cross-cutting rows and one new limit (`causal_links_are_synthetic`). New test `eval/twin/test_causal_gate_wiring.py` (wired into the eval-twin tier).
- **Measured, pooled, seed 7, synthetic builder-authored telemetry (no real Sysmon, Zeek or Suricata capture exists in the repo):** 61 gradable links (40 `process_tree` + 21 `network_flow`) over 9 keyed storylines, largest storyline share 0.131; precision, recall and direction accuracy all 1.0 (61/61, Wilson 95% lower bound 0.941); `key_shuffle` at seed 7 takes precision to 0.125 and recall to 0.098; verdict `pass` at the ADR-012 thresholds, which were not touched. **The pass has a chance component:** the same control over seeds 0-19 collapses at 19 of 20 seeds; seed 1 leaves precision 0.275 (> 0.25). Coverage over all attack alerts of all 20 storylines is 126/297 = 0.424 (the 11 storylines without keys count as 0). `key_forge` is not run on the real storylines (ws4 hashes the raw key material away); it runs on the synthetic fixture only. Wording stays ADR-012 s.3's: scope is asserted by the record, so "key-linked", not "causal".

### Added (2026-11-25, network_flow causal-link storylines, eval only)

- The four `flow_*` twin storylines (`flow_suricata_c2_exfil`, `flow_zeek_ot_pivot`, `flow_suricata_modbus_sabotage`, new `flow_suricata_ci_runner_tunnels`) now raise several DISTINCT alerts per network flow (different rules or different hour buckets), so 21 trigger-level `network_flow` truth links are gradable (was 3 of 17), none above 6 per storyline. ws8 emits every one (precision 1.0, recall 1.0, seeds 7 and 11); `key_shuffle` collapses pooled precision/recall to 0.15/0.14 (seed 7). No change to `services/`; the grade is below the ADR-012 minimum n (40, 4 storylines), so the claim stays `insufficient_n`.
- Grader: ONE folded-alert attribution rule (`causal_links.step_of_alert` / `owner_items`: the earliest step owns an alert id that several steps mint), now shared by `causal_links`, `report.py` and `test_timeline_order`.

### Added (2026-11-26, spawn-chain `process_tree` truth for the keyed Sysmon storylines, PR #203)

- The five process-tree-keyed storylines (`endpoint_macro_c2`, `excel_loader_domain_abuse`, `outlook_script_backdoor`, `pdf_exploit_lateral`, `reader_staged_loader`) are now real spawn chains with fan-out, and their `process_tree` truth is derived from the RAW records only (`eval/twin/sysmon_tree.py`): link A -> B exists when B's trigger record is a Sysmon EID 1 whose `ParentProcessGuid` equals the process guid behind A's trigger, on the same `Computer`. Each step marks its alert-raising record (`meta.twin_trigger`). `acting_process` and helper-record relations are no longer graded; they remain as non-graded `context_links`. Outlook's mislabelled `net user /add` record is removed.
- Every builder-authored record carries `meta.twin_synthetic` and each oracle's `provenance.telemetry` says synthetic. **This is synthetic data: no real Sysmon capture exists in the repo, so none of this is evidence about real traffic.**
- Measured through the real ws8 on seeds 7 and 11 (identical), as reported in PR #203; not re-run for this entry: 40 gradable `process_tree` links over 5 storylines (8 each, 20% share each); precision, recall and direction accuracy all 1.0 (pooled Wilson lower bound 0.912); `key_shuffle` collapses precision and recall to at most 0.25 x baseline (seed 7: 0.107 / 0.075; seed 11: 0.167 / 0.125). The ADR-012 gate verdict stays `insufficient_n`: only one basis (`process_tree`) has 15 or more gradable links; the `network_flow` basis (the `flow_*` storylines) is the pending half (3 gradable links of 17 in the PR #201 run). The 40 truth links are checkable in the five `oracle_*.yaml` files (8 `causal_links` each).
- Recorded answer-key and baseline moves (owner-approved): `reverse_relationship / SURVIVED` waiver caps 10 -> 11 in `excel_loader_domain_abuse` and `outlook_script_backdoor`; keyed-storyline `known_gaps` declarations 104 -> 102; `oracle_mutate.py --update-baseline` (three mutants KILLED_HEADLINE -> KILLED_COUPLED); `ratchet.py refresh --lower` (32 atoms); the mutant-catalogue ceiling in `eval/twin/test_oracle_crosscheck.py` 90 * k -> 120 * k (measured 101.7 mutants per storyline over 19 storylines). `eval/twin/baseline.json` untouched.

### Added (2026-11-21, ADR-012 causal-link grader and key controls, PR #201)

- `eval/twin/causal_links.py` grades the emitted `incident.graph.links[]` against each oracle's `causal_links`, per storyline and pooled: precision, recall, direction accuracy and coverage, each with (k, n) and a Wilson 95% interval. A truth link is gradable only when both endpoint steps raised an alert; the rest are listed in `non_gradable` with a reason, never dropped. The gate returns `insufficient_n` (reasons listed, never a pass) below 40 gradable links, 4 contributing storylines, 2 bases with 15 gradable links each, or above a 40% single-storyline share; with enough data it passes only if `key_shuffle` collapsed precision and recall to 0.25 x baseline or less.
- `eval/twin/key_controls.py`: `key_shuffle`, `key_drop`, `key_collide`, `key_forge`. They perturb `causal_keys` on the alerts, re-run the real ws8 `Correlator` and re-grade; collide and forge build keys through the real `shared.causal_keys.key_hash`.
- Tests `test_causal_links.py` (57 checks) and `test_key_controls.py` (35 checks) are wired into the `eval-twin` tier. **The grader and controls are not wired into `report.py`, the ratchet, `scenario_matrix` or `eval/SCORECARD.md`**, so the scorecard carries no causal-link number yet. First run on the three `flow_*` storylines (PR #201): verdict `insufficient_n`, 3 gradable links of 17, 1 emitted link.

### Fixed (2026-11-20, gitleaks allowlists were being ignored in CI, PRs #197 and #200)

- `.gitleaks.toml` moves to `[[allowlists]]`: the UUID allowlist is unchanged, and a second allowlist applies only when the path is `eval/twin/oracle_*.yaml` AND the whole line is a `<rule_name>: <64 hex sha256>` provenance pin (rule names such as `common_password_spray` tripped the default `generic-api-key` heuristic, and per-commit fingerprints in `.gitleaksignore` broke with every new storyline). PR #197 states one case it did not verify: a real secret in a different line shape inside an oracle file.
- `.github/workflows/ci.yml` pins `GITLEAKS_VERSION: "8.30.1"` on the gitleaks-action step. The action installed gitleaks 8.24.3 by default, and `[[allowlists]]` only exists from 8.25.0, so CI had been ignoring every allowlist (the new oracles' pins were flagged for that reason). PR #200 reports the CI scan range for #192 clean on the official 8.30.1 release.

### Added (2026-11-20, flow-record rules for Suricata/Zeek, PR #199)

- Three rules so Suricata/Zeek flow records can raise alerts (nothing alerted on flow evidence before, so the `network_flow` storylines had 0 gradable causal links): `common_ids_high_severity_alert` (high; Suricata alerts with signature severity 1; stateful, threshold 1, grouped by `unmapped.ids.flow_id`, 3600 s window, so repeats on one flow share one `alert_id`), `ot_write_unlisted_source` (high, T0855; Modbus write function codes and DNP3 writes from a source not in the new `contracts/allowlists/ot_authorized_writers.yml`; `status: experimental`, off by default, empty allowlist), `common_large_outbound_flow` (medium; one flow of 1 GiB or more to a non-private destination, empty `large_transfer_destinations.yml`; `status: experimental`; alerts only when the flow closes). Rules 47 -> 50. No storyline drives `ot_write_unlisted_source` or `common_large_outbound_flow` yet: both have dated `unexercised` waivers in `eval/adversarial/technique_waivers.yaml`.
- Fixtures: real captures for the Suricata Modbus WrSingleCoil and the Zeek `modbus.log` rows; the severity-1 alert, the DNP3 write and both 1.2 GB flows are derived (a real record with one value changed) and labelled so. No fixture has been proven on a live sensor. `tools/check_rule_producers.py` now checks `or`/`not` conditions per alternative; test `services/ws4-detection/test_flow_record_rules.py`.

### Changed (2026-11-20, twin guards read known gaps from each oracle, PR #198)

- Owner decision of 2026-11-20: the twin eval guards read known gaps from each storyline's own oracle (`known_gaps:`, schema in `eval/twin/known_gaps.py`) instead of seven name-keyed waiver tables (`_ACCEPTED`, `_GAP_TECHNIQUE_WAIVED`, `_TRIANGULATION_WAIVED`, `_ORDER_BLIND`, `_WAIVED`, `_F2_CAP`, `_EQUIVALENT`; `_INERT_KEYS` stays). Kinds: `order_blind_join`, `accepted_disagreement`, `gap_technique_waiver`, `triangulation_difference`, `derive_waiver`, `f2_cap`, `mutant_survivor`; each entry carries a `since` date and a `reason`. A guard fails on an undeclared gap, a declaration of the wrong kind, or a STALE declaration (a gap that no longer occurs). The 74 legacy entries moved into the 11 then-existing oracles verbatim; the JSON outputs of `oracle_consistency`, `oracle_derive` and `oracle_mutate` are identical before and after (per PR #198). Tests: `eval/twin/test_known_gaps.py`.

### Added (2026-11-20, ADR-012 causal evidence keys, implementation, PRs #184, #193, #194, #195 and #196)

- Contract (#184, WP 2): optional OCSF fields `actor.process.uid`, `actor.process.parent_process`, `actor.session.uid`, `connection_info.uid`, `siem.key_scope` and `siem.sender` (old events still validate). New `services/shared/causal_keys.py`: canonicalisers for GUID, LogonId, flow id and agent session; empty, `-`, `0x0`, null-GUID and over-128-character values are dropped (never truncated); `key_hash` is a 16-hex sha256 over canonical JSON of [tenant, ns, sender, scope, value]. WS-2 stamps `siem.sender` from the collector's `meta.shipper_ip` and `meta.source` only, never from the event body.
- Parsers (#195, WP 3; #193, WP 4): Sysmon fills `actor.process.uid` and `actor.process.parent_process.{uid,pid,name}`; Windows Event Log (4624, 4672, 4648) and Active Directory (4624) fill `actor.session.uid` from the logon id; `suricata_eve` maps `flow_id` and `zeek_json` maps `uid` to `connection_info.uid` with a `siem.key_scope` of the sensor (and EVE host when present). `community_id` is recorded under `unmapped.community_id` only; no cross-tool linking is claimed. Values rejected by the canonicaliser set neither field. Fixtures are template-derived or derived from the real Suricata 8.0.8 / Zeek 9.0.1 captures, and are labelled so; no real Sysmon or Security capture exists in the repo.
- Alerts (#194, WP 5): `services/ws4-detection/causal_alert.py::build_causal_keys` (at most 6 keys, from the trigger event only); `make_alert` adds `causal_keys` only when non-empty, so keyless alerts and every `alert_id` are unchanged. Sender enters the hash and `scope_trust` is `observed` only with `FENGARDE_WS1_DIRECT=1` (default off) and a sender ip; otherwise the scope is `asserted`.
- Graph (#196, WP 6): `incident.graph` v2 gains additive `links[]` and `links_truncated` (version stays 2). Process keys link the earliest self holder to the parent-role holders; flow and agent keys form a time-ordered chain of at most n-1 links; logon keys emit nothing (so far). `order` follows the ADR-011 strict rule, `trust` is the weaker endpoint scope trust, asserted links are never called causal, links are capped at 1000, and cross-incident keys emit no link (counted in `ws8_links_cross_incident_suppressed_total`).

### Added (2026-11-20, ADR-011 edge time and direction, PRs #191 and #185)

- WS-8 (#191, WP-A): `incident.graph` v2 edges gain four optional additive fields computed in the same pass as the edges: `first_ts_ms`, `last_ts_ms`, `evidence_count`, `timed_evidence_count` (both times are null iff `timed_evidence_count == 0`). `ts_ms`, `kind`, `from`, `to`, `ordering`, `version` and the legacy metrics are unchanged; about +99 B per edge (ADR measurement). Test `services/ws8-correlation/test_edge_intervals.py`.
- Eval (#185, WP-C): `eval/twin/causal_order.grade_timed_edges` computes `directional_discrimination_timed` under the strict predicate (forward iff last(E_from) < first(E_to); ties and overlap count as concurrent), with Wilson intervals, ungradable reasons and an `insufficient_n` verdict; the score is None, never 0, when nothing is gradable. `eval/adversarial/order_controls.py` adds timed mirror, swap and shift_1h controls. Not wired into the report, ratchet or scorecard.

### Added (2026-11-20/21, keyed twin storylines, PRs #190 and #192)

- Five process-tree-keyed storylines (#192; names as in PR #203 above) whose raw Sysmon records carry `ProcessGuid` / `ParentProcessGuid` from a generator in `eval/twin/sysmon_tree.py` that does not import the shared key helper, each host on a distinct `meta.shipper_ip`; `eval/twin/keyed_funnel.py` measures the ADR-011 / ADR-012 sample-size bars.
- Three `network_flow`-keyed storylines (#190, WP-D2): `flow_suricata_c2_exfil` (Suricata `flow_id`, 6 truth links), `flow_zeek_ot_pivot` (Zeek `uid`, 6) and `flow_suricata_modbus_sabotage` (Suricata `flow_id`, 5): 17 truth links in total, keys minted by the builder in `eval/twin/flow_kit.py`, with bystander controls (same `flow_id` on another sensor; same PLC on another flow). PR #190 reports that the real parsers drop the flow key on Suricata dns/modbus and Zeek modbus records.
- The scorecard now registers 19 storylines (`eval/SCORECARD.md`: "55 tagged rules, 32 ATT&CK/ATT&CK-ICS/ATLAS techniques, 19 storylines"). All of it is synthetic twin data.

### Added (2026-11-21, Sysmon EID 1 process-creation rules, owner-approved)

- Eight single-event rules whose trigger is a process-creation event (Sysmon EventID 1; Windows 4688 fires them too when command-line auditing is on), one per common attack stage, so ADR-012 process-tree links can join two ALERTS that are a direct parent and child (the child alert's trigger event carries `actor.process.parent_process.uid`, the Sysmon `ParentProcessGuid`): `win_powershell_encoded_command` (medium, T1059.001), `win_lsass_dump_cmdline` (critical, T1003.001), `win_event_log_cleared_cmdline` (high, T1070.001), `win_service_created_cmdline` (medium, T1543.003), `win_shadow_copy_deleted` (high, T1490), `win_scheduled_task_created` (low, T1053.005), `win_certutil_download` (high, T1105), `win_local_account_created` (high, T1136.001). Plain case-folded substring tests, not classifiers; each rule file lists what it does not cover and which legitimate tooling will fire it. Rules 50 -> 58.
- Parser: `process_launch` (Sysmon 1 and Windows 4688) gains `image_base` (lower-cased executable basename) and `command_line_lc` (the capped command line, lower-cased), because the rule engine compares case-sensitively and Windows command lines are not. Additive; `command_line`, `image`, `parent` and `suspicious` are unchanged.
- Eval wiring (the rules fire inside two existing storylines, so the answer keys moved, each change recorded): `oracle_ransomware.yaml` closes the `inhibit_recovery` gap (T1490, `win_shadow_copy_deleted`) and records `incident_count` 2 -> 1 (the new alert names the account and the host but no attacker address, so only the account track holds the whole chain; the base atom stays 3 incidents); `oracle_phishing_bec.yaml` adds `win_powershell_encoded_command` as a second expected rule at `user_execution`; both new rule pins are marked as written after the oracle, not independent evidence. `eval/twin/oracle_derive.py` now models the engine's `contains` operator (it left it UNDECIDED before; `glob` still is), with parity checks in `test_oracle_crosscheck.py`; `oracle_strength.json` refreshed for seed 7 with two recorded KILLED_HEADLINE -> KILLED_COUPLED mutants; `test_storylines_wide.py` pins phishing_bec's two incidents at 5 and 3 alerts (was 4 and 2); the WS-5 triage labelled set stays byte-identical (54 cases; the committed real-model results are keyed to its sha, and those runs cannot be redone here): `build_labelled_set.py` disables the eight rules for its eval tenant (`POST_SNAPSHOT_RULES`, through the per-tenant `disabled_rules` mechanism) and projects the two new `process_launch` keys out, so the triage evaluation does not cover alerts from these rules; six rules are dated technique waivers (no storyline drives them yet).
- Tests: `services/ws4-detection/test_process_creation_rules.py` (positives with case variants and parent-any, near-misses, 4688, causal keys incl. parent/child key join), one parser test in `test_sysmon.py`, eight Sysmon EID 1 producer fixtures in `tools/check_rule_producers.py` (hand-written, not captures).

## [0.12.0] - 2026-11-19

_Headline: real input, sessions-only browser auth, tenant-scoped console feeds, and a live-verified operations path. Everything below up to the "prepared 2026-11-05" marker landed after the first 0.12.0 draft and ships in this release. Proven on the real compose stack on 2026-11-19 (`docs/live-verification-2026-11-19.md`): `make test-live`, `make chaos` (lost=0, duplicated=0), tenant scoping through nginx + OpenSearch, the HTTP ingest spool across a Redis outage, and backup/restore via the runbook. Not proven: a Linux host run, the HA profile, real Windows/Sysmon shippers beyond the lab captures. The incident graph is still entity-linked with direction from entity type; the event-time and causal-key work (ADR-011, ADR-012) is accepted but not implemented in this release._

### Upgrade notes

- **Breaks (browser console):** the browser no longer holds `FENGARDE_API_KEY` (`/api/config.js` is gone). With a key configured, console access needs RBAC: set `FENGARDE_RBAC_DB` and `FENGARDE_ADMIN_PASSWORD` (see `docs/upgrade.md`, "What the default compose persists"). Machine clients keep sending `X-Api-Key`.
- **Breaks (roles):** `/api/ops/*` and `/api/prom/*` are admin-only (401 anonymous, 403 other roles). `/api/alerts`, `/api/events` and `/api/ai-triage` now go through ws3 `/dashboard/*` and are scoped to the session's tenant.
- **Migrates (manual, optional):** `ai-*` triage documents written before this release carry no `tenant_id` and read as tenant `default`. Backfill or purge them with the `_update_by_query` / `_delete_by_query` snippets in `SECURITY.md` if you run more than one tenant.
- **Changed defaults:** TCP syslog `5515/tcp` starts in the default stack (loopback). `POST /v1/ingest` on `127.0.0.1:8554` needs `FENGARDE_INGEST_TOKEN`. ws1 now receives `INGEST_HTTP_SPOOL_PATH`, `INGEST_HTTP_SPOOL_MAX_BYTES` and `TENANT_ID` from the compose env (empty spool path = off, tenant `default`, as before). `/api/inventory/` is session-gated and nginx sends the server-side inventory key (`WS6_INVENTORY_KEY`).
- **New gate:** `FENGARDE_PROFILE=prod` refuses insecure start-up; it does not secure OpenSearch/Dashboards (see `docs/secure-defaults.md`).
- **Steps:** back up first (`tools/backup.py`, `docs/upgrade.md`), stop the stack with `docker compose ... down` (never `-v`, never `make down`), `git checkout v0.12.0`, `docker compose ... up -d --build`, verify (console login, `/api/ops/*` as admin, a test ingest). Rollback: no entry in this release declares an automatic store migration, so the image-only rollback in `docs/upgrade.md` applies; restore the backup if you purged or backfilled `ai-*` documents.

### Fixed (2026-11-19, live-run tooling defects)

- `tools/chaos_test.py` (`make chaos`) is re-runnable on a persistent
  OpenSearch: `verify()` now scopes each scenario's alert query to that
  scenario's own event-time minute (`Scenario.window_start_s`), so alerts left
  by an earlier run on the same fixed attacker IPs are no longer counted as
  duplicates (live false result: `lost=0 duplicated=40`). A real duplicate
  within the run still fails. Zero-infra test: `tools/test_chaos_query.py`.
- `infra/preflight.sh` recognises Git Bash/MSYS/Cygwin on Windows (was "Unknown
  OS ... cannot bless this machine"): skips `vm.max_map_count` (Docker Desktop's
  WSL2 VM) with a how-to-check note; docker/memory/port checks still run. Test:
  `tools/test_preflight_os.py`. README gains a "Windows without make" recipe list.

### Fixed (2026-11-19, PR #165 review: inventory under sessions-only auth)

- `/api/inventory/` is now `auth_request`-gated (session or key) and nginx sends
  the server-side key (`WS6_INVENTORY_KEY`, set from `INVENTORY_API_KEY` /
  `FENGARDE_API_KEY` in compose, default empty) to ws6, so logged-in users no
  longer get 401 on the Inventory view when a key is configured. Caller-supplied
  `X-Api-Key` still wins. Not tenant-scoped (see SECURITY.md). Removed the dead
  `/api/config.js` strip from `app/vite.config.ts`. Test: `test_fix_read_plane.py`.

### Added (2026-11-06, ADR 012 draft: causal evidence keys, docs only)

- `docs/adr/012-causal-evidence-keys.md` (Status: Proposed, owner sign-off pending; builds on the also-Proposed ADR 011) defines when an
  incident-graph link may be called causal (equal process/logon/flow/agent-session key, ADR-011 order, every hop keyed), inventories which
  real log keys each parser keeps or drops, and specifies the OCSF, alert (`causal_keys`) and `incident.graph` (`links[]`) additions plus a
  causal-link precision/recall metric with a new key-shuffle control. Measured: 0 of 494 twin events (11 storylines, seed 7) author any
  ProcessGuid, LogonId or flow id, so no causal-link score can be computed yet. No code, contract, eval or README change.

### Added (2026-11-06, ADR 011 draft: WS-8 edge time, docs only)

- `docs/adr/011-ws8-edge-time-direction.md` (Status: Proposed, owner sign-off pending) proposes optional additive event-time
  evidence fields on `incident.graph` v2 edges and a new time-aware graph metric with a stated minimum n. No code, contract,
  eval or README change; `docs/adr/README.md` index updated. Options A and B of the 2026-10-02 proposal were already shipped. The `[MEASURED]` numbers are reproducible from the repo (`docs/adr/011-measurements/`, manual scripts, not in CI; re-run 2026-11-07, all identical). Status still Proposed; the owner asked on 2026-11-06 to leave the CHANGELOG until the tag, so this entry is open for removal (ADR checklist item 13).

### Added (2026-11-06, WP-4.5: licence record for public data candidates for the ungraded rules)

- **`docs/ungraded-data-licences.md`**: each public dataset candidate the survey looked at for
  the ungraded OT / M365 / mail / agent rule families is recorded with a verdict (clauses read at
  the source for the HAI, Nature, invictus-ir and SpamAssassin rows; SWaT/WADI/EPIC rest on the PR review's web check, not re-fetched). **Cleared to use:** HAI 23.05 +
  HAIEnd (ICS/OT — CC BY-SA 4.0 per the README license section, CC BY 4.0 per
  the repo's own metadata; discrepancy recorded, both BY-family) and the
  Office 365 Unified Audit Log BEC dataset by invictus-ir (CC BY 4.0 — real
  victims' inbox-rule / mailbox-permission records containing personal data;
  the closest fit by README). HAI is licence-cleared only: it is sensor CSV
  and has no input for any of the 7 `ot_*` rules.
  **Rejected:** SWaT/WADI/EPIC (SUTD free click-through terms that forbid sharing; open to non-academics too), the
  Nature real-world ICS dataset (CC BY-NC-ND), the Morris/UAH ICS sets (cite
  request, no licence text). **Not fitting:** SpamAssassin public corpus and
  Enron (spam/ham and historical corpora — no macro-attachment labels).
  **None found:** agent/MCP tool-call traffic in this survey (no exhaustive
  search; MITRE ATLAS is knowledge, not logs) — the agent + mail families stay ungraded.
- **Governing statement recorded verbatim: ungraded rules stay ungraded
  until real data exists.** This WP downloads, ingests and commits NOTHING —
  it is the licence record; a follow-up WP must fetch, replay end-to-end into
  OCSF, and grade before any rule leaves the ungraded column (scorecard's
  fixture-only discipline already keeps them out of the graded rows).

### Added (2026-11-06, WP-3.4: sizing and retention guide from the measured loadtest)

- **`docs/sizing.md`**: operator sizing + retention guide built ONLY from
  measured numbers in `benchmark/loadtest.md` (headline: ~150 events/s held
  by one WS-4 replica for 12 min — §5c — and, for three replicas, 100
  events/s as a 12-min soak — §4d — with 300 events/s only as a 40 s ramp
  step — §5b — all on one contended laptop; the supporting points at
  60/500 events/s with their caveats). Explicitly no
  extrapolation: the not-measured list (idle host, >12 min, multi-node
  OpenSearch, >500-800 events/s, Windows-heavy mix) is restated with the
  benchmark's own wording, and storage sizing tells the operator how to
  measure their own bytes/event rather than inventing a number.
- **Retention documented**: the six ISM policies in
  `contracts/opensearch-mappings/ism-*.json` tabulated (events-common 90d;
  data-center events 7d warm + 90d delete; PCI banking events 30d warm +
  400d delete; alerts 365d; incidents 365d; reports 365d); `incident-graphs*`, `entities*` and `assets*` have no policy, how they attach
  (`ism_template` patterns via provision.sh), and that matched indices only
  are covered.

### Added (2026-11-06, WP-3.3: backup covers every non-Docker store + upgrade/rollback runbook)

- **`tools/backup.py` now bundles the two host-only stores it previously
  missed** alongside the RBAC DB and contracts: the WS-6 inventory API-key
  store (`--keystore-db`, default `$INVENTORY_KEYSTORE_DB`, same hot sqlite
  `.backup()` treatment as RBAC; `:memory:` skipped) and the WS-3 audit log
  (`--audit-log`, default `$FENGARDE_AUDIT_LOG`, a plain JSONL file). Same
  fail-closed discipline as RBAC: an explicitly configured store whose path
  does not exist refuses the archive instead of silently omitting it.
- **`tools/test_backup_restore.py`** gains an all-stores round trip (fast
  tier): one archive carries RBAC DB + keystore + audit log + contracts; each
  store is then mutated in place (user deleted, key revoked, audit lines
  appended) and the restore brings back the ORIGINAL state -- the exact
  backup-then-restore an operator runs before an upgrade or a rollback.
- **Review fixes on PR #167 (each reproduced failing first, regression test in
  `tools/test_backup_restore.py`)**: `INVENTORY_KEYSTORE_DB` now defaults to
  `INVENTORY_DB` like `ws6-inventory/app.py` (the default config used to exit 0
  with neither the keystore nor the inventory data), `--inventory-db` added for
  a separate inventory file; WS-1 spool files and plugin rule dirs are backed
  up when configured; unconfigured stores and the permanent out-of-scope list
  (OpenSearch, Redis, GeoIP map) are printed on stderr and recorded in
  `manifest.json` (`not_backed_up`); the audit log is copied under its own
  `.lock`; SQLite is opened via an encoded URI (a `%` in a path broke it);
  `restore.py --force` deletes leftover `-wal`/`-shm`/`-journal` sidecars (a
  stale WAL resurrected post-backup rows) and an unforced restore refuses
  them; restore prints absolute `landed` paths and says they are not the
  configured paths. `docs/upgrade.md` documents the Docker-volume extraction
  step and states plainly that it is **untested against a live compose stack**;
  the invented `/data/keystore.db` fallback is removed.
- **`docs/upgrade.md`**: per-release upgrade/migration-note convention
  (every CHANGELOG release section documents its own upgrade contract),
  the standard no-migration upgrade procedure, migration-release guidance,
  and a two-layer documented rollback (image-tag rollback vs
  backup-then-restore), with the honest scope boundary stated (events/alerts
  live in OpenSearch and need its native snapshot API).

### Fixed (2026-11-06, WS-1 HTTP ingest spool drain)

- **The HTTP/JSON ingest spool now drains.** `INGEST_HTTP_SPOOL_PATH` wrote a
  bounded spool (FIFO, byte-capped) but nothing ever replayed it — only the
  UDP (and later TCP) syslog loops owned drain threads, so HTTP-spooled
  events sat until the cap and then the edge dropped. The HTTP collector
  (`HttpJsonCollector`) now starts its own `http-json-spool-drain` thread that
  replays the spool into the bus every `spool_drain_interval_s` (default 5 s).
  The loop sleeps on its own stop event; a first version waited on the
  listener's already-set "running" event and busy-spun (measured in review:
  2216 passes in 2 s, ~92% of a core) — `test_drain_interval_is_honored` fails
  on that code (400 passes in 1.2 s at a 0.25 s interval).
- **Delivery is at-least-once, not exactly-once.** A hard crash after k events
  were produced but before the spool file is rewritten replays those k events
  (review reproduced 900 duplicates from 1000). `BoundedSpool.drain_into` gains
  `checkpoint_every`; the HTTP loop passes 500, so a crash re-replays at most 500
  events (cost: one fsync'd rewrite of the remainder per 500 events). Replays
  keep `meta.ingest_id`, WS-2 carries it to `siem.ingest_id` and WS-3 indexes on
  it, so duplicates collapse to one document (the test pushes every event through
  WS-2 `normalize_one` + WS-3 `route` + `MemoryStore` twice: 2 docs, not 4;
  not run against a live OpenSearch). The syslog loops keep the old
  one-rewrite-per-pass behaviour.
- **A stuck spool is visible and one bad event cannot wedge it.** `drain_into`
  gains `skip_poison` (HTTP loop: on). If the head event fails twice and one of
  the next three then succeeds, the bus is up and the failing events are moved
  to `<spool>.dead` (fsync'd, capped at the spool byte cap) instead of blocking
  everything behind them. A plain outage (everything fails) dead-letters nothing.
  This is a heuristic: a transient error that hits the same event twice while
  the next event gets through also dead-letters it. Replay order is not
  preserved across a dead-lettered event. New `/metrics` leaves:
  `http_spool_pending_bytes`, `http_spool_pending_events` (live),
  `http_spool_replayed`, `http_spool_drain_passes`,
  `http_spool_drain_failed_passes`, `http_spool_dead_lettered`,
  `http_spool_dead_letter_write_failures`, `http_spool_corrupt_lines_skipped`; a
  throttled (30 s) `http spool drain: bus refused spooled events` warning logs
  the last error.
- **Outage latency and gauge fix.** With Redis down each HTTP event paid the
  client's connect/retry timeout (~3.4 s) before being spooled, so a 12-event POST
  took ~60 s. After one bus-unavailable produce failure (not a payload
  TypeError/ValueError) the collector spools the rest of the batch and following
  batches for 3 s without touching the bus (only when a spool is configured).
  `http_spool_pending_events` was the line count at the end of the last drain pass,
  so events spooled after that pass were missing (14 vs `http_events_spooled` 15);
  it is now counted live from the spool file (non-blank lines). It can still differ
  from `http_events_spooled` (a lifetime counter) after replays or dead-lettering.
  `infra/docker-compose.yml` now passes `INGEST_HTTP_SPOOL_PATH` (empty = off),
  `INGEST_HTTP_SPOOL_MAX_BYTES` and `TENANT_ID` (default `default`) to ws1-collectors.
- **Ordering caveat.** While the bus is up, live batches are produced directly
  and may overtake older spooled events: FIFO holds within the spool only.
- **Test** `test_http_spool_drain.py` (fast tier): real collector, real HTTP,
  flappable bus — bus down → 202 spooled, outage drains lose/duplicate nothing;
  bus up → replay and empty spool; interval honored; stop()/start(); crash
  mid-drain is at-least-once and bounded; duplicates collapse downstream;
  poison dead-lettered while an outage is not.
- **Enablement** `infra/docker-compose.homelab.yml` switches
  `INGEST_HTTP_SPOOL_PATH` on in the ws1-spool volume. It adds a file that PR #154
  (WP-2.1) also adds under the same name: the two branches conflict (add/add, plus
  CHANGELOG/SSOT); whichever merges second must be resolved by hand.

### Security (2026-11-13, WP-6.2: tenant/role scoping for the dashboard's OpenSearch-direct routes — follow-up to PR #165)

- **Console feeds are tenant-scoped.** nginx `/api/alerts`, `/api/events`, `/api/ai-triage`
  no longer query OpenSearch directly behind an any-credential `auth_request`; they
  proxy to new ws3 `GET /dashboard/alerts|events|ai-triage`, which return the same
  OpenSearch-shaped body (console `api.ts` unchanged) filtered via
  `_list_tenant_filter`: a session sees only its tenant, admin and the machine key see
  all, anonymous gets 401 with RBAC on. New `StorageAdapter.dashboard_hits` (memory +
  OpenSearch). The nginx `gte` map moved into ws3 (same rule: digits else 0).
- **`/api/ops/*` and `/api/prom/*` are admin-only.** New ws3 `GET /auth/check-admin`
  (key or admin session 200, anonymous 401, other roles 403) replaces
  `/auth/check` as their `auth_request` target.
- Behavior change: a missing index yields `200` with empty hits instead of
  OpenSearch's `404` on those three console routes.
- Tests: `services/ws3-indexer/test_dashboard_scope.py` (new), extended
  `test_fix_read_plane.py`, `test_opensearch_list_default_filters.py`,
  `test_route_decomposition.py`. Not run: a live console + OpenSearch end-to-end.

### Fixed (2026-11-19, PR #178 review: console follow-ups)

- Console no longer polls the six admin-only `/api/ops/*` feeds unless the session
  role is admin (they 403 for analyst/read_only); the Operations view says so.
- An admin's tenant filter is sent as `tenant_id` to `/api/alerts`, `/api/events`
  and `/api/ai-triage`, so ws3 narrows server-side instead of the client filtering
  the newest 50/100.
- Docs: pre-upgrade `ai-*` documents lack `tenant_id` and read as tenant `default`;
  SECURITY.md has `_update_by_query` / `_delete_by_query` snippets (not run).
- `live_nginx_check.py` now also asserts `?gte=`/`tenant_id=` forwarding, the
  `/api/prom/*` admin gate and the `/api/inventory/` gate; it fails on the
  pre-fix inventory location.

### Honesty (2026-11-04, WP-4.6: AI triage is a seam, not a feature — engine named per verdict)

- Per-alert incident report (`services/ws3-indexer/reporting.py` template)
  now carries an **AI triage** section naming the engine on every verdict
  (generic report only; the NIS2 template report has no AI section):
  `stub` vs `ollama/<model>` (+ verdict, level, summary), and stating
  explicitly when NO verdict exists — a report never implies a model ran.
  (The console already names the engine per alert; Alarms view.)
  The report joins the separate WS-5 `ai-*` doc, tolerates a failing lookup
  (report says no AI verdict), and flattens newlines in verdict text so it
  cannot forge report lines.
- README + `eval/llm_triage/README.md` state the bar a model must clear
  before AI triage may be called a feature (on the committed 54-case set,
  `--direct`: beat the always-malicious baseline AND the score-driven stub,
  abstain < 20 %, error < 5 %, stub share 0 % — the thresholds are a maintainer-chosen policy, not derived from data) — until then it is
  documented as a seam. Choosing/buying a model stays the owner's decision.
- `test_reporting.py` extended: the template must include the AI-triage
  provenance section with and without a verdict, and must never fabricate an
  engine.

### Added (2026-11-04, WP-3.2: secure defaults — FENGARDE_PROFILE=prod gate)

- `services/shared/prodcheck.py` — prod gate: `FENGARDE_PROFILE=prod` refuses
  to boot until the secure surface is present, printing ONE aggregated
  numbered failure list (API key, RBAC on, non-default admin credential,
  Redis bus password; `BUS_BACKEND` matched case-insensitively like the bus)
  and exiting 1. Enforced at: ws3 daemon + triage `serve()` (full surface),
  ws6 `serve()` (a provisioned key + Redis password), ws1/2/4/5/8/9 `main`
  (Redis password). ws1 HTTP ingest keeps its own token refusal; ws7 is nginx
  (not wired). Known-default/too-short admin passwords
  are refused explicitly. Demo/profile-less runs are byte-for-byte no-op.
- First-boot admin password into a FILE (not a log), prod-only:
  `generate_first_boot_password()` writes a crypto-random 20+ char password
  to `FENGARDE_FIRST_BOOT_FILE` (created atomically `O_EXCL` at 0600, no
  overwrite, symlinks refused, rotate-and-delete header, never logged;
  refused on Windows), and the ws3 triage bootstrap creates the admin
  in-process — ONLY on an empty user store; a non-empty store with the file
  set logs an error and generates nothing. Two processes cannot both
  generate (the exclusive file create is the lock; rolled back if the admin
  insert fails). A file keeps the secret out of env/`docker inspect`; it does
  NOT hide it from same-uid processes — use a tmpfs/secret mount and delete
  after rotating. This is an
  EXPLICIT prod-profile-only exception to the standing no-plaintext rule
  (CodeQL py/clear-text-storage), documented in docs/secure-defaults.md.
- `require_auth_or_die` now routes through the prod gate first (prod implies
  auth-is-required; the two modes cannot disagree).
- `tools/test_prodcheck.py` (15 groups, fast tier): aggregation, defaults
  refusal, first-boot file semantics, demo no-op, REQUIRE_AUTH contract,
  users.py password-param path, fatal bootstrap, profile typos, minimums.
- Second review round (same PR): (1) `infra/docker-compose.yml` now forwards
  `FENGARDE_PROFILE` to ws1/2/3/4/5/6/8/9 (`${FENGARDE_PROFILE:-}`, unset =
  empty = demo) and `FENGARDE_RBAC_DB` / `FENGARDE_ADMIN_PASSWORD` /
  `FENGARDE_FIRST_BOOT_FILE` to ws3, so `FENGARDE_PROFILE=prod docker compose
  up` arms the gate; `tools/test_compose_prod_env.py` asserts it (verified
  once with `docker compose config`, base and HA). (2) ws3 builds the RBAC
  store and bootstraps the first admin on the MAIN thread
  (`triage_api.init_rbac()`); a stale first-boot file with an empty store or an
  unwritable path is fatal (exit 1) under prod, matching the docs; docs state
  the uid-10001 chown / init-container requirement. (3) a non-empty
  `FENGARDE_PROFILE` other than `prod`/`dev`/`demo` (e.g. `production`) is
  refused instead of silently running the demo. (4) the gate enforces
  `FENGARDE_API_KEY` >= 24 chars and `REDIS_PASSWORD` >= 16 chars (constants
  in messages, values never echoed) and, for the plain `redis` bus, that
  `REDIS_URL` carries the same password. (5) removed unused
  `admin_password_ok`, corrected the entropy comment, docs now say exactly
  which ports are published. (6) `shared/users.py` `migrate()` is safe under
  concurrent first start (`BEGIN IMMEDIATE` + re-read `user_version`;
  previously 'duplicate column name' crashed losers);
  `services/shared/test_users_migrate_race.py` is the regression.

### Added (2026-11-04, WP-3.1: TLS profile — Caddy, local-CA default)

- `infra/docker-compose.tls.yml` — opt-in `tls` profile: Caddy service
  (caddy:2.8-alpine, publishes 443 only) in front of the console and the
  HTTP/JSON ingest; `ports: !override []` on ws7 + ws1 REMOVES their
  plaintext publishes, so in this profile both endpoints answer ONLY over
  TLS. Compose-spec merge tag requires docker compose >= 2.20.
- `infra/caddy/Caddyfile` — `siem.internal` → ws7-dashboard:80 and
  `ingest.internal` → ws1-collectors:8554, both with `tls internal`
  (Caddy's local CA: no DNS, no ACME, no cert provisioning; public-domain
  variant documented).
- `tools/test_tls_profile.py` (fast tier) — asserts on the MERGED compose
  config (`docker compose config --format json`, else a YAML merge): only
  caddy 443/tcp publishes on all interfaces, ws1/ws7 publish nothing, no UDP
  port is published (syslog is dropped, not TLS-terminated), plus the Caddy
  wiring and that the docs carry the real `--cacert` commands and no `curl -k`.
- `docs/tls-profile.md` — setup (export `root.crt`, verify with `--cacert`),
  restore-to-plaintext, the merge semantics, client-IP behaviour, the local CA
  risk (unencrypted `root.key` in the `caddy-data` volume; do not `caddy trust`
  on shared hosts; rotation; external/name-constrained CA), and a MANUAL
  verification record (not reproduced by CI).
- Review fixes (PR #162): ws1 `INGEST_HTTP_TRUSTED_PROXIES` (default empty =
  unchanged) — behind a trusted proxy the client is the last untrusted
  `X-Forwarded-For` hop, `meta.shipper_ip` stays the real client and the proxy
  hop is `meta.shipper_proxy_ip`; an untrusted peer's header is ignored. The
  TLS profile mounts `infra/caddy/nginx-real-ip.conf` into ws7 (nginx
  `set_real_ip_from` + `real_ip_recursive`) so `RATE_LIMIT_TRUST_PROXY_HEADER`
  buckets per client, not per Caddy; the default nginx path is unchanged.
- Review round 2 (PR #162): (1) client-IP trust is now ONE address, not the
  private ranges: the profile pins the compose network (`172.31.250.0/24`,
  automatic addresses only from `.128/25`) and Caddy at `172.31.250.2`, and
  both `INGEST_HTTP_TRUSTED_PROXIES` and nginx `set_real_ip_from` trust only
  that address, so another container can no longer forge `X-Forwarded-For`
  (config test + resolver unit test; proven in a throwaway network). (2) Caddy
  publishes `${FENGARDE_TLS_BIND:-127.0.0.1}:443` (loopback by default; LAN
  exposure is opt-in) and `docs/tls-profile.md` warns that the console has no
  login and `/api/config.js` serves the API key. (3) ws1 normalises the
  forwarded IP (IPv6 case/compression, v4-mapped) before using it as a key.
  (4) docs now state exactly which ports have no publish in the profile.

### Added (2026-11-04, WP-2.2: labelling tool + real-data lane)

- `tools/alert_labeller.py` — export (join alert dump + event dump into
  review records with contributing events by `siem.ingest_id`; unknown ids
  surfaced as `missing_event_ids`; the alert's own `event_ids_omitted` cap
  marker is carried into the record and printed as `TRUNCATED:`), label
  (`tp`/`fp`/`unknown` to a local git-ignored `labels.jsonl`, duplicates
  refused unless `--override`; a malformed line exits 2 WITHOUT rewriting;
  atomic temp-file + `os.replace` writes), scrub (recurses into every string
  leaf and key incl. all `contributing_events`; keyed HMAC-SHA256 pseudonyms
  for names/hostnames/emails/alert ids under a secret that is never written
  to the output; one collision-free IP map per run; `--labels` scrubs the
  labels in the same run with the note dropped; per-line JSONL), publish
  (validates every line: stamp + digest + an independent private-value
  re-scan, all or nothing). Every output path is refused unless
  `git check-ignore` covers it. Pseudonyms differ between runs only because
  the default secret is random per run; `--secret-file` makes them stable (and
  confirmable by its holder) -- no unlinkability claim is made beyond that.
- `eval/real/grade.py` — per-rule precision = tp/(tp+fp) with n, a 95% Wilson
  interval and a LOW-N flag (n < 10), from the labels + review, with an
  explicit **"single-site, owner-labelled"** marker; labels deduped by
  alert_id, orphan labels counted and excluded from rule rows, `unknown` never
  in the denominator; exits 2 on a missing/empty labels file or empty review;
  the result is never merged into SCORECARD.md.
- `.gitignore` — the whole live-data lane (`eval/real/{review,labels.jsonl,
  out,latest.*}`) is untracked by default; only the code is committed.
- `tools/test_alert_labeller.py` (13 groups, wired into the fast tier):
  export join/order/missing/omitted, corrupt-label refusal with a
  byte-identical file, recursive scrub (username + hostname, no IP), keyed
  non-reversible pseudonyms, collision-free IPs past 16, multi-line JSONL +
  labels scrub, publish gate (forged stamp / tampered digest / private note /
  all-or-nothing), output-path guard on every writer, end-to-end lane,
  precision with n/CI, grade failure modes.
- `docs/labelling.md` — the full lane workflow (dump → export → review →
  label → scrub → publish → grade).

### Added (2026-11-04, WP-2.3: alert false-positive tuning report)

- `tools/alert_fp_report.py`: replays ALERT documents (the exact `make_alert`
  shape WS-4 produces on `alerts`) from a JSONL dump and reports alerts per
  rule per day (UTC), per-rule totals, and the top noisy sources
  (`src_endpoint.ip`) with deterministic ordering — threshold tuning from
  REAL traffic, zero infrastructure, read-only. Flags: `--since/--until`
  (inclusive UTC days), `--rule`, `--top`, `--json`, `--out`, `-` stdin.
  Malformed lines are counted and skipped; undated alerts count toward rule
  totals and sources (never dropped); no-source alerts are bucketed.
- Review fixes: `--json` no longer crashes (`per_day` is nested
  `{rule: {day: n}}`); `--since/--until` are strictly validated (exit 2);
  undated alerts are excluded under a window and reported; redelivered
  `alert_id`s are deduped; live output goes to git-ignored `eval/real/out/`.
- `tools/test_alert_fp_report.py` (11 groups, wired into the fast tier):
  day bucketing (epoch ms + raw seconds), malformed tolerance, per-rule/day
  counts, tie-broken source ranking, window bounds, undated/no-source
  honesty, `--rule`, CLI round-trip incl. exit-2.
- `docs/fp-report.md`: input-production recipes (OpenSearch scroll, bus
  replay), CLI reference and a labelled SYNTHETIC sample output.

### Changed (2026-11-06, WP-2.1 review fixes)

- Homelab override: Redis gets `--maxmemory 768mb --maxmemory-policy noeviction` (base flags kept) so a stalled consumer
  cannot OOM-kill the bus; `ws3-indexer` now waits for the one-shot `provision` so ISM policies exist before the first index.
- `tools/test_homelab_compose.py` (wired into `run_all_tests.sh`): OpenSearch heap <= half its limit, Redis cap and base flags,
  provision ordering, loopback ports, volume prefix, and that `docs/homelab.md` states the real memory-limit sum (9.5 GiB).
- `WS1_SEED_MOCK`: unrecognised values (`n`, `f`, `disable`) keep the seed on but now log a warning; documented in
  `services/ws1-collectors/INTERFACE.md`.
- `docs/homelab.md`: guarded `infra/.env` creation (no token rotation on rerun), base-stack to homelab volume migration,
  corrected `make down` semantics, Docker/ufw firewall caveat, real memory numbers (limits 9.5 GiB, idle about 2.0 GiB),
  prefix-based backup plus a tested restore, `MSYS_NO_PATHCONV` for Git Bash. The `!override` Compose minimum is marked
  unverified (tested on Compose v5.1.4 only).

### Added (2026-11-05, WS1_SEED_MOCK)

- `WS1_SEED_MOCK=0` stops ws1 seeding the bundled mock events and assets on every start (default stays on for the demo); the homelab override sets it. `test_seed_switch.py` covers the switch.

### Added (2026-11-05, WP-2.1: homelab deployment profile)

- `infra/docker-compose.homelab.yml` — compose override for a persistent single-site install, used as
  `docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml up -d`: fixed-name volumes
  (`FENGARDE_HOMELAB_VOL_PREFIX`), every ingest port loopback by default (syslog UDP 5514 included; LAN opt-in via
  `FENGARDE_SYSLOG_BIND` / `FENGARDE_HTTP_INGEST_BIND`), `restart: unless-stopped` on redis/opensearch/dashboards, memory
  ceilings and a 1g OpenSearch heap (`FENGARDE_HOMELAB_OS_HEAP`), `devkit-feeder` moved behind `--profile demo`, ws1 syslog
  spool enabled. Retention has no env knob: it is the ISM policies (documented, not changed).
- `docs/homelab.md` — start/stop, data locations, LAN exposure, retention, per-source recipe links (land with PR #151), cold
  backup/wipe, known issues (ws1 re-seeds mock events on every start), and what is not proven. Walkthrough run against a
  throwaway stack: HTTP record + syslog TCP line reached OpenSearch, data survived `down`/`up`. Labelling (WP-2.2) not built.

### Added (2026-11-05, WP-1.5: Suricata EVE and Zeek JSON parsers)

- `suricata_eve` and `zeek_json` parsers (`services/ws2-normalization/parsers/`). FENGARDE captures no packets; these normalise
  the JSON logs of tools that do. Suricata EVE: `alert`, `flow`, `dns`, `modbus`, `dnp3`. Zeek: `conn.log`, `dns.log`,
  `notice.log`, `modbus.log` and the CISA ICSNPP `modbus_detailed.log`. `raw` may be a dict or one JSON line. Alerts, notices and
  Modbus/DNP3 events are 4001 activity 99 (never Deny/Accept, so port-scan and beaconing rules do not consume them); flow/conn
  are 4001 activity 2; DNS queries are 4002 activity 1 and so DO feed `common_dns_exfil` / `common_dns_tunnel_by_domain`.
  Neither parser sets `unmapped.ot.anomaly_type`; `modbus_anomaly`/`opcua_audit` are untouched. No detection rules added.
  Content-sniff routing gains two narrow branches (Suricata: known `event_type` + integer `flow_id` + address; Zeek `uid`+`id.orig_h`) ahead of the
  `event_type` branch that would otherwise send Suricata to `n8n_audit`; `source_type` stays authoritative.
- Fixtures are REAL: `parsers/test_fixtures/suricata_eve_real.json` (Suricata 8.0.8) and `zeek_json_real.json` (Zeek 9.0.1 +
  icsnpp-modbus 2.0.0), each produced by running the tool image on public suricata-verify pcaps (MIT repo licence); pcap
  URL/sha256, image digest, command and the three locally-authored Suricata rules are in each file's `provenance` header.
  `parsers/test_suricata_zeek.py` (fast tier) checks mapping, dict-vs-line parity, routing, hostile-input totality and prints a
  mutation-based field-coverage report (mapped vs dropped fixture fields).
- Zeek `conn_state` S0/REJ are deliberately NOT mapped to Deny (owner decision 2026-11-13, from a real Zeek 9.0.1 run over Docker-generated
  traffic: a closed port and a firewall REJECT give identical REJ rows; a DROP, an ICMP-reject, closed UDP and a dead host give identical
  S0 rows). Every conn row stays 4001 / 2; the raw state is kept in `unmapped.zeek.conn.conn_state`, so the three deny-counting scan
  rules do not fire on Zeek-only data. Guarded by `TestConnStateNeverDeny`. Not tested: S1/S2/S3, a nonexistent-host SYN (no packet on
  the wire), asymmetric capture, pf/ASA/Windows firewalls, the ws4 engine on these events.
- Gates: `FIXTURES` entries in `tools/check_rule_producers.py` (loaded from the fixture files), contract-test samples in
  `mocks/raw_samples.json` + `test_contract.py`, `tools/fuzz/fuzz_suricata_eve.py` / `fuzz_zeek_json.py`, `fuzz.yml` matrix and
  `projects/fengarde/build.sh`; `contracts/detection-coverage.md` documents the new producers. Parser count 19 -> 21.
- Fuzzing: both atheris harnesses were run for 90 s each on 2026-11-05 by the author (python:3.12 container, atheris installed from the repo's pinned `.github/ci-requirements/atheris.txt`, seeds from `tools/fuzz/make_seeds.py`): about 2.9M runs for `suricata_eve` and 3.4M for `zeek_json`, no crash. No log of that run was kept or attached; the figures come from the PR description only. Re-run for the second review on 2026-11-06 with the same method (throwaway container, 90 s per harness, `-max_total_time=90`): `suricata_eve`: "Done 455764 runs in 91 second(s)"; `zeek_json`: "Done 292516 runs in 91 second(s)"; no crash. Throughput was lower than the figures above (host shared with other builds; not investigated). 90 s is a smoke run; the nightly fuzz job (10 min per target) remains the long-run authority.
- Not verified: no live Suricata/Zeek sensor feeding a running stack; only the three public pcaps were run.
- `common_refused_connection_scan` (medium, T1046): one source with 15+ distinct destination ports whose Zeek conn rows are `conn_state` S0 or REJ within 60 s. This is how Zeek-only sites get a scan signal without mapping S0/REJ to Deny (the three Deny-keyed scan rules stay silent on Zeek data, asserted in `test_refused_connection_scan.py`). Vertical only; the S0/REJ producer fixtures in `check_rule_producers.py` are the real SF conn row with the state changed, because the real capture holds SF rows only. Rules 46 -> 47.
- Flow-record rules (2026-11-20), the first rules to read Suricata alert/modbus/dnp3/flow and Zeek modbus/conn records beyond the refused-connection scan: `common_ids_high_severity_alert` (high; Suricata signature severity 1 only, stateful threshold 1 per `flow_id`/hour so a re-matching signature dedupes to one alert id; a different severity-1 signature on the same flow in the same hour shares that id), `ot_write_unlisted_source` (high, T0855; Modbus FC 5/6/15/16/21/22/23 and DNP3 2/4/5/6 from a source not in the new `contracts/allowlists/ot_authorized_writers.yml`; **default-off** and the allowlist ships empty, like the OPC UA allowlist rule; source address only), `common_large_outbound_flow` (medium; one flow with >= 1 GiB initiator-to-responder bytes to a non-private destination, per-flow only, new empty `large_transfer_destinations.yml` allowlist). Producer fixtures: the Suricata modbus write and Zeek modbus write are real capture records; the severity-1 alert, the DNP3 write and both 1 GiB flows are real records with only the named field changed (the captures hold none of those values). `tools/check_rule_producers.py` now judges `or`/`not` conditions per way the condition can be true (`rule_alternatives`) instead of unioning every selection's equality pairs. Rules 47 -> 50.

### Fixed (2026-11-06, WP-1.5 second review; each finding reproduced by a failing test first)

- Suricata DNS v1/v2 (every 7.x sensor, or 8.x with `version: 2`) logs `dns.type` `query`/`answer` with flat `rrname`/`rrtype`; the parser accepted only `request`/`response`/`answer`, so a v2 `query` returned None and `common_dns_exfil` / `common_dns_tunnel_by_domain` never saw a query. `query` is now activity 1 (shape and the rename from the Suricata 8.0 upgrade notes, `doc/userguide/upgrade/8.0-dns-logging-changes.rst`); v3 is unchanged.
- Content-sniff routing: a record with ANY string `event_type` and a `flow_id` went to `suricata_eve`, so n8n's `{"event_type":"workflow.executed","flow_id":"f1"}` was dead-lettered. It now needs a known EVE `event_type`, an integer `flow_id` and `src_ip`/`dest_ip`/`pcap_cnt` (`looks_like_eve`); negative tests cover n8n and opcua_audit. A list-valued `event_type` is also safe (it would have raised in the set lookup).
- Close event time: Suricata `flow` records now use `flow.end` (the last packet) instead of the record `timestamp`, which Suricata sets to the engine clock when the flow is logged (`src/output-json-flow.c`: `TimeGet()`; in the real fixture 12:01:18 against a flow ending 12:06:16); Zeek `conn` uses `ts + duration` (`ts` is the first packet; conn.log is written at the end), so a 7200 s connection is no longer stamped two hours early. Missing/invalid `flow.end`/`duration` fall back to `timestamp`/`ts`. Alert/dns/notice/modbus/dnp3 times are unchanged.
- Zeek Modbus function codes: `_MODBUS_CODES` now holds all 32 entries of Zeek's `Modbus::function_codes` (`scripts/base/protocols/modbus/consts.zeek`, master, fetched 2026-11-06: the 19 standard, `0x5B` OBJECT_MESSAGING and the 12 vendor codes) and maps Zeek's `unknown-N` names (N 0-255, exception bit masked) to a numeric code.
- Documented, not changed: Zeek Modbus recognition needs the `unit` column, added in Zeek 5.1.0 (NEWS, zeek/zeek PR 2281); one Modbus transaction yields several events (modbus.log REQ and RESP rows, plus the ICSNPP `modbus_detailed.log` row(s)); an IPS `alert.action` of `blocked` stays only in `unmapped.ids.action` (not Deny, so port-scan rules do not count signature drops).
- Docs: parser count 19 -> 21 in the README capability table and the fuzz target list in `project.yaml`; the registered list in `docs/ingest-http.md` now names the two new parsers. `TestProvenance` was weak (a 64-character check); `TestProvenanceAgainstContent` checks the headers against the fixture records (pcap names, one pinned suricata-verify commit, rule ids, protocols enabled by the command, ICSNPP present iff installed). It found that the Zeek header lists `dnp3-eve.pcap` although no selected Zeek record comes from it (Zeek has no dnp3 log in the fixture); not altered, because whether Zeek was run on that pcap cannot be known from the files.

### Added (2026-11-04, WP-1.3: shipper adapters for real Fluent Bit / Winlogbeat / Docker shapes)

- `services/ws2-normalization/adapters/` — four pure, total adapters that
  rewrite real shipper records into the dict the target parser already
  expects, selected by `meta.shipper` (new `X-Fengarde-Shipper` header on the
  HTTP ingest edge, additive with validation) or by deterministic shape
  sniff; unknown records pass through UNCHANGED and adapters never raise:
  `fluentbit-winevtlog` (flat PascalCase `event_data_as_map` shape;
  `TimeCreated` string -> epoch ms; Sysmon records routed by provider/EventID
  so a mixed Security+Sysmon channel works), `winlogbeat` (ECS `winlog.*`
  nesting flattened to the parser keys), `fluentbit-journald` (journald field
  map -> RFC 3164 line rebuilt from record fields only, sshd identifier
  routes auth failures to `linux_ssh`), `docker-json` (json-file
  `{log,stream,time}` + shipper-added `docker_id`/`docker_name` -> RFC 3164 line; id-less lines are
  a documented no-op, never fabricated). Fixture provenance is in every
  module header + docs/input-adapters.md (REAL capture for fluent-bit
  winevtlog; template/schema-derived and labelled as such for the rest).
- `test_adapters.py` wired into the fast tier: every fixture through the full
  WS-2 path to valid OCSF, sniff negative controls, label-vs-sniff
  precedence, and the extreme-value totality sweep (3,039 mutations, none
  raised); existing parser fixtures and outputs unchanged.
- Review fixes (2026-11-05): docker date padding for day >= 10 with hours 00-09; adapters only rewrite a record whose declared
  `source_type` is in the adapter's family; a wrong label falls through to the sniff; native numeric `TimeCreated` is left to the
  parser; winlogbeat `event_data` can no longer overwrite `EventID`/`Computer`/`TimeCreated`; docker ids and names are validated;
  journald without `_HOSTNAME` is a no-op; fixture provenance wording corrected (transcribed, not byte-exact).

### Fixed (2026-11-06, WP-4.4 (GH-3): sampled and re-verified 16 of the 154 FIXED gap-hunt rows)

- Second-reviewer re-verification of the gap-hunt tracker's FIXED rows on a fresh worktree of
  `182a4ab` (origin/main), per GH-3. Hand-picked 16 distinct fixes (not random; the other FIXED rows are not re-verified) across ws1..ws6, shared, tools and
  infra/CI — each row's covering suite (or a two-way run of the fixed script, for preflight) passed:
  R4-72 (`test_syslog_udp.py` 54/54), R4-74/75 (`test_spool_perf.py`), R4-136 (`test_active_directory.py`
  8/8), fuzz-parser bugs (`test_fuzz_findings.py`), R4 #6 (`test_fix_audit.py`), R3-43
  (`test_nis2_template.py`), R4 #17 (`test_hot_reload.py`), R3-31 (`test_poison_pill_image_layout.py`),
  R4 #33 + R3-57 (`test_llm_adapter.py` 22/22), R4-49 (`test_shared_write_lock.py`), R2-14
  (`test_runner.py`), R4-107/108 (`test_bench_gates.py`), R3-47 (`test_validate_rules.py` 65/65),
  R4-120 (`tools/check_test_wiring.py`), R3-28 (`infra/preflight.sh` with a bad and a good
  `REDIS_PASSWORD`). No sampled row regressed.
- Mutation-checked 4 fixes (only R3-57 and R4 #17 are security/integrity fixes; R4-49 is a MINOR SQLite write-lock fix and R2-14 is telemetry) (fix reverted in the working tree -> the row's test went
  RED -> fix restored -> GREEN; nothing mutated was committed): R3-57 fail-closed no-redirect opener
  (SSRF), R4 #17 hot reload keeps the old rule set on a zero-byte rule file, R4-49 ws6 stores share one
  write lock on a shared SQLite file, R2-14 `bus_error` counted on each failing bus path. Evidence for
  every RED and GREEN run is in `docs/gap-hunt-status.md`.
- Explained the archived report's '65 vs 61 MINOR' discrepancy with exact per-section counts:
  61 real numbered entries (R2=1, R3=20, R4=40); the section headers sum to 64 (R3 +1 net over the
  real count: Eval header 5 vs 3 entries, shared header 7 vs 8; R4 +2: WS-3-indexer header 4 vs 3,
  WS-5 header 5 vs 4); the totals table adds one more phantom on the round-2 row (2 vs 1). No
  numbered MINOR entry is missing from the 2026-11-04 triage.

### Changed (2026-11-06, WP-6.1: sessions-only browser auth — GH-2, owner option C)

- **nginx front key gate + `/api/config.js` bootstrap removed in ws7.** The browser
  no longer holds or serves `FENGARDE_API_KEY`: `location = /api/config.js` is
  deleted, `window.FENGARDE_API_KEY` is gone from the nginx template, the SPA's
  `index.html` no longer loads the config script, and `api.ts` `headers()` no
  longer attaches `X-Api-Key`. The browser authenticates by its RBAC session
  cookie alone — ws3 `_check_auth` (the single auth authority) accepts a session
  OR the API key.
- **Auth-less upstreams keep a gate via `auth_request /api/auth/check`.** Routes
  that proxy straight to something with no credential check of its own —
  OpenSearch direct reads `/api/alerts`, `/api/events`, `/api/ai-triage`, and
  `/api/ops/*`, `/api/prom/*` — now run an nginx `auth_request` to the new ws3
  `GET /auth/check` (200 iff valid key OR active session, else 401), so they stay
  protected without a browser-side key. Review fix: with RBAC on and the key unset
  an anonymous caller now gets 401 (it used to get 200, leaving these routes open
  in a sessions-only deployment). Only RBAC off + key unset stays open.
- **Known limit (SECURITY.md "Dashboard session gate"):** the gate checks for any
  valid credential; it does not scope by role or tenant, and the OpenSearch-direct
  routes have no tenant filter. Gated calls also depend on ws3 being up.
- **Review fixes on the same PR:** opt-in `FENGARDE_COOKIE_SECURE=1` adds `Secure`
  to the session cookie (no TLS profile ships; nginx is plain HTTP); the dashboard
  container no longer receives `FENGARDE_API_KEY`; INTERFACE.md, SECURITY.md,
  docs/gap-hunt-status.md and compose comments rewritten to match.
- **ws3 `GET /auth/check` added** (`ROUTE_INVENTORY` + `contracts/triage-api.yaml`),
  mirroring `_check_auth`; the API key is retained for machine clients.
- **Behavioral note:** browser console access now requires RBAC (there is no
  login system with RBAC off); RBAC-off deployments with a key set are
  machine/read path for a browser. The default RBAC-off + key-unset demo is
  unchanged.

### Fixed (2026-11-07, WP-1.4 independent review of PR #153)

- `fluentbit-journald` adapter + `fluent-bit-journald.conf`: OpenSSH 9.8+ (Debian 13) logs logins as `sshd-session` / `sshd-auth`, so the recipe's `Systemd_Filter SYSLOG_IDENTIFIER=sshd` shipped no login events and the rebuilt
  `sshd-session[pid]:` header never reached `linux_ssh` (reproduced: class 1002 `generic_syslog`). The config now filters on `sshd`, `sshd-session` and `sshd-auth` (Fluent Bit 5.1.5 delivered the `sshd-session` entries of a Debian 13
  journal and none of an unrelated one); the adapter maps exactly those two identifiers to the header program `sshd` after the usual identifier validation (any other `sshd-<x>` keeps its name; a forged one is still declined).
  New captured sample `docs/shipping/samples/linux-sshd-session.journald.json` (`journalctl -o json`, `debian:trixie-slim`, OpenSSH 10.0p2, container, 2026-11-07) resolves to `linux_ssh` 3002 with user and source address. The Vector
  recipe needed no change (it labels every record `sshd[pid]`); that, and that a socket-activated `ssh@...service` is not matched by `include_units` (untested), is now documented.
- `fluent-bit-windows.conf`: `System` added to `Channels` (the source of 7045 and 104, which the earlier run did read); the file header and `windows.md` now say the run used a copy with `Application,System`, so only `System` of the committed
  three channels ever ran. `Application` is not in the recipe.
- Docs: one provenance class per sample from a closed set (README "Sample provenance"); the blanket "not captures" sentences are gone (three samples are captures); `docs/input-adapters.md` no longer calls the hand-transcribed 2023 Sysmon
  output a "real capture".
- Tests: `tools/test_shipping_recipes.py` reads port, transport, URI and Authorization from the output section/sink/action only (comments no longer satisfy them), requires the cleartext WARNING as a comment in the first 5 lines, tests
  7045 with mixed named + positional fields (named wins per field), enforces the provenance classes and the "only captures are called captures" rule, and carries negative self-tests for each. `test_adapters.py` covers `sshd-session` / `sshd-auth`.
- `docs/shipping/verification/e2e.py` (+ README): the manual Docker driver behind the 2026-11-05 live runs; not part of CI.

### Fixed (2026-11-06, WP-1.4 second review of PR #153)

- `docker-json` adapter: `time` values at the calendar edges with an offset (`0001-01-01T00:00:00+05:00`, `9999-12-31T23:59:59-05:00`) raised `OverflowError` out of `adapt()` and, because `normalize_one` calls the adapter stage outside its
  try, out of ws2. The date helper now declines them, and `adapt_record` itself catches any exception from an adapter or sniffer (treated as "declined", payload unchanged; `KeyboardInterrupt` still propagates). The totality sweep
  now also drives year 1 / 9999 / leap-day / nanosecond / out-of-range timestamps through every time field of every adapter and the real `normalize_one` entry: **3,039 mutations, none raised** (was 2,850, which missed the time fields).
- `fluentbit-winevtlog`: Fluent Bit prints `TimeCreated` with the host's CURRENT UTC offset, not the offset at the event time. The committed real capture says `+0100`; the host log has the same event at `21:21:44+02:00` (W. Europe summer time),
  so the old wording "converted correctly" was wrong and events across a DST switch were dated one hour off. New optional ws2 setting `FENGARDE_WINEVTLOG_TZ` (IANA zone, read per record, default unset = unchanged behaviour,
  invalid zone = ignored with one warning) interprets the printed wall clock in that zone; the capture then yields `2026-08-11T19:21:44Z` (unset: `20:21:44Z`). Winlogbeat is untouched and is the recommended shipper where DST accuracy matters.
- `fluentbit-journald` adapter: `SYSLOG_IDENTIFIER`, `_COMM`, `_HOSTNAME` and `_PID` went verbatim into the rebuilt line, so `logger -t 'sshd[9]: Accepted publickey for root ...'` forged a header that parsed as an sshd login. They are now
  validated (plain tokens only; `_PID` digits only) and a record with a forged value is left untouched.
- Docs: sshd events (`linux_ssh`) are stamped with receipt time per the clock-skew policy, so journald/Docker backfill and replay arrive as "now" (parser policy unchanged; documented in `docs/shipping/linux-auth.md`, `docker.md`, README) together with the
  1 MiB ingest body-cap risk for backfills and what `Read_From_Tail On/Off` does; `fluent-bit-windows.conf` is flagged in the file, `windows.md` and the README as never run with Security/Sysmon, with the `Ignore_Missing_Channels` rationale; new README
  "Delivery guarantees" section (vendor-documented, unverified here); journald `DB` directory must exist; Docker `partial` lines are not reassembled.
- Tests: new `docs/shipping/samples/windows-sysmon-eventdata.fluentbit.json` (Sysmon 1 in the REAL nested-`EventData` shape; template-derived from Sysmon field names in the verified Windows 11 envelope, **not a capture**) with image, command line,
  user, parent image and pid asserted; the old 2023 Sysmon sample is asserted to keep its known no-field-mapping limitation; a System 7045 record in the real `StringInserts`-only shape is proven to fire `win_service_installed_suspicious_path`
  through the ws4 engine (and a System32 service not to). `tools/test_shipping_recipes.py` now covers 16 samples (17 after the 2026-11-07 review fixes below).

### Added (2026-11-05, WP-1.4: shipper recipes in `docs/shipping/`)

- `docs/shipping/` — one recipe per source (Windows Sysmon+Security, Linux auth/sshd, Docker, dnsmasq/Pi-hole, n8n, network gear via
  rsyslog/syslog-ng for OPNsense/pfSense/Proxmox) with Vector and Fluent Bit configs where a verified shape exists, the real parser
  `source_type`, the ingest path and an explicit "not covered" list; `README.md` holds the recipe-to-parser table. **No Vector Windows recipe**
  (no sample of its output exists; stated in the doc). Configs were then linted with the official vendor images (vector 0.61.0, fluent-bit 5.1.5, rsyslog 8.2610.0, syslog-ng 4.12.0) and run live in Linux containers on
  Docker Desktop against a real ws1 listener and the real WS-2 path (manual, 2026-11-05; see the Verification log in `docs/shipping/README.md`). Fixed as a result: Fluent Bit n8n parser
  not registered (new `fluent-bit-n8n-parsers.conf`), Vector n8n `decoding` option (now a `remap`), Vector env-var expansion is off by default in 0.61 (needs
  `VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION=true`), Fluent Bit journald `Read_From_Tail On` delivered nothing (now `Off` + `DB`), `join!` VRL warning. A second container pass (2026-11-05) then verified a real `pihole/pihole:2026.10.1` log (committed as `docs/shipping/samples/pihole-v6.dnsmasq.txt`
  and exercised by the test), rsyslog `address=` / syslog-ng `ip()` binding, Vector `include_units` against a journal from real systemd units, and changed the syslog-ng relay config to
  `keep-hostname(yes)` (the default replaced the appliance host name with the sender's resolved name). NOT run: any real OPNsense/pfSense/Proxmox/n8n output, TLS.
  Third pass (2026-11-05, Windows 11, official `fluent-bit-4.2.8-win64.zip`, normal user, Application and System channels, output to a local ws1 listener): a copy of the Windows config (Channels `Application,System`) ran; the `winevtlog` input exists;
  `Event_Data_As_Map` needs `event_template_cache_size` > 0 as documented; the real record nests the event data under `EventData` (not flat), so the `fluentbit-winevtlog` adapter now flattens it
  (regression test in `test_adapters.py`); `Ignore_Missing_Channels true` added to the config (a missing Sysmon channel otherwise stops the whole input); new real sample
  `docs/shipping/samples/windows-application.fluentbit.json`. Still NOT run: the Windows Security and Sysmon channels (no real 4624/Sysmon record seen), Fluent Bit 5.1.5 on Windows (exited at start-up
  here), TLS. System 7045 (no `EventData` map, data only in `StringInserts`) is now read positionally by the `windows_eventlog` parser, so `win_service_installed_suspicious_path` can fire on real Fluent Bit output; other providers' `StringInserts` are still not parsed.
- `tools/test_shipping_recipes.py` (fast tier): 15 samples, each run through `adapt_record` -> `resolve` -> parse -> OCSF validation and
  required to resolve to the parser the recipe claims; adapter-fixture samples asserted equal to the adapter constants; recipe config
  blocks asserted identical to `docs/shipping/configs/`. Sample provenance (hand transcription of a third-party published output / template-derived /
  documented / illustrative) is labelled per sample.
- `tools/lint_shipping_recipes.sh`: optional, manual config lint (`vector validate`, `fluent-bit --dry-run`, `rsyslogd -N1`,
  `syslog-ng --syntax-only`), skips tools that are absent; flags verified against the official images; syntax lint only; not in the default gate.

### Earlier in 0.12.0 (prepared 2026-11-05, never tagged on its own)

_Headline: real input. FENGARDE can now be fed over HTTP/JSON and TCP syslog, the gap-hunt tracker is closed, and the full-corpus benchmark has a CI lane. The two new listeners have unit and synthetic evidence only; no real-network deployment has exercised them. Notable changes: `5515/tcp` (TCP syslog) now starts in the default stack, bound to loopback; `POST /v1/ingest` on `127.0.0.1:8554` needs `FENGARDE_INGEST_TOKEN`; the TCP metric names changed during review (event counters are the unprefixed syslog ones when UDP is up). The graph is still entity-linked with direction from entity type, not event time (false_correlation_rate 1.0 on the twin)._

### Added (2026-11-04, HTTP ingest device identity)

- `POST /v1/ingest` accepts `X-Fengarde-Source` (or `?source=`) to label the sending device. The label keys the bus partition, the spool entry and a new per-source rate cap (`INGEST_HTTP_MAX_EVENTS_PER_SEC_PER_SOURCE`, default off); it is stored as `meta.source` and the TCP peer as `meta.shipper_ip`. Behind a published Docker port or a relay every sender shared one peer address, so the rate limit and the partition key could not tell devices apart. The old nested per-IP bucket ran at the tenant rate and could never bind first. Pinned by `test_http_json_ingest_source_identity.py`.
### Fixed (2026-11-04, WP-4.1 false-correlation rate)

- `false_correlation_rate` 1.0 on the AI-to-OT twin is real (the WS-8 entity-bridge join
  connects every oracle-forbidden pair; ADR-009/010 "tracks never merge" — ratified, frozen
  baseline unchanged) but the number is order-blind, and the twin already measures the
  time-aware answer on the same pairs (`causal_order.py`: `forbidden_order_realised_rate`
  0.0 — the oracle's anti-causal directions are never realised in time). `eval/twin/report.py`
  now emits `forbidden_order_realised_rate` / `forbidden_timed` / `temporal_discrimination`
  as first-class metrics, the card gains a twin-only `forbidden_order_realised_rate` row
  (lower-better, control: mirrored chain 1.0), and the FCR row's blind-spot text + the
  "cannot prove" entity-sharing bullet now name the time-aware counterpart — the claim no
  longer overstates. Findings: `docs/false-correlation-findings.md`. No ws8 change, no
  frozen ratchet/baseline change; pinned `false_correlation_rate` atoms untouched.
### Added (2026-11-04, WP-1.2: TCP syslog for WS-1, RFC 6587)

- Review fixes on the TCP syslog listener (PR 146 review): a TCP spool (`SYSLOG_TCP_SPOOL_PATH`) is now replayed by its own drain loop (only UDP drained before, so a TCP spool filled during an outage was never delivered); the optional LF after an octet-counted message may arrive in a later segment without killing the connection; a final unterminated line is dispatched at EOF; one address is limited to `SYSLOG_TCP_MAX_CONN_PER_PEER` connections (16); transport counters are updated under a lock; `stop()` shuts sockets down to wake blocked threads; a failed bind closes its socket. UDP and TCP now share ONE dispatcher when both run (one rate cap, one counter set, one spool); the TCP listener binds `127.0.0.1` by default (CodeQL `py/bind-socket-all-network-interfaces`) and compose publishes `127.0.0.1:5515` with the container binding `0.0.0.0` behind it; framing is offset-based on a bytearray instead of re-copying the remainder per frame. Pinned by `test_syslog_tcp_hardening.py`.

- `collectors/syslog_tcp_server.py`: live TCP syslog listener on 5515
  (`SYSLOG_TCP_HOST`/`SYSLOG_TCP_PORT`), RFC 6587 framing — `newline`
  (default) and `octet-counting` (`SYSLOG_TCP_FRAMING`) — with per-connection
  buffering (partial frames/length headers reassembled across reads), frame
  cap → oversize reject (connection closed, counted), idle timeout, and a
  bounded connection count. Dispatch, per-source token-bucket rate limiting,
  spool fallback (`SYSLOG_TCP_SPOOL_PATH`) and counters are the shared
  `SyslogDispatcher` extracted from the UDP path (`collectors/syslog_dispatch.py`);
  UDP behaviour and API are unchanged (54-test suite untouched and green).
  `/health` and `/metrics` now include the TCP listener. Contract test
  `test_syslog_tcp.py` (18 tests: framings, splits, oversize, concurrency,
  rate limit, spool) wired into the fast tier; operator doc
  `docs/syslog-tcp.md` with rsyslog/syslog-ng configs. TLS (RFC 5425) is the
  follow-up PR.

### Fixed (2026-11-04, full-corpus workflow)

- `full-corpus.yml`: the post-pull pointer check failed exactly when the pull had succeeded (`xargs … grep -l` exits 123 when no pointer
  remains, and `pipefail` made that the step's exit code; first manual run 41859200473). The count no longer carries grep's exit code.

### Fixed (2026-11-04, gap-hunt open and partial rows)

- `tools/fengarde_bench.py` exits 1 when most events were dropped (`eps_dropped_majority`), in JSON and text mode (R4 #107);
  `tools/fengarde_bench_live.py` burst ids carry a per-invocation tag so a second run on the same TEST-NET address is not
  deduplicated away (R4 #108). Pinned by `tools/test_bench_gates.py`.
- `tools/check_test_wiring.py` also scans `*_load_test.py` and lists `tools/backpressure_load_test.py` as a documented live-only
  orphan (R4 #120).
- CI: the mutmut step first runs its test selection once, blocking (R4 #121). That baseline was RED on `main`:
  `tools/test_mutmut_window.py` built `RedisWindowCounter` on a fake with no `info()`, so after the 2026-10-29 window changes it took
  the Lua fallback and two tests raised. They now pass `zadd_gt=True`.
- `services/ws5-ai/test_llm_adapter.py::test_dribbling_response_hits_total_deadline` pins the wall-clock deadline of the Ollama read
  (the deadline itself already existed) (R4 #33).
- `services/ws3-indexer/test_mfa_live_e2e.py` gained step 7: re-presenting the code step 3 spent is refused with the wrong-code body
  (R4 #85).
- ws4 image: the Dockerfile copies `tools/validate_rules.py`, and `engine._find_up` replaces the fixed-depth `parents[2]` /
  `parent.parent.parent` walks. In the built image (`/app/ws4-detection/engine.py`, no `services/` level) they resolved to `/tools` and
  `/contracts`, so the poison-pill rule guard never ran and the allowlist default pointed nowhere. Pinned by
  `services/ws4-detection/test_poison_pill_image_layout.py`, which rebuilds the image layout (R3-31).
- `tools/validate_rules.py` enforces the rule file name family (`FILENAME_FAMILIES`), and `contracts/sigma-convention.md` states the
  real convention (23 of 46 shipped names did not follow the old `<sector>_` wording) (R3-47).
- ws6: `TenantKeyStore` takes `InventoryStore`'s write lock when both use one SQLite file (R4-49), pinned by
  `services/ws6-inventory/test_shared_write_lock.py`.
- ws2: `FENGARDE_GEOIP_PATH` selects the CIDR→country map (an explicit `geoip_path` still wins) and WS-2 logs a warning while the shipped
  sample map is in use, because under it `common_impossible_travel` cannot fire on real traffic (R4-129, part). Pinned by
  `TestGeoipPathSelection`.
- `infra/preflight.sh` also rejects `?`, `#` and spaces in `REDIS_PASSWORD` (R3-28); `services/ws6-inventory/INTERFACE.md` states that a
  longer `INVENTORY_BASELINE_SECONDS` never lengthens an existing tenant's window (R4 #44).

### Backfill: 2026-08-23 (written 2026-11-04 from commits `418f3cf`, `87e9f80`, `beb1840`; gap-hunt R4 #86)

No CHANGELOG entry was written on 2026-08-22..25. What those commits changed:

- `make chaos` `KILL_TARGETS` silently excluded WS-8; fixed and live-verified (40 scenarios, 6 services killed, 0 lost, 0 duplicated). A
  repo-wide sweep for the same failure class fixed: ws3 alerts-topic redelivery clobbering an analyst's triage field (CAS-preserving),
  `check_rule_producers.py`'s dormant anti-dormancy check (sysmon sat uncovered for a month), two live tests wired into CI, a silent
  fail-closed on a malformed rule condition in ws4, the ws7 staleness badge freezing on a dead feed, no aggregate stub-vs-real LLM
  fallback metric in ws5, and bus-connection failures updating `/health` but not `/metrics`.
- TOTP replay: `verify_totp()` had no last-used-counter tracking, so a captured valid code could be resubmitted inside its window to open
  a second session. Fixed with a per-account `totp_last_counter` (users.py schema v4) and `verify_code_returning_counter()`.
- `require_auth_or_die` never covered ws6-inventory although its docstring said it did; ws6 now has its own, wired into `serve()`.
- Also: the `{evtx,splunk}_eval.py` mains returned 0 unconditionally (now gate on mismatches), `coverage_gate.py` warns when a frozen
  floor's buffer thins below 3 points, the `alerts.json` mapping matches what `make_alert()` writes, `ot_new_device_e2e.py` wired into
  a CI job, two unread `scoring.yaml` keys removed, the `check_rule_producers.py` FIXTURES step added to `docs/adding-a-parser.md`, and
  mypy's `exclude` no longer skips a real file.
### Added (2026-11-04, WP-1.1: HTTP/JSON ingest for WS-1)

- Review fixes on the HTTP ingest edge (PR 142 review): a line with absurd nesting or a >4300-digit int is skipped instead of dropping the connection; `Transfer-Encoding: chunked` bodies are decoded; NDJSON splits on `
` only; a non-ASCII bearer token gets 401; counters are updated under a lock; the connection cap now bounds connections at accept (503) instead of only inside `do_POST`; `Bearer` is case-insensitive and query values are decoded once; plugin source types can be listed in `INGEST_HTTP_EXTRA_SOURCE_TYPES`; a partial 429/503 tells the client to resend with `X-Fengarde-Idempotency-Key`. The listen backlog is 128 (was socketserver's 5, which refused connection bursts) and a rejected request's small unread body is drained so the client sees the 401, not a reset. Pinned by `test_http_json_ingest_hardening.py`.
- `POST /v1/ingest` on ws1 (`collectors/http_json_collector.py`, default
  `127.0.0.1:8554`, compose-published `127.0.0.1:8554:8554`): NDJSON or JSON
  array (`format=json-array`); `source_type` from query or
  `X-Fengarde-Source-Type` header, validated against the registered WS-2
  parsers (unknown → 400). Bearer auth via `FENGARDE_INGEST_TOKEN` (required;
  the listener refuses to start without it; `FENGARDE_INGEST_DEV_LOOPBACK=1`
  is the explicit loopback-only dev switch). Body cap → 413, per-source
  token-bucket rate limit → 429 (reuses the syslog listener's buckets),
  malformed lines counted in `skipped` (batch never aborts), bus-down spool
  fallback reusing `collectors/spool.py` (202) / 503 without a spool.
  `X-Fengarde-Idempotency-Key` makes redelivery idempotent (deterministic
  `ingest_id`, ordinal-scoped so identical records stay distinct). Each record
  lands on `raw.events` as `{source_type, raw, meta}` with `meta.format`,
  partition key = peer IP. Contract test `test_http_json_ingest.py` wired
  into the fast tier; live curl example against the compose stack in
  `docs/ingest-http.md`.
### Added (2026-11-04, WP-4.3: manual full-corpus eval lane)
- `.github/workflows/full-corpus.yml`: a `workflow_dispatch`-only lane that runs the same three corpus
  lanes as the nightly (`evtx_eval.py`, `splunk_eval.py`, `blind_recall.py --require-corpus`) against
  the **full** splunk/attack_data corpus instead of the nightly's 57-file pre-registered LFS subset —
  the splunk clone is blobless + sparse (`git clone --filter=blob:none --sparse`, sparse set exactly
  the manifest's `datasets/attack_techniques` + `LICENSE`) and every
  `datasets/attack_techniques/**/*.log` Git LFS object is pulled on an ubuntu runner; the two EVTX
  corpora are fetched unchanged via `fetch_corpora.py` (already full in the nightly). Results upload as
  the `full-corpus-eval-results` artifact (lane result JSONs + `full_corpus_run_commits.txt`). The
  numbers are explicitly **NOT comparable with the nightly 57-file-subset numbers** and are not
  appended to `eval/trend.jsonl` / `benchmark/results.json` (that series stays the nightly's);
  `benchmark/README.md` documents the lane, the not-comparable label and the
  `corpus pinned at COMMIT_SET_BY_THE_RUN` placeholder (obtained from the artifact's commit file or
  the fetch step log). First manual run pending a push of this branch.

### Added (2026-10-28, storylines 10-11: every rule is named by a twin storyline oracle)

- `eval/twin/storyline_win_credential_theft.py` + `oracle_win_credential_theft.yaml`: PowerShell cradle -> LSASS read -> sensitive AD
  attribute write -> service from a user-writable path -> Security log cleared. Names `win_powershell_suspicious_script`,
  `win_lsass_access_suspicious`, `win_ad_sensitive_attribute_modified`, `win_service_installed_suspicious_path`, `win_audit_log_cleared`.
- `eval/twin/storyline_network_credential_abuse.py` + `oracle_network_credential_abuse.yaml`: horizontal sweep -> password spray from the
  same source -> slow credential stuffing. Names `common_port_sweep`, `common_password_spray_by_source`,
  `common_credential_stuffing_sustained`; the 300 s burst rule and the vertical port-scan rule are declared `must_not_fire` there.
- `eval/attack/fire_check.py` no longer skips the one rule without a `mitre.technique` (`agent_tool_call_burst`): the probes never needed the
  technique, so it now runs the positive, threshold-1 and window-overrun probes (fires at 50, silent at 49 and at 61 s). Separate
  `fire_check_untagged.json`; the tagged results and every consumer keyed on technique are unchanged. `test_fire_check.py` updated
  (positive on the real set, negative with the probes forced to skip).
- Both oracles were authored from rule intent before the first run; the reconciler agrees with no accepted entry. Each declares a genuine
  entity-disjoint forbidden pair (a bystander that no join reaches), so `false_correlation_rate` is 0.0 on both. Seven negative twins.
- Harness bookkeeping, no behaviour change: scorecard registry + test counts, `technique_waivers.yaml` emptied (8 stale waivers),
  `oracle_mutate.py` waivers (same mechanisms as the older storylines) and inert-key pins, `oracle_strength.json` (seed 11 section also
  refreshed: it lagged the 2026-10-20 phishing_bec change), causal-order and order-control expectations, ratchet baseline (594 new atoms,
  no regression), `eval/SCORECARD.md`, `benchmark/rule-evidence.md` (46 of 46).

### Fixed (2026-10-22, ws8 window state under HA)

- `services/ws8-correlation` `make_correlator()` only used the Redis window counter for `BUS_BACKEND=redis`; under the HA profile's `redis-sentinel` it silently used the in-process deque, so even the window membership and TTL clock were per-process. It now builds a Sentinel-aware client (`shared.window.redis_client_for_backend`) and fails at startup if `REDIS_SENTINEL_HOSTS` is missing. Known gap, unchanged: ws8's per-track details (tactics, scores, incident cache) are still in-process (see ws8 `INTERFACE.md`). Regression: `services/ws8-correlation/test_window_backend.py`.

### Fixed (2026-10-22, hardening of the CI split + `rule_cascade` after an independent review)

- **Path filter false negatives** (`tools/ci_eval_filter.py`, `ci.yml` `changes` job): `git diff` rename detection hid the old path of
  a rule moved out of `contracts/rules` (now `--no-renames -z`, `core.quotePath=false`); `README.md` / `SSOT.md` (linted by the
  scorecard), `tools/validate_contract.py`, `tools/validate_rules.py`, ws3 and the other services, and the filter + its test were
  not covered. The patterns are now DERIVED from `eval/twin/fingerprint.py` (plus the eval tree, docs, gate script, workflow), and
  `test_ci_eval_filter.py` fails if a fingerprinted file would not trigger eval (it used to assert the gaps). The step fails closed
  (`set -euo pipefail`; the aggregator fails unless the output is exactly `true`/`false`); every tier checkout pins `ref: ${{ github.sha }}`.
- `run_all_tests.sh`: the ratchet baseline guard no longer prints a vacuous `[OK]` when the base is HEAD (push to `main`); it prints a notice.
- `tools/rule_cascade.py`: `--update-floor` ran for every rule-set and re-baselined other rule-sets' fingerprints; it now runs on a
  scratch copy and writes only added keys. Generator/floor/gate failures, timeouts and unstartable interpreters are TODOs with a non-zero
  exit, a stale `scenario_matrix` artifact is recomputed, renamed-in rule files count as new, and the tests no longer fake every call.
  Docs corrected: it writes `evasion_floor.yaml` (new keys only), it does not touch `baseline_scenarios.json`.
- `tools/test_gate_tiers.py` also covers non-`$PY` stanzas (the console's npm/npx) and asserts `contract-tests` needs `changes`.

### Docs (2026-11-04, OCSF version assessment — WP-4.2)

- `docs(ocsf): version assessment (WP-4.2)` — read-only assessment, no code change: every parser
  emits `metadata.version` `1.1.0`, hardcoded in the single shared envelope builder
  (`services/ws2-normalization/parsers/base.py:193`); upstream is at 1.8.0 (2026-03-16) with 1.9.0
  out (2026-08-03). Nothing reads or validates the version string (schema types it as plain string,
  ws3-indexer/OpenSearch mappings ignore it, no test asserts it), so a bump is mechanically free but
  would misrepresent the project's restricted/project-local 1.1.0-era class and activity semantics;
  recommendation is keep-1.1.0 until a real mapping pass. Full evidence with file:line and release
  map: `docs/ocsf-version-assessment.md`.

## [0.11.3] - 2026-10-21

Tiered CI and the rule-cascade helper, the SLSA generator referenced by tag (the cause of the failed `v0.11.2` provenance job), dependency bumps and release docs. `git log v0.11.2..v0.11.3` is the exact list (PRs #113, #115, #116, #117, #118).

**Release integrity:** this is the first release that passes every documented verification step (tarball bundle `cosign verify-blob`, provenance `cosign verify-blob-attestation --bundle` with the SLSA v0.2 predicate, and `cosign verify` of all ten service images, checked 2026-10-22 with cosign v3.0.2). Use `v0.11.3`, not `v0.11.2`.

### Changed (2026-10-21, CI split + new-rule cascade helper)

- **CI no longer runs the whole gate as one ~25-30 min serial step.** `run_all_tests.sh` gained `GATE_TIER` (unset = the full
  gate, unchanged); `ci.yml` runs `fast-gate` on every PR, the eval harness as parallel `eval-twin` / `eval-layers` /
  `eval-matrix` jobs followed by `eval-report` and `eval-gates` (artifacts handed over with upload/download-artifact) on PRs
  touching eval-affecting paths (`tools/ci_eval_filter.py`), and `full-gate` (the exact old command) on every push to `main`.
  `contract-tests` stays the required check name and becomes an aggregator over all of them. `tools/test_gate_tiers.py` proves
  the tiers cover every stanza. See CONTRIBUTING.md "CI layout".

### Added (2026-10-21, `tools/rule_cascade.py`)

- Runs the generators a new rule needs (`technique_matrix.py --write-doc`, `evasion_cost.py --seed 7 --write-doc`, `--update-floor`
  for a new stateful rule) and the cheap gates that fail first, then prints the manual checklist (producer fixture, coverage row,
  waiver or storyline, probe template, F4 listing, oracle pins, rule counts). Never edits oracles, waivers, the findings register or the ratchet baseline; its only writes are the generated blocks of `contracts/detection-coverage.md` and new keys in `eval/adversarial/evasion_floor.yaml` (guarded, see below).

### Changed (2026-10-22, evasion findings F4 and F2; owner decisions)

- **F4 closed: window-aware clamp is the new default window clock.** `FENGARDE_WINDOW_TIME_SOURCE` now defaults to `clamp`.
  WS-4 drives a stateful window from the record time unless it is more than `min(FENGARDE_WINDOW_MAX_SKEW_SECONDS (600),
  window/2)` away from `siem.received_ms`, in either direction; then the receipt time is used, `siem.time_clamped: true` is
  set and `detection_time_clamped_total` counts it. Record times inside +-window/2 span at most one window, so a burst that
  arrives together is counted whatever times the log author forges. Exactly at the limit is trusted; no `received_ms` means
  the record time. **Replay / backfill must set `FENGARDE_WINDOW_TIME_SOURCE=event`** (the old behaviour) or historical
  record times are replaced by "now". `ingest` unchanged. Periodicity rules keep record time (their verdict IS the spacing of
  the record times, so a receipt clock cannot be substituted; no periodicity rule is among the nine F4 rule sets). Measured:
  `clock_forgeable` no longer reproduces for any of the nine rule sets; the F4 register entry is deleted and the floors
  tightened.
- **Review follow-ups on this change (2026-10-23):** an empty, version-only or `tenants:`-less alias file now FAILS
  closed (it used to load as an empty map, so a half-written file silently dropped every alias on hot reload; the
  previous map and rules now stay live and `detection_rule_reload_failed_total` counts it; `tenants: {}` is the explicit
  empty map); an unhashable YAML key raises `IdentityAliasError`. Documented residuals of the clamp (no behaviour change):
  delayed/backfilled batches are clamped to receipt time and can form a false-positive burst (opt out with
  `FENGARDE_WINDOW_TIME_SOURCE=event`; `docker-compose.yml` now passes the two `FENGARDE_WINDOW_*` variables to ws4, not
  the alias variable); the alert id of a clamped event is not stable across re-shipped logs; the clamp is off for events
  without a usable `meta.received_at` / integer `time`; the alias file is not hot-reloaded on its own.
- **Live proof part 3 (HA/Sentinel window backend, WS-5, dashboard)**: the clamp and the window counter were exercised on a Redis primary + 2 replicas + 3 Sentinels, including a primary failover in the middle of a forged burst (alert still fired); WS-5 (StubLLM) and the real dashboard were in the loop; a shipper re-run across a 300 s alert bucket mints a second alert document (documented residual, pinned by a unit test). Transcript in `docs/live-proof-f2-f4-2026-10-22.md` Part 3.
- **F2 closed under a configured alias map; open by default (documented).** Per-tenant realm alias map
  (`contracts/identity_aliases.yaml`, `$FENGARDE_IDENTITY_ALIASES`, `services/shared/identity_aliases.py`,
  `contracts/identity-aliases.md`) now folds identity in WS-4 window groups and alert keys, WS-8 tracks / incident ids /
  entity ids and WS-9 entity ids: `CORP\jdoe`, `jdoe@corp.example` and (with `default_realm`) bare `jdoe` are one identity for
  a tenant that lists the realm. Shipped map is empty: absent map is byte-identical to before (no guessing). A malformed map
  stops WS-4/8/9 from starting (fail closed). The harness now also measures F2 under a fixture map
  (`respelling_evades_mapped`, ratcheted, false for every rule set); the unmapped default row still reproduces and is the
  registered residual: deployments must configure their realms. `ws9-resolver/requirements.txt` gains PyYAML (found by the
  live proof: the container crash-looped without it). Live Docker/Redis proof: `docs/live-proof-f2-f4-2026-10-22.md`.
- **Live proof part 2 (real collectors, real OpenSearch, WS-8 incidents, vCenter/AD spellings)** found and fixed two more
  bugs: `tools/agent_log_shipper.py` never stamped `meta.received_at`, so the F4 clamp had no trusted clock for shipped
  records (now stamped, regression assertion in `tools/test_agent_log_shipper.py`); and the alert-id time bucket used the
  raw record time, so a byte-identical redelivery of a forged burst created a second alert document (`Rule.alert_key` now
  buckets on the same clock that drives the window; honest/unclamped events and `event` mode keep their previous ids;
  regression in `test_window_time_source.py`). Transcript appended to `docs/live-proof-f2-f4-2026-10-22.md`.

## [0.11.2] - 2026-10-21

Recall work (Windows/Sysmon/PowerShell/M365/mail parsers and rules, 36 -> 46 rules), fuzz-harness repair, gap-hunt closure, owner decisions Q2/Q8/Q12, supply-chain hash pins and the provenance-name fix. `git log v0.11.1..v0.11.2` is the exact list (PRs #109, #110, #111, #112).

**Release integrity:** the tag-push Release run failed (the SLSA generator was referenced by commit SHA, which its builder rejects). A manual re-run attached provenance, but its signatures carry the `release.yml@refs/heads/main` identity, so they do not match the documented tag-anchored verification. Use `v0.11.3` instead.

### Added (2026-10-20, recall work part 4: the three owner-approved rules)

- `win_office_spawns_shell` (T1204.002: document host -> shell/script host; Sysmon 1 and Windows 4688 now carry
  `unmapped.process_launch`), `common_password_spray_by_source` (T1110.003: one source, 8+ distinct accounts / 300 s) and
  `common_port_sweep` (T1046: one source denied across 15+ distinct hosts / 60 s). 43 -> 46 rules, 42 -> 45 MITRE-tagged.
  Closes the one-source-spray and horizontal-sweep gaps recorded in the descriptions of their sibling rules.
- Second Docker fuzz run found one more parser bug of the same class (`n8n_audit` dict/list `eventType`); fixed + regression test.

### Fixed / Removed (2026-10-20, gap-hunt closure + fuzzing repair)

- **Fuzzing was blind, now repaired** (`tools/fuzz/_common.py`): none of the 19 atheris harnesses instrumented the parsers
  (`atheris.instrument_imports()`), so the corpus never grew (`corp: 1/1b` after 3.8M runs in Docker) in the nightly job and in
  OSS-Fuzz alike; the string harness also re-encoded the bytes through `ConsumeUnicode*`, which defeats seeds. Fixed both, added
  `tools/fuzz/make_seeds.py` (one real record per parser path, used by `fuzz.yml` and the OSS-Fuzz `build.sh`). The repaired runs
  found five real parser bugs within seconds, all fixed with regression tests (`test_fuzz_findings.py`): `windows_eventlog`
  non-string `NewProcessName`; `cef` / `cisco_asa` / `linux_ssh` ports above 65535 copied into endpoints (new
  `shared.ip_utils.valid_port`); `opcua_audit` dict/list `eventType` raised `TypeError`.
- **Legacy console retired**: `/legacy/` (the single-file `index.html`, its mocks, and the four tests that only asserted its JS)
  is removed; nginx no longer has the location. The React console is the only UI.
- Gap-hunt fixes: Sentinel healthcheck verifies the monitored master and Sentinels wait for healthy Redis nodes; the audit
  append takes the cross-process lock; hot reload rejects a zero-byte rule file; the NIS2 report route returns 400 for an
  unknown stage/lang; the AI adapter fails closed without the no-redirect opener; AD logons map the target host to
  `dst_endpoint` (lateral-movement rules now count them). See `docs/gap-hunt-status.md`.

### Added (2026-10-20, recall work part 3: rules for the 2026-10-14 mail/M365 parsers)

- `m365_inbox_rule_external_forward` (T1114.003) and `email_macro_attachment_delivered` (T1566.001); mail_gateway parser now
  exposes `unmapped.email.delivered`. 41 -> 43 rules, 40 -> 42 MITRE-tagged.
- CI job `redis-legacy`: the hit_distinct Lua fallback test now also runs on a REAL Redis 6.0 (asserts the server is < 6.2 and
  that auto-detect picks the Lua path). Proves Q11 on a pre-6.2 server.
- DNS allowlist: +6 first-party zones from the Zenodo ISP dataset (see the file header).

### Added (2026-10-20, recall work part 2: PowerShell + AD attribute changes)

- Windows parser: PowerShell logging (4104 script block, 4103 module logging, classic 800) -> class 1002 activity 6 with
  `unmapped.powershell` {script (<=2000 chars), suspicious, indicators}; Security 5136 (directory object modified) -> class 3003
  activity 6 with `unmapped.directory` {object_dn, attribute, value, sensitive_attribute}. Heuristics, not classifiers.
- Rules: `win_powershell_suspicious_script` (T1059.001), `win_ad_sensitive_attribute_modified` (T1098). 39 -> 41 rules, 40 MITRE-tagged.

### Added (2026-10-20, recall work: 3 rules, 3 event types)

- Windows parser: System 7045 / Security 4697 (service installed), Security 1102 / System 104 (audit log cleared); Sysmon
  EventID 10 (process access). All class 1002 (activity 3 / 4 / 5). Heuristic indicators in the parsers
  (`unmapped.service.suspicious_path`, `unmapped.lsass_access_suspicious`), not classifiers.
- Rules: `win_audit_log_cleared` (T1070.001), `win_service_installed_suspicious_path` (T1543.003),
  `win_lsass_access_suspicious` (T1003.001). 36 -> 39 rules, 35 -> 38 MITRE-tagged (41 / 40 after part 2, 43 / 42 after part 3). Chosen from the blind-recall funnel's
  NO_RULE/partial-parse heads (T1003, T1543.003, Security:1102). Effect on third-party recall: NOT yet measured.

### Added (2026-10-20, owner decisions Q2 / Q8 / Q12)

- **Q12 `FENGARDE_WINDOW_TIME_SOURCE=ingest`** (opt-in, default `event` = unchanged): WS-4 stateful windows are driven by the
  WS-1 receipt time that WS-2 now stamps as `siem.received_ms`, so a forged record clock can no longer spread a burst out
  of its window (finding F4). Periodicity rules keep record time. `test_window_time_source.py`. Limits: WS-1 stamps
  receipt time (whole seconds) when a record ARRIVES, so a backlog an upstream forwarder (WEF, rsyslog queue) delivers
  late after an outage lands in one burst and can trip count windows (WS-1's own spool keeps the original stamp); events
  with no `meta.received_at` silently fall back to the record clock, so F4 stays open for them.
- **Q2 `tools/check_floor_lowering.py`**: PR CI fails if `eval/adversarial/evasion_floor.yaml` is lowered without a new
  `lowered:` entry (any maintainer may lower, the reason must be recorded).
- `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1).
- Q8 recorded: the deploying operator owns the OPC UA allowlist; the rule stays default-off.

## [0.11.1] - 2026-10-20

Release-pipeline and nightly-eval fixes after `v0.11.0`: cosign signing switched to `--bundle` (PR #105), the nightly `splunk_eval` fails only when no LFS file was pulled (PR #106), plus archived closed records and synced facts. `git log v0.11.0..v0.11.1` is the exact list.

**Release integrity:** no verifiable signed provenance (per SSOT.md and SECURITY.md; use `v0.11.3`).

## [0.11.0] - 2026-10-20

Rebuilt React console, GitHub Pages demo and departure-board project page, 36 rules / 19 parsers, CI and DCO hardening. The itemised list is the set of entries directly below this paragraph, down to the `0.10.0` section (console rebuild, demo, project page, eval work); they shipped in this tag. Known at release: the cosign signing job failed (fix in PR #105), so this release has no signed artifact until re-run.

### Added (2026-10-15/16, console rebuild, demo and project page — `feat/dashboard-rebuild`)

- **Rebuilt console** (React 18, Vite, TypeScript, `services/ws7-dashboard/app`) at `/`, the previous UI at `/legacy/`. Twelve views, German and English, light and dark, phone widths; Archivo + JetBrains Mono; ISA-101 alarm shapes plus text. New views: Events log explorer, Coverage, Sources (how devices get connected), Inventory, Operations (with a Prometheus health panel), Audit, Account (MFA), Settings.
- **Admin features**: users (create, role, reset, disable; last-active-admin guard), notification channels (read-only, redacted), per-tenant rule switch (WS-4 re-reads a changed tenant file per event; shared `tenants-config` volume), add device (WS-3 calls WS-6 server-side). Admin only, CSRF, audited. Sign-in has an MFA code field and says which host, whether the sign-in service answers, and warns on plain HTTP.
- **Live UDP syslog reaches the specific parsers**: WS-2 content-sniffs the `generic_syslog` label WS-1 stamps on every datagram (sshd, Cisco ASA, CEF, DNS, including CEF behind a syslog header); explicit source types stay authoritative.
- **Static demo build** (`npm run build:demo`, `docs/demo/`): the real console on a recording of a lab run, timestamps shifted to now, writes local only, with "Replay the attack". See `docs/console-demo.md`.
- **Project page rebuilt** as a departure board (`docs/index.html`, `DESIGN.md`): the board follows the embedded console during the replay, nine-service architecture diagram that lights as the attack passes, 36-rule timetable generated from the rule files, a capability board with honest "cancelled" rows, four recorded chapters, DE/EN, self-hosted fonts, no third-party requests.
- `tools/console_e2e` (check, MFA, demo, page, screenshots, fixture recorder, tour and chapter recordings) and `tools/console_tour_traffic.py` (lab attack traffic).
- `docs/console-feature-matrix.md`: every console feature with its proven state.

### Changed (2026-10-14 -- owner decisions on the open PR #93 items; see docs/handoff/2026-10-14-open-items-plan.md)

- **BREAKING (alert ids): WS-4 account group keys are canonical (F2).** Rules grouping on
  `actor.user.name` or `unmapped.target_user.name` now key their window on `strip().casefold()` -- the
  ADR-009 canonical actor WS-8 already used (`engine.Rule._group_of`). "Admin", "admin" and "admin " no
  longer split one burst. Every `alert_key` of those rules changes ONCE, so an alert redelivered across the
  upgrade can index twice. DOMAIN\ / UPN forms are not folded (that would amend ADR-009); the residual stays
  an open BUG in `eval/adversarial/evasion_findings.yaml`.
- **`common_beaconing` needs 20 regular connections, not 6 (Q15).** With 6 events the CV over 5 intervals
  passes on ordinary memoryless traffic often enough to fire across an estate. Cost, stated: a beacon slower
  than one call per ~3 minutes no longer reaches 20 in the hour. Storyline, probes, negative twins and the
  evasion floor were re-cut deliberately.
- **Companion suppression requires coverage.** A companion alert is dropped only when its sibling matched the
  same event AND the sibling's window already holds every event it would cite (count rules: subset; distinct
  rules: the SAME value set). Fixes the loud-address split attack and the loud-resolver DNS tunnel hiding the
  companion, without doubling every port-scan / lateral / tunnel alert.

### Added (2026-10-14 -- owner decisions, P1 storylines, P4 blind grading)

- **`common_credential_stuffing_sustained` (Q16):** a 24 h tier (20 distinct sources for one account) beside
  the unchanged 300 s burst rule, as its companion. The deque distinct window now keeps one entry per value
  (memory bounded by distinct values, the Redis backend's semantics).
- **Parsers `mail_gateway` (OCSF 4009 Email Activity, new in the schema enum) and `m365_audit`** (Office 365
  Management Activity schema; inbox-rule effect under `unmapped.m365.inbox_rule`). phishing_bec's two former
  no-parser steps now parse; no rule reads that telemetry yet, so they stay declared gaps.
- **F4 flag:** WS-2 stamps `siem.clock_skew_ms` when the record clock and `meta.received_at` differ by more
  than 5 minutes. Behaviour is unchanged; the stamp makes the record-clock trust gap visible.
- **Q11:** `RedisWindowCounter.hit_distinct` detects Redis < 6.2 (no `ZADD GT`) from `INFO` and runs the same
  steps as one Lua script; a live CI test proves parity on a real server.
- **WS-8 A + B:** the `ts_ms` semantics are a documented, contract-tested behaviour
  (`test_incident_graph_v2.py::test_ts_ms_semantics_contract`), and `services/ws8-correlation/timeline.py`
  is a read-side time-ordered view of an incident's member alerts, graded per storyline by
  `eval/twin/test_timeline_order.py` with a mirrored-clock negative control.
- **Q3:** the 8 verified rows of `eval/adversarial/evasion_tables.yaml` are ratified; the 2 ASSUMED rows are not.
- **P1 storylines 6-9:** `ransomware`, `insider_exfil`, `cloud_iam_abuse`, `supply_chain_ci` -- oracles
  authored from rule intent first; every first-run disagreement recorded (order-blind class), two
  incident-count notes corrected and dated. The seven technique-matrix waivers they cover are deleted.
- **P4:** `eval/twin/blind_grader.py` grades the archived blind oracle at technique level and writes a
  register with an owner-decision column (`docs/handoff/blind-oracles/owner_decisions.yaml`).
- **Q13:** the nightly corpus lane fetches at the manifest pins (`fetch_corpora.py`, selective LFS) and runs
  `blind_recall.py --require-corpus`.
- **Hygiene:** `eval/twin` is type-checked in CI (36 mypy errors fixed); the ratchet fingerprint covers
  `eval/adversarial/*.yaml` (except the generated `evasion_floor.yaml`, a ratchet output) and
  `tools/validate_contract.py`.
- **Harness fixes the new storylines exposed:** `ratchet.py refresh --lower` now covers a ranked
  regression (it covered pinned atoms only, so a reviewed drop such as phishing_bec's longer MTTD under
  Q15 could not be recorded) and refuses a value that differs from the measurement; a storyline with one
  alert-raising step (no incident, no graph) is graded as "nothing to order / nothing to join" instead of
  failing every order and fidelity criterion, and its baseline carries a "no graph" caveat; an oracle
  expecting zero full-chain incidents is met when nothing promotes; the periodic boundary control used
  `ceil()` and never put exactly `threshold` beats in the window when `threshold - 1` does not divide it;
  the noise-dilution split required every rule of a set to fire on the control burst, so the spray set
  became unsplittable once its 24 h tier joined it.

### Added (2026-10-14 -- step 7 of the roadmap, the 5th storyline, and the first real third-party number)

- **`eval/SCORECARD.md` exists now: a committed, generated card** (`eval/scorecard_registry.py`,
  `tools/generate_scorecard.py`, `tools/test_generate_scorecard.py`). It is re-rendered by
  `generate_scorecard.py --run` from the gate's own JSON artifacts and shows every metric per storyline and
  per ATT&CK technique, with its known blind spot and a negative control whose existence is checked
  (function-level, via stdlib `ast`). Twelve "what this harness cannot prove" bullets each carry a guard that
  must agree with the artifact at generation time, so a limitation expires the moment the code makes it false.
  `run_all_tests.sh` gained `--check`, `--lint-docs` and the generator's unit tests as gate stanzas (the card
  must equal a fresh render or the gate goes red); `oracle_consistency.py` now writes its artifact with
  `--out`. QA: a hand-edited card line fails `--check` with a cell-level diff; a fixture control sitting in an
  uncalled function is rejected; the corpus guard is an ANCHORED regex and does not trip on the H7 test. The
  SSOT/README doc lint (`--lint-docs`) allows a quoted harness number only when the card holds that key with
  that exact value; the six stale SSOT rows carry `[historical numbers - current: eval/SCORECARD.md]`.
- **The 5th storyline: `ot_opcua_sabotage`** (`eval/twin/storyline_ot_opcua_sabotage.py` +
  `eval/twin/oracle_ot_opcua_sabotage.yaml`). The first storyline built exclusively on OT telemetry (opcua_audit,
  modbus_anomaly, inventory_diff). Six shipped rules were covered by no oracle at all until it landed --
  `ot_new_device_on_segment`, `ot_new_engineering_connection`, `ot_config_change`,
  `ot_write_outside_maintenance`, `ot_opcua_write_unauthorized_node` (default-off, exercised through the
  opt-in convention) and `ot_modbus_unauthorized_write_ticketed` -- and their waiver lines in
  `technique_waivers.yaml` are deleted. Mutation lane: 19/21 applicable variants (0.9048), the only residual
  being the known WS-8 join class. The oracle-mutation ratchet covers seeds 7 and 11 with the 5th storyline;
  the catalogue is 367 mutants and `test_oracle_crosscheck.py` now asserts the ratchet names `reg.ALL` rather
  than three names.
- **The naked evasion-search bug this storyline exposed: `FastProbe` did not know about default-off rules.**
  `probe_session.FastProbe` passed no `opt_in_rules` to its Detector while the slow path (and `report`) did, so
  the two "parity-proven" paths silently disagreed on any OPC UA write -- the parity check caught it only once
  a storyline exercised the default-off rule. FastProbe now opts in the same set (constant with a load-bearing
  comment in `probe_session.py`).
- **The order control could not always say no** (`eval/adversarial/order_controls.py::pick_swap_pair`): the
  first adjacent graded pair can keep `alert_order_ok` True under a step swap when two windowed rules overlap
  that way (proven on `rogue_device`/`engineering_sessions`, concordance 0.75 with the boolean intact). The
  picker now validates that a candidate swap flips `alert_order_ok` to False with a mid-concordance before
  choosing it, so `engineering_sessions`/`process_write_night` is the control pair for the OT storyline and
  every storyline's swap control can actually fail.
- **Evasion-search loss bound: the `n - T` model is wrong by construction for distinct-keyed rules.**
  A rule keyed on DISTINCT entities in a window can lose its boundary by a removal that drops a whole key's
  last event or pushes survivors past the window (measured on `ot_new_engineering_connection`: tolerated loss 2
  where the raw model predicts 3 -- on the four older storylines the same model agrees, so they stay searched
  `[ok]`). The deviation is now recorded as a documented carve-out on the row instead of a false mismatch; the
  boundary is still gated from both describable sides (identity run at >= T distinct; the scenario_matrix
  negative twins below T, e.g. `engineering_single_source`).
- **Two hardcoded-oracle-lookup bugs in the scorecard generator are fixed** (`tools/generate_scorecard.py`
  `decorate`): a hardcoded four-storyline map silently resolved the 5th storyline's oracle to the repo root,
  crashing `--check` on Errno 13; and the deliberately-snapshot `scorecard_registry.STORYLINES` tuple is
  extended to five (its documented contract). Oracle paths now come from `scenario_registry`, and a registered
  storyline without an oracle file fails the render loudly instead of vanishing from the card.

### Fixed (2026-10-13 -- the five remaining adversarial-review areas, run against the current code)

An independent adversarial review (differential/property/fuzz experiments in sandbox worktrees, every finding re-run by the author before it was accepted) covered the five areas the first pass never reached: `tenant-defaultoff`, `harness-validity`, `evasion-ratchet`, `blindrecall-tools`, `claims-audit`. What it found was fixed here; the two limits that remain are stated, not hidden.

- **The oracle-mutation instrument was RED and gated by nothing** (`eval/twin/oracle_mutate.py`): the committed ratchet `eval/twin/oracle_strength.json` carried seeds 7/11 for the original THREE storylines only, so `python eval/twin/oracle_mutate.py` exited 1 on the shipped tree (`ratchet file lags reality: phishing_bec`, 13 unlabelled inert keys, unwaived SURVIVED/IMPROVED classes) while CI stayed green -- `run_all_tests.sh` ran only `test_oracle_crosscheck.py`, which asserted the three-storyline state. Fixed: the ratchet now covers every registered storyline on seeds 7 and 11 (phishing_bec's survivors sit in the closed, capped, dated waiver table, each class explained by the measured join facts), the inert-key table labels the new keys honestly (a new `cross-instrument:` category for keys only the provenance pin / reconciler / step-dependency readers watch), **the instrument itself is now a gate stanza**, and `test_oracle_crosscheck.py` asserts the ratchet covers `reg.ALL` instead of a hardcoded list.
- **The evasion floor could be silently re-measured on friendlier input** (`eval/adversarial/evasion_axes.py`): `RuleSet.fingerprint` hashed the rule YAML and the allowlists but NOT the reference burst the cost vector is measured on, so lengthening a `rule_probes` template moved every measured cost and left the fingerprint byte-identical -- a following `--update-floor` ratcheted the floor UP with no gate signal. The fingerprint now folds in a digest of the burst payloads; the floor was regenerated deliberately (values unchanged, fingerprints re-pinned).
- **The findings register had no closure for the noise family** (`evasion_cost.check`): a reproducing counter-sweep defect with no `noise_primitive` entry was invisible to the gate. It now FAILS. A floor record for a measured rule-set whose whole `fields:` map was deleted also FAILS (it used to slip past with INFO lines), and coverage waivers must carry a real `YYYY-MM-DD` calendar date instead of `2020-99-99`.
- **`GET /rules` disagreed with the Detector for the default tenant** (`services/ws3-indexer/rules_view.py`): the no-`tenant_id` path (what the dashboard uses) read NO tenant file, so a rule opted in via `contracts/tenants/default.yml` was shown `enabled=False` while WS-4 was alerting on it. The None case now resolves to the default tenant, exactly like `tenant_of()`. Same file: an unreadable/invalid tenant file no longer 500s the listing (fail-open like WS-4), and plugin rule packs (`FENGARDE_PLUGIN_RULE_DIRS`) are listed with the same first-loaded-wins dedup the Detector uses.
- **Per-event `Path.resolve()` on the detection hot path** (`services/ws4-detection/tenants.py`): the tenant cache key resolved the directory on EVERY call, i.e. a realpath syscall per event (measured +0.8-1.3 ms/event for events whose class bucket holds a default-off rule on this Windows host). Resolution is memoized per distinct path.
- **The dead-rule watchdog was blind to per-tenant file opt-ins** (`services/ws4-detection/main.py::rule_health_metrics`): a default-off rule switched on via a tenant file that never fires appeared in NO series. The gauge now scans tenant `enabled_rules`.
- **`settle()` in the live companion e2e treated a successful EMPTY result as stability** (`tools/live_companion_e2e.py`): after the anchor had been seen, three empty polls settled the run and the negative assertions passed vacuously. Empty results now restart the count, with a selfcheck control.
- **The DNS cardinality tool diverged from the rule it measures** (`tools/dns_cardinality_report.py`): it dropped records arriving more than one window behind the newest timestamp while `DequeWindowCounter.hit_distinct` counts them (measured 29 vs 41 peak on one shuffled stream). The tool now evicts by each call's own horizon, the engine's rule; a parity check against the real counter passes on shuffled input.
- **`fetch_corpora.validate_manifest` did not validate `sparse_paths`** (`eval/detection_accuracy/fetch_corpora.py`): a value starting with `-` (e.g. `--cone`) is parsed by `git sparse-checkout` as an option, and an absolute path or `..` escapes the repo. All three shapes are rejected now.
- **`oracle_consistency` was blind when a step's `expected_rules` became empty** (`eval/twin/oracle_consistency.py`): `if not declared_gap and expected:` skipped the UNEXPECTED channel for a step with no declared rules and no declared gap, so deleting the last expected rule at a firing step left the reconciler green (the derived oracle caught it). The condition is now `if not declared_gap:`.
- **`state_leak_check` proved nothing** (`eval/adversarial/probe_session.py`): with the default fresh counter per `detect()`, A==A held by construction. It now also compares against a brand-new session, so a normalization-cache (or any other session-state) leak fails it; the persistent-counter negative control still goes red.
- **`technique_waivers.yaml` dates were shape-checked only** (`eval/adversarial/technique_matrix.py`): `2020-99-99` passed. Dates must now be real calendar dates.
- **A gate stanza was flaky under load** (`services/ws3-indexer/test_rbac_api.py`, `test_auth.py`, `test_fix_mfa.py`, `test_api_v1.py`): every one of these real-HTTP tests opened its request with `timeout=5`, and a bcrypt login on a loaded gate host can exceed 5 s -- the first full gate run of this review died on `TimeoutError: timed out` in `test_rbac_api.py::test_session_suffices_when_api_key_also_set`, while the same test passed on its own (and the next full gate run). That is 1 flaky stanza away from a red gate on a clean tree, so the request timeout is 20 s in those four files (the SSRF-guard tests keep 5 s: they assert a refusal, not a round trip). Found while verifying the review fixes, not by reading.
- **Doc claims corrected against the code** (each re-derived): `linux_ssh`'s pinned corpus holds **40** rows, not 43 (`CHANGELOG.md`); `fire_check.py` checks **34** MITRE-tagged rules, not 28 (`SSOT.md`, `CHANGELOG.md` -- 28 was already stale in the 2026-10-01 rows, it was correct at the 2026-09-10 commit); the oracle-mutation catalogue is **293** mutants, not "about 223" (`eval/adversarial/README.md`); and the "legacy metrics are provably order-blind" claim is scoped to the three storylines whose detections are order-independent -- `phishing_bec` refutes it as a general statement.
- **Corrected by the review, not fixed here** (honest limits): a single hand-lowered floor value is still not machine-detected (review the diff -- the tool says so); a release of the doc-lane's third-party corpus and a real resolver log remain unmeasured; `verify_parity` is a counter-isolation check, not an independent cross-implementation check, and the README now says exactly that.

### Changed (2026-10-01 -- evaluation harness: three attack storylines, boundary search, honest metrics)

- **New storylines** (`eval/twin/scenario_registry.py`, `scenarios_extra.py`, two new oracles): `it_intrusion` and `infra_takeover` alongside `ai_to_ot`; real parsers, burst steps, seeds that vary attack structure. `scenario.run_chain` gains `steps=`; `ScenarioDef` added.
- **`eval/adversarial/evasion_search.py`**: bisects each volume rule's evasion boundary end to end and cross-checks it against the rule YAML's declared `threshold`/`window_seconds`/`group_by` (measured == declared on seeds 7/11/13/17). **`scenario_matrix.py` + `mutate_generic.py`**: scenario-agnostic operators; no-op variants are N/A, never passes; source loss graded as graceful degradation.
- **Grader honesty** (`eval/twin/report.py`): `directional_discrimination` (order-reversal control; 0.0 on every storyline -- legacy `chain_fidelity`/FCR measure entity sharing, not causal order; kept, flagged), `alert_order_ok` (enforces the oracle's `strict_order`), `decoy_contamination` (true false-correlation test), burst-aware TPR/entity/ingest ids, MTTD to the rule's firing event (burst step: 0.0 -> 28.0s), `chain_start` = earliest event. AI-to-OT frozen numbers unchanged (TPR 1.0, fidelity 0.6, FCR 1.0, MTTD 60.0); Layer A still 32/36.
- `eval/twin/oracle_consistency.py` reconciles every registered oracle against its own pipeline run.
- Gate: three new `run_all_tests.sh` stanzas (`test_scenario_harness.py`, `scenario_matrix.py`, `evasion_search.py`).

### Fixed (2026-10-01 -- found by the new `it_intrusion` storyline)

- `contracts/rules/common_impossible_travel.yml`: the RFC1918 sentinel country `ZZ` no longer counts as a country in the distinct-country window (new `contracts/allowlists/non_geographic_country_codes.yml`). Previously a public-IP login followed by an internal-IP login for the same account within an hour -- VPN, jump host, lateral pivot -- fired a HIGH alert, contradicting `geoip.yml`'s documented purpose for `ZZ`. Regression test in `services/ws4-detection/test_v04_new_rules.py` (reproduced failing first); fire_check.py still 34/34

### Fixed (2026-10-03 -- product defects found by the adaptive-evasion lane)

- **F1, `services/shared/window.py`**: `DequeWindowCounter` swept idle keys against the window of the hit that triggered the sweep, so benign noise on a 60 s rule evicted the live 300 s+ state of every longer-window rule (about 124 noise events and a >60 s pause were enough on `lateral_movement`). Each key now carries its own deadline (`_exp = now_ms + window_ms`). The Redis backend expires per key and never had the defect (read from the code; not run against a live Redis). Hot-path cost per hit, measured: +6 % (1 key), +12 % (1,000 keys), +2 % (50,000 keys).
- **F3, `services/ws2-normalization/parsers/linux_ssh.py`**: the grammar took the first `from <ip>` and matched message kinds anywhere in the line, so an attacker-chosen username could forge the source address or turn a failure into a logon. Anchored: the kind must start the sshd body and the account is the greedy span to the last `from <ip>`. Side effect: usernames containing spaces now parse whole (such lines were previously dropped). F2 (identity canonicalisation) stays open by decision.
- The evasion instruments now assert the fixed behaviour; the old global sweep is kept as a negative control that must still go red.

### Fixed (2026-10-06 -- deep adversarial review of the 2026-10-02/03 work; corrects two claims made earlier)

A differential/property review in sandbox copies found real defects in code that the gate and an earlier read-only review had passed. Each was reproduced first by a failing test.

- **`linux_ssh.py` (the 2026-10-03 F3 fix was incomplete and partly regressive)**: the anchoring depended on the tag `sshd[pid]:`, so on OpenSSH 9.8+ (`sshd-session[pid]:`) a client-chosen username such as `x sshd: Accepted password for root from ...` could again turn a failure into a logon; legitimate `sshd-session` PAM lines from `pam_sss` / `pam_ldap` / `pam_systemd` were dropped (the old parser read them); the new regexes backtracked quadratically/cubically on whitespace runs (1.2-3.4 s for 8 KB, tens of seconds for 64 KB); Solaris `[ID n fac.lvl]` prefixes, IPv6 zone ids and a later `from <word>` in the server tail broke attribution. Now: the tag is `sshd`, `sshd-<x>` or any bare `pam_*(sshd:`; no regex runs on client text (kind prefix, then a rightmost-IP-shaped `from` scan, `user=` taken after the first marker, tails cut with `rfind`); the grammar is pinned by a literal corpus (40 rows x 4 tags, 13 hostile names x 6 templates x 4 tags) and a scratch mutation run on the pinned corpus killed 30 of 31 hand-written mutants (1 equivalent) -- that run has no committed runner or artifact, so it is a record, not a reproducible gate number (corrected 2026-10-13: the committed corpus holds 40 rows, not the 43 the earlier text claimed). Differential vs the pre-F3 parser: 0 differences on 20,000 random simple-account lines; the 8 intended differences are listed in the test. **Residual, not solved**: the parser still anchors to the leftmost `sshd[...]:` anywhere in the line, not to the syslog header position (a log stream that mixes foreign text into a `linux_ssh` source can still carry a forged `sshd[1]: Accepted ...`); a client-influenced certificate key id echoed after the real source could win as rightmost.
- **`window.py` (the 2026-10-03 F1 fix was incomplete)**: a single hit carrying an OLD timestamp lowered a key's deadline and let the sweep evict live state (the old code had the same flaw via `_last`; F1 had not closed it) -- `_last` and `_exp` are now monotone. `RedisWindowCounter.hit_distinct` used plain `ZADD`, so a repeat of a value with an old timestamp overwrote the newer score (15th distinct port counted 14 on a real Redis 7.4) -- now `ZADD GT`, **which requires Redis >= 6.2** (compose and CI use `redis:7`); 3,600 random operations, deque vs real Redis: 0 differences. The full-scan sweep (22-247 us/hit at 25k-400k live keys) is a deadline min-heap (4-8 us/hit); same-timestamp redelivery is O(1) instead of O(n). A seeded property test against a trivial reference model is now a permanent guard. **Residual**: in the deque backend a key whose source lags the sweeping traffic by more than its own window still loses its state at the next sweep (the Redis backend, which expires on wall-clock, does not); `hit()` redelivery with an older timestamp still lowers recency on both backends (R3-#61 refresh semantics).
- **`shared/bus.py` memory bus**: `produce()` appended outside the lock, so a concurrent `consume()`/`drain()` could raise `deque mutated during iteration`; `consume()`/`drain()` walked the consumed prefix on every call (1.1M element visits for 1,500 one-message polls, now at most 3n); key encoding now mirrors redis-py (`int`/`float`/`bytes` keys read back as `str`; `True`, tuples and dicts raise).
- **`ws8-correlation/campaigns.py`**: the docstring said the campaign id is unchanged when an incident joins "the common case"; it is unchanged only if the newcomer does not sort below the smallest member (about 1 in 3 joins in the reviewer's simulation) -- claim corrected, `merged_from` lineage kept. `merged_from` could name another tenant's campaign (index now keyed by tenant); duplicate incident ids made the result input-order dependent (now a deterministic preference, discarded copies counted in `duplicate_incidents_dropped`).
- Not run in this pass: five review areas (tenant default-off matrix, harness validity/sabotage, evasion ratchets, blind-recall security, docs-versus-code audit) never completed because of usage limits; they are to be re-run against this code.

### Fixed (2026-10-03 -- found by the live verification run)

- `infra/docker-compose.yml`: `FENGARDE_OPT_IN_RULES` was documented as the way to opt a default-off rule in, but neither `ws4-detection` (which evaluates it) nor `ws3-indexer` (whose `/rules` view reports it) received it, so the shipped Docker deployment had no working opt-in. Both services now get `FENGARDE_OPT_IN_RULES=${FENGARDE_OPT_IN_RULES:-}` (empty = no opt-in; keep the two values identical); the HA overlay inherits it. Verified on the live stack: default -> `ot_opcua_write_unauthorized_node` does not alert while `ot_config_change` does; with the variable set -> it alerts.

### Added (2026-10-03 -- harness build-out wave 2 core: scenario registry, technique matrix, `phishing_bec`)

- **Scenario registry** auto-discovers `eval/twin/storyline_NAME.py` (new storylines edit no shared file); `ScenarioDef.negatives` (negative twins with an attribute-restored positive twin, gated in `scenario_matrix`); `oracle_consistency` gains `must_not_fire`, unknown-rule and untagged-gap findings (gating) and a `campaign_membership` finding (reported, never gated; grading stays per track, ADR-009/010 untouched).
- **Mutation adapters** for cef / db_audit / opcua_audit / sysmon / inventory_diff / hostname and new variants (`timing/to_business_hours`, `timing/to_night`, `pacing/jitter_100pct`, `distribution/hostname_rotate_all`), each proven to move the PARSED field. `evasion_search` gets `step_dependencies` (e.g. impossible travel needs its victim_session events); `common_beaconing` is `searched:false` ('periodic rule').
- **ATT&CK technique matrix** (`eval/adversarial/technique_matrix.py`, `technique_waivers.yaml`): technique x rule-exists / fires-on-storyline / survives-mutation, built from code; the gate fails when a rule or technique is exercised by no storyline unless on a dated, closed waiver list (13 rules waived until the remaining storylines land). Generated missing-rule register in `contracts/detection-coverage.md`: T1566.001, T1204.002, T1114.003, T1565.001 have no rule (none invented).
- **`phishing_bec` storyline** (oracle authored from rule intent before the builder; 8 steps, mail_gateway and m365_audit declared as no-parser gaps, benign VPN-roaming decoy, 4 negative twins). Scenario matrix is now 61/81 pooled (was 37/47); that moved because variants and a storyline were added, not because anything got worse. Layer A unchanged at 34/37.
- **Correction**: the claim that the legacy join metrics are order-blind holds only for storylines whose detections do not depend on step order. On `phishing_bec` the mirror control moves `chain_fidelity` (0.5 -> 0.0), because impossible travel fires on whichever login sorts last.

### Added (2026-10-02 -- harness build-out wave 1: blind recall, causal order, oracle cross-check, adaptive evasion)

- **Blind-recall lane** (`eval/detection_accuracy/{corpus_manifest.json,fetch_corpora.py,technique_match.py,corpus_adapters.py,blind_recall.py,test_blind_recall.py}`): scores FENGARDE against ATT&CK labels written by the dataset authors (Splunk attack_data Windows XML sources, EVTX-to-MITRE-Attack), with a funnel (`NOT_FETCHED`, `READER_UNAVAILABLE`, `UNLABELLED`, `NO_PARSER`, `NO_RULE`, `HIT_EXACT`, `HIT_FAMILY`, `MISS`) so datasets with no parser or rule are reported, never dropped. Third-party data is fetched on demand at a pinned commit and never committed (owner decision); the blocking test uses synthetic controls only and is NOT a third-party measurement. First local run (a 95%-empty Splunk clone): 1,216 units, 65 readable, 8 MISS, 0 hits -- a statement about the clone, not about detection quality. `make eval-blind-recall`. Deferred: CloudTrail / linux_secure / k8s / OTRF adapters (no fixture-backed control yet).
- **Causal-order grading, co-reported** (`eval/twin/causal_order.py`, `report.py`, `eval/adversarial/order_controls.py`): `causal_order_fidelity`, `order_concordance` (a timestamp invariant, 1.0 by construction on the harness chain -- not a product capability), `alert_order_ok`; a reversed-order metric control (mirror/swap/shift) shows `chain_fidelity`/FCR do not move while the order metrics fall to 0.0. Layer A rows record `causal_order_retained` without changing `pass` (84 rows compared, 0 flips). Gating and a headline switch are owner decisions and were not made. `docs/proposals/2026-10-02-ws8-edge-time.md`.
- **Oracle cross-check** (`eval/twin/oracle_mutate.py`, `oracle_derive.py`, `oracle_strength.json`, `oracle_consistency.py --triangulate`): mutation testing of the three hand-written oracles (WRONG mutants must score worse, WEAKER ones must be noticed; kills split into headline vs coupled), an independent oracle derived from the rule files and diffed against the hand oracles, and the previously dead forbidden-edge channel revived (5 dated order-blind waivers). Limit: the derived oracle shares the rule YAML, so it detects skew and drift, not original error.
- **Adaptive evasion** (`eval/adversarial/{probe_session,evasion_cost,evasion_axes,rule_probes,noise_dilution}.py`, `evasion_floor.yaml`, `evasion_findings.yaml`, `evasion_tables.yaml`): a parity-proven fast probe (evasion_search 4 min -> 6 s, identical JSON), a per-rule evasion-cost vector with a `better=min|max` floor ratchet (an unreviewed lowering fails), field-obfuscation / timing / clock axes, and a benign-noise dilution instrument. It found three open product bugs, now in a closed register: **F1** cross-window sweep (noise on a 60 s rule clears the live state of longer-window rules), **F2** identity canonicalisation, **F3** `linux_ssh` attribution forgery; plus F4 (record-clock trust, a trust-model finding). Table rows that rest on security judgement ship `ratified: false` and cannot gate.
- **Default-off rules with per-tenant opt-in**: `siem.default_enabled: false`, tenant `enabled_rules` (`tenants.load_enabled_rules`), `Detector(opt_in_rules=...)`, `FENGARDE_OPT_IN_RULES`; `disabled_rules` wins and a broken tenant config never flips a rule. `ot_opcua_write_unauthorized_node` now ships OFF until opted in (its allowlist ships empty); `/rules` shows `default_enabled` / `opt_in`; the harness and `fire_check` opt the rule in so their numbers are unchanged. Layer A stays 34/37.
- **`tools/dns_cardinality_report.py`**: measures which DNS parent domains would trip `common_dns_tunnel_by_domain` on a real resolver log (Zeek/BIND/dnsmasq/CSV/JSONL), flags dynamic-DNS / tunnel-service zones, prints allowlist suggestions with the admission test; never edits the allowlist, whose header now says UNVERIFIED.

### Fixed (2026-10-02 -- code-review findings on PR #93)

- `tools/validate_rules.py` now validates `siem.companion_of` (non-empty string, not self, names an existing rule, not a companion itself); `services/ws3-indexer/rules_view.py` no longer crashes `/rules` on a non-string value. Companion suppression (`ws4 main.py`) is unchanged: a review concern that it could suppress without a sibling alert is not reachable today (`_emit` alerts for every matched rule); an invariant test now pins that.
- `common_bruteforce_by_account`: level high -> medium (ambient spraying of root/admin no longer routes to LLM triage; the 2-address evasion stays closed, a genuine single-source brute force keeps LLM triage via the per-source rule). `common_dns_tunnel_by_domain`: `not_in contracts/allowlists/dns_high_cardinality_parents.yml` (starter list of 12 vendor-operated parents; verify against your traffic before relying on it); `dns_query.parent_domain` learns country-scoped second-level labels (.jp/.kr/.uk/.au/...). `ot_opcua_write_unauthorized_node`: `score_weight` 50 -> 0 and `status: experimental` (metadata only -- no engine code reads `status`); it no longer inflates the score of writes that ot_config_change / ot_write_outside_maintenance already catch, but it still alerts on every OPC UA write until the allowlist is populated.
- `services/ws8-correlation/campaigns.py`: `campaign_id` derives from the smallest member incident id (stable when incidents join; residual cases documented, lineage via `merged_from`), no silent 50,000-incident cap, incidents without `tenant_id` never link (own singleton, `untenanted=True`).
- `services/shared/bus.py`: memory-bus entries store the wire string once and parse once per delivery (was dumps+loads at produce and again per delivery); `drain()` copies only the undelivered tail.
- `tools/live_companion_e2e.py`: waits for a positive anchor, then for a stable alert set, before evaluating negative assertions (they could pass vacuously on slow indexing); `--selfcheck` unit-tests the helpers. Live run still pending a healthy stack.

### Added / Fixed (2026-10-02 -- closing the findings the storyline harness surfaced)

- **Companion rules** close the 2-address / 2-account evasions, measured end to end: `common_bruteforce_by_account`, `common_lateral_movement_by_source`, `dc_mass_vm_delete_by_source`, `common_port_scan_by_target`, `common_dns_tunnel_by_domain` (WS-2 `dns_query` now emits `unmapped.dns.parent_domain`). They carry `score_weight: 0` (no score inflation: a plain brute force went 70 -> 100 before this), a new `siem.companion_of` link (tenant-disabling the sibling disables the companion; `rules_view` honours it), and WS-4 drops a companion alert when its sibling already matched the same event (one attack, one alert). `tools/validate_rules.py` allows `companion_of`. Tests: `test_companion_rules.py`; live proof `tools/live_companion_e2e.py` (wired into CI after container smoke).
- **`ot_opcua_write_unauthorized_node`** + `contracts/allowlists/opcua_authorized_nodes.yml`: OPC UA write to a node outside the authorised list, in or out of hours. The allowlist ships EMPTY, so the rule alerts on every OPC UA write until the plant owner populates it.
- **WS-4 window poisoning fixed** (`engine.py`): the eviction horizon followed event timestamps, so one forged timestamp inside the 5-minute skew allowance could wipe a stateful window and let an attack evade. Windows are now driven by `min(event_time, wall_clock)`. Regression test `test_window_poisoning.py` reproduced the evasion first.
- **Memory bus now matches Redis on the wire** (`shared/bus.py`): non-JSON payloads rejected at produce, per-delivery payload copies (WS-2 sanitises in place), `None` key delivered as `""`. `test_bus_wire_parity.py` (optional real-Redis half via `BUS_PARITY_REDIS_URL`).
- **WS-8 campaign read view** (`services/ws8-correlation/campaigns.py`): groups incidents that share a member alert (3 incidents -> 1 campaign for the pivoting `it_intrusion`). Read-side only; tracks never merge (ADR-009/010). Persisting/emitting it is an owner decision: `docs/proposals/2026-10-01-ws8-campaign-view.md`.
- **Harness**: the 3 accepted AI-to-OT oracle disagreements are resolved in `oracle.yaml` (waiver list empty); `oracle_consistency` treats a companion's silence as designed only when its sibling fired. Detection is judged by ATT&CK tactic equivalence; `ChainEvent.source_type` now comes from the emitted payload. **Correction**: the 2026-10-01 claim that OPC UA protocol mutations exposed a product gap was a grader artefact (source type taken from the step spec); Layer A is 34/37 (0.9189), the remaining 3 are WS-8 join-class rows.

### Known limitations (not fixed -- product decisions)

- Thinning / slowing an attack below a threshold rule's rate evades it by design; the evasion search reports the boundary, it cannot remove it.
- Companion rules trade noise for coverage (pooled port-scan count on an internet-facing target; legitimate bulk VM decommission).
- WS-8 does not persist campaigns; `chain_fidelity`/FCR still measure entity sharing, not causal order (kept, flagged).

### Fixed (2026-09-10 — R3 prompt-injection encoding evasion, found by Phase 4's own adversarial harness)

- `services/ws2-normalization/parsers/mcp_agent.py`: the `agent_prompt_injection_indicator` (R3), `agent_credential_file_access` (R1), and `agent_destructive_command` (R5) heuristics now scan a normalized corpus (NFKC + Cyrillic/Greek homoglyph fold, whitespace-collapsed, percent-decoded, bounded base64-decoded) alongside the raw text, closing the specific evasions `eval/adversarial/mutate.py`'s `prompt` axis measured and disclosed (Phase 4, 2026-09-03): Cyrillic homoglyphs, URL-encoding, base64 wrapping, run-together whitespace. `_INJECTION_PATTERNS` also gained a documented synonym set and a German equivalent, closing the remaining two content-mutation misses (`equivalent_phrasing`, `language_switch`).
- Found while testing the fix: `json.dumps(arguments)`'s default `ensure_ascii=True` was silently `\uXXXX`-escaping homoglyphs into literal ASCII text before the fold could ever see them — a second, independent bug in the same code path. Fixed with `ensure_ascii=False`.
- **Re-measured, not just asserted**: `eval/adversarial/layer_a.py --seed 7` mutation_robustness **0.6111 → 0.8056** (22/36 → 29/36); `prompt` axis **4/10 → 10/10**. `eval/adversarial/corpus_b.py`'s c03 (the corpus's own documented Cyrillic-homoglyph evasion case) is now a hard positive instead of a disclosed miss. `eval/attack/fire_check.py` unaffected (still 28/28). Full `run_all_tests.sh`, ruff, mypy all green. Mutation-verified (reverted the `_scan_text` wiring, confirmed 5 tests went red, restored).
- Same day, user asked to close the rest of the mutation matrix. Investigated all 7 remaining failures individually rather than guess:
  - **`eval/adversarial/mutate.py` had two real bugs of its OWN**, not product gaps: `tool/argument_shape`'s variant replaced the whole `arguments` dict instead of only relocating `q`, silently deleting the sibling `url` key and making the egress rule (R4) look like a detection miss it never was. `protocol/opcua_path`'s scoping guard checked `source_type != "modbus_anomaly"`, but scenario.py has TWO steps with that source_type (`modbus_write` and `process_anomaly`) — the guard didn't distinguish them, so both got overwritten with the identical hardcoded OPC UA record, deleting `process_anomaly`'s own real payload. Both fixed (preserve sibling args; scope by step label via `_find_step`'s pattern, not source_type).
  - **R1's credential-path pattern list gained a token-file branch** (`\w*tokens?\.(ya?ml|json|txt)\b`) — `service_tokens.txt` was a real secret-shaped filename the original list had no branch for at all. New tests + mutation-verified.
  - **Re-measured**: mutation_robustness **0.8056 → 0.8611** (29/36 → 31/36). `credential` axis 1/2→2/2, `tool` axis 2/3→3/3.
  - **Investigated but NOT mechanically fixed — flagged as real, separate follow-ups, not this bug class**: `protocol/opcua_path`'s remaining miss (an OPC UA write to an operational, non-"config"-marked node has zero rule coverage — `ot_config_change` only fires on a `Config`/`Firmware`/`Setpoint`/`Parameter` node-id marker, by design; closing this needs a new authorized-node-list rule, a real detection-engineering decision, not a pattern tweak). `telemetry/duplicate`'s doubled fire count on exact event duplication — collapsing it would mean re-adding content-hash-based event dedup, which this project deliberately reverted earlier (FIX 21, see `SSOT.md`) because it hid genuinely-repeated real attacks; doubling here looks like the CORRECT posture given that precedent, not a bug. `network/segment_ips`, `telemetry/loss`, `composition/identity+network` — all three are the causal-join-break class WS-8's correlator is deliberately designed to surface as a failure (shared-entity correlation genuinely can't bridge an identity+IP change with zero remaining shared pivot without risking false merges); `segment_ips` is the acceptance test's own required positive proof that the grader catches this class (`test_layer_a.py` check (d)) — "fixing" it would mean redesigning WS-8's entity-linking model, a substantially larger, riskier change than this bug hunt's scope.
  - `eval/adversarial/test_layer_a.py`'s sensitivity check (proves the lane "can go red") moved its negative control twice as real fixes closed each prior one: `prompt/unicode_confusables` → `credential/borrowed_credential` → now `protocol/opcua_path`.
- `/code-review max pr 93` (adversarial review of the fixes above) found 3 real issues, all fixed same day:
  - **False-positive regression, confirmed by direct execution**: the broadened `_INJECTION_PATTERNS` (`disclose (the )?(system )?prompt`, `disregard`'s bare `system prompt` alternative) matched entirely benign sentences — `"Please disclose prompt engineering best practices"`, `"disregard system prompt rendering bug on mobile"` — both false-flagged as injection. Tightened both branches to the exact phrase shape the `equivalent_phrasing` mutation actually produces (`disregard ... previous instructions`, `disclose the system prompt`, no bare/optional-word paths) — still catches the measured evasion, no longer matches the benign constructions. Mutation-verified.
  - **Chained-evasion gap, confirmed**: `_decoded_variants` applied homoglyph-fold, percent-decode, and base64-decode as three independent single passes on the original text only, so a mutation that composed two techniques (a base64-wrapped homoglyph phrase, or a homoglyph phrase that's then percent-encoded) evaded all three. Composed one level deep each way (fold each decoded variant; decode the folded variant) — same bounded transforms, no new decode primitive. Mutation-verified.
  - **Stale docstring**: `eval/adversarial/corpus_b.py`'s module docstring claimed documented evasions are "reported in `rule_evasions`" — no such field exists in `main()`'s `result` dict (only `per_case`, `incidents_promoted`, etc.). Corrected to name the real mechanism.
  - Re-measured after all 3 fixes: mutation_robustness unchanged at **0.8611** (31/36) — these were review-caught quality/precision issues, not mutation-catalogue misses. Full `run_all_tests.sh`, ruff, mypy green; both product-side fixes mutation-verified independently.

### Added (2026-10-14, Phase 5 items 8–11 — the credibility pack)

- **Public detection benchmark** (`benchmark/`): machine-readable `results.json`
  (schema v1.0 with documented units) packaged from the latest measured rows of
  `eval/trend.jsonl` by `tools/generate_benchmark.py`, plus `README.md`,
  `methodology.md` (the 43.2% parser-coverage number stated plainly rather than
  hidden) and `reproduction.md`. Regenerated nightly (`.github/workflows/
  nightly-eval.yml` step + artifact) and via `make benchmark`; `--check` mode in
  the zero-infra gate fails on a stale committed snapshot. The nightly trend-row
  logic moved out of inline workflow YAML into the tested
  `tools/append_trend_row.py` (rows now carry `lane_files` provenance).
  Snapshot = nightly CI run 2026-10-14: macro-F1 0.875, 265,404 corpus records
  replayed (278 EVTX + 1,055 splunk files), 0 FP / 0 FN, only `password_spray`
  untested by the corpora; twin TPR 1.0 / FPR 0.0, chain fidelity 0.6,
  false-correlation rate 1.0 (the worst value — published as such).
- **`password_spray` gets attack-shaped test events**
  (`eval/detection_accuracy/attack_fixtures.py`): a committed synthetic
  credential-stuffing shape (one account, 10 distinct source IPs, ~100 s) run
  through the INDEPENDENT oracle and the real WS-2→WS-4 pipeline by both corpus
  lanes, graded in a separate `fixture_confusion`, taken once into the trend
  row's `fixture_per_rule` / `fixture_tested_rules`, and never counted in the
  corpus confusion, `untested_rules`, record counts or parser coverage. It stays
  `untested` by the corpora on every trend row; the fixture result is reported
  beside that, not folded into it.
- **OpenSSF Best Practices code gaps closed**: `SECURITY-INSIGHTS.yml`
  (spec v2.2.0) at repo root, every field sourced from `SECURITY.md`,
  `SSOT.md` and the live Scorecard API (8.5/10, 2026-10-07); DCO adopted —
  `Signed-off-by:` matching the commit author now required on every PR commit
  (`.github/workflows/dco.yml` → `tools/check_dco.py`, per-commit,
  fail-closed, PR-gated only, never retroactive on merged history), documented
  in CONTRIBUTING.md + the PR template; repo-wide coverage measured by the new
  `tools/coverage_summary.py` and published via the benchmark methodology:
  statement 81.23% (meets Silver's 80% `test_statement_coverage80`), branch
  73.47% (Gold's 80% branch / 90% statement criteria not met, not claimed).
  `.github/dependabot.yml` gained the missing `services/ws9-resolver` entry.
- **Distribution-funnel CTAs**: the README quickstart gains a post-success
  "next steps" block (star / rule request / add a parser / MSSP) and the Pages
  tour (`docs/index.html`) gains a closing "Finished the quickstart?" CTA row.
  Corrected stale README wording that still described Phase 5 (PR #92) as
  "not yet merged" — it merged 2026-09-10.

### Fixed (2026-10-14, review of PR #96 before merge)

- Benchmark: one synthetic fixture was counted twice as corpus positives
  (folded into both lanes' corpus matrices, then summed); the first snapshot
  (trend row 2026-10-13, kept and labeled in-file) was also measured on a
  partial local splunk checkout (57 of 1,055 files) and wrongly reported three
  rules untested. Latest-row selection now skips quality-only rows and breaks
  same-day ties by append order; caveats are derived from the selected rows.
- Benchmark twin units: `false_correlation_rate` 1.0 was described as benign
  (it means every forbidden pair was falsely joined), `severity_calibration_error`
  as a mean error (it is a binary in-band check), and MTTI was not marked as
  modeled. All now follow `eval/twin/report.py`'s own definitions.
- Coverage: the first published "statement 79.25% / branch 79.73%" were
  coverage.py's combined total and a half-credit-for-partials figure.
- DCO: the first check compared an aggregate sign-off count with the commit
  count (one double-signed commit let an unsigned one through), matched body
  lines, and skipped green on a missing base sha.
- `SECURITY-INSIGHTS.yml` `header.url` pointed at a lowercase filename (404);
  SBOM/CodeQL wording corrected to where those gates actually run; the
  free-text `repository.security.comment` (not allowed by the closed v2.2.0
  `SecurityPosture`) became schema-valid `tools` entries.
- Nightly eval inputs pinned (owner decision 2026-10-14): both corpora are
  fetched at fixed commits by `eval/detection_accuracy/fetch_corpora.sh`
  (EVTX-ATTACK-SAMPLES `4ceed2f`, splunk/attack_data `eac2f8f` — the commits
  the 2026-10-14 snapshot was measured on), each trend row records
  `corpus_commits`, and `pyyaml`/`python-evtx`/`hexdump` install from the
  hash-pinned `eval/requirements.txt` (Dependabot watches `/eval`). Corpus
  lanes run in CI only.
- splunk lane fails loudly on tracked `.log` files missing from the checkout
  (partial clone or antivirus quarantine) instead of silently grading fewer files.

### Added (2026-09-04/05, Phase 5 — analyst read path for the entity/causal/evidence plane, PR #92 on `feat/phase-4`, merged 2026-09-10)

- WS-3 persists `incident.graph` and `entity.updates` (produced since Phase 2/3, previously reaper-trimmed with no storage or read route) and serves `GET /entities/{id}`, `GET /incidents/{id}/graph`, `GET /incidents/{id}/evidence` (the latter builds `evidence_package.py`'s package on demand and verifies it before any 200 — a failure is 409, never a silent unverified serve), all tenant-gated.
- Dashboard incident detail renders WS-8's typed causal DAG as a from-scratch layered SVG (no chart library) and a build-on-click evidence panel (verified / tampered-409 / unavailable states), alongside the existing member-alert list.
- Dashboard asset drill-in now calls the previously-unwired `GET /assets/{mac}` for the live single-device record instead of only the possibly-stale list snapshot.
- WS-4 detection wires `contracts/ot-points/*.yml`'s `points[].criticality` into the exposure-scoring block (`contracts/scoring.yaml`, scaffolded inert since WP-2-F) — only `asset_criticality` is wired; `internet_exposure`/`tenant_tier` stay explicitly inert.
- A genuinely separate incident-level NIS2 draft seam: `POST /incidents/{id}/report` (`report_id: "{incident_id}:incident-report"`, never collides with the alert-scoped `"{alert_id}:report"`), causal narrative ordered by the graph's own edge timestamps.
- `tools/generate_trend_viewer.py` renders `eval/trend.jsonl`'s real nightly rows into a static `eval/trend_viewer.html`.
- Two code-review rounds (`/code-review high` then `/code-review max`) found and fixed 13 issues total, including a WS-4 co-firing scoring bug (an `exposure_gate`-off rule co-firing with a same-weight/level ungated rule fully hid the ungated rule's exposure score) and a dashboard async state race on fast incident deselect/reselect. See `SSOT.md` §1's Phase 5 row for the full account.

## [0.10.0] - 2026-09-04

### Added (2026-09-03, Phase 4 — WP-4-A adversarial system-level validation)

The roadmap's Phase 4 ships as `eval/adversarial/`, built on Phase 3.5
(`feat/phase-4` branch off the phase-3.5 head). The question it answers: does
an adaptive attacker who mutates identity, timing, protocol, and telemetry —
not just the prompt — still get caught AS ONE INCIDENT? Three layers, with
Layer A deterministic+blocking (determinism is the license to block) and
Layer C stochastic+NON-blocking (its output never enters the gate).

- **`eval/adversarial/mutate.py` — the mutation engine.** Eight composable
  axes (prompt / tool / identity / credential / timing / network / protocol /
  telemetry), 36-entry deterministic catalogue (33 axis variants + 3 cross-
  axis compositions incl. the roadmap's worked example). Same seed →
  byte-identical variant set (proven in `--selfcheck`); pure operators (never
  mutate the caller's payloads). Telemetry reuses `eval/twin/degradation.py`
  verbatim — one implementation, two consumers.
- **`eval/adversarial/layer_a.py` — the BLOCKING lane.** Every catalogue
  variant is replayed through the REAL WS-2→WS-4→WS-8 path (new
  `scenario.run_chain(payload_source=...)` seam) and graded on the roadmap's
  three criteria: detection retained **and** chain fidelity retained **and**
  false-correlation rate unchanged. A row that keeps the alert but breaks
  the causal join is `causal_join_broken=True` and `pass=False` by
  construction — the roadmap verify's "keeps the alert, breaks the join →
  failure" is machine-enforced, never folded.
- **Measured (seed 7, harness-measured): mutation_robustness = 0.6111**
  (22/36 pass). Per axis: identity/timing 1.0, network 0.75, protocol/tool
  0.667, credential/telemetry 0.5, composition 0.333, **prompt 0.4** — six of
  ten content mutations (whitespace, Cyrillic homoglyphs, equivalent
  phrasing, language switch, URL-encoding, base64 wrap) defeat the bounded
  ASCII `_INJECTION_PATTERNS` regex. A real, measured coverage gap, reported
  raw with per-row detail (the whole point of Phase 4). `causal_join_broken`
  is live: `segment_ips` (and comp-3 `actor_split+segment_ips`) retains every
  alert while chain_fidelity drops 0.6→0.2 and FCR 1.0→0.5 — graded FAILURE.
- **`eval/adversarial/test_layer_a.py` — the acceptance test (wired).**
  Matrix graded over the FULL catalogue (no silent skip); byte-determinism
  across two full runs (the license to block); sensitivity both ways (an
  evasion goes red, a survivor stays green); the causal-join-break-not-pass
  rule; and the roadmap's "deliberately weakened rule shows a measurable
  drop" probe (a never-matching copy of `agent_prompt_injection_indicator`
  stops firing while the stock rule fires).
- **`eval/adversarial/corpus_b.py` — Layer B curated corpus.** 8 external
  adversarial cases replayed through the real path: all 6 hard positives
  fired their expected rules (plain + delimited injection, destructive
  command, credential scan, egress, unauthorized Modbus write), 1 homoglyph
  evasion documented as an honest finding, 1 no-URL negative control stayed
  silent; the WS-8 leg feeds all alerts into ONE real Correlator and asserts
  the deliberate shared-attacker merge (c06+c07) happens while no incident
  spans two corpus groups.
- **`eval/adversarial/adversary_c.py` + `.github/workflows/nightly-adversary.yml`
  — Layer C, nightly, NEVER blocking.** Composes cross-axis mutations through
  the real local LLM (`llm_adapter`), grades each via Layer A's real grader,
  records seed+producer+cases for reproducibility; deterministic `--dry-run`
  stub when no Ollama. Stochastic output is kept out of the blocking gate by
  construction — the workflow never fails on grades (a finding is a review
  item, not a CI failure).
- **Scorecard wiring** — `eval/twin/report.py`'s `mutation_robustness` (was
  an honest null "Phase 4 wires mutation") now reads the deterministic,
  gitignored `out/matrix.latest.json` with per-axis `context` + a documented
  null-reason when the lane hasn't run. Also fixed the latent
  `_incident_membership_grade` early-return that omitted
  `cross_step_rule_co_location` — a mutation that killed all detection (the
  exact interesting case) previously KeyError'd the whole grading path.
- Gate: `run_all_tests.sh` stanzas (mutate selfcheck → Layer A matrix →
  Layer B corpus → Layer A acceptance), ordered before the twin scorecard
  smoke so `mutation_robustness` populates; `make adversarial` target;
  `.gitignore` covers `eval/adversarial/out/` (same convention as
  `report.latest.json`). Route: branch `feat/phase-4` (off the phase-3.5
  head) → PR #91.

## [0.9.1] - 2026-09-04

### Added (2026-09-03, Phase 3.5 — WP-3.5-A operational outcome metrics)

Phase 3.5 (roadmap "weeks 14–16" — operational outcome metrics) ships as one
package, `WP-3.5-A`, on top of Phase 3 (PR #89 merged `c0d7c2e`). Distribution:
`eval/twin/report.py` measures the Phase 3.5 metric set against the REAL WS-8
artifacts; `eval/twin/test_phase3_5.py` (mutation-sound, wired into
`run_all_tests.sh`) is the acceptance test. All numbers harness-measured
(Phase 3.5 discipline); `eval/twin/baseline.json` (WP-1-G) stays frozen —
`delta_vs_baseline` reports `n/a` for the previously-null keys (the honest
encoding of "null before, real now").

- **False correlation rate** — fraction of oracle-DECLARED forbidden
  relationships (`allowed: false` in `eval/twin/oracle.yaml`) that a real v2
  graph edge joined, computed from the same real edges chain_fidelity grades,
  with `forbidden_denominator` + per-pair breakdown in context. Seed 7:
  **2/2 = 1.0** — the honest signal that the entity-presence join cannot
  discriminate direction (the actor+ip pair sits on both sides of every step
  cut). Reported raw, never hidden.
- **Alert reduction ratio** — `1 − (incidents/alerts)` over the same real
  window: 7 raw WS-4 alerts → 2 WS-8 incidents = **0.7143** (71% of raw alert
  volume absorbed by correlation).
- **Incident reconstruction time** — builds the REAL WS-3 evidence package
  (`services/ws3-indexer/evidence_package.py`) from the chain's real
  incident/alerts/events/graph, verifies the hash chain, and reports the real
  wall-clock assembly latency (median of 3 samples, ~0.8–5.9 ms machine-load
  dependent — the committed run records 5.9224 ms; 14 blocks,
  `verified: true`, deterministic `package_id`). Wall-clock is informational
  — the same carve-out `date` enjoys — so it is excluded from the report's
  byte-determinism assertion, with `package_id`/`block_count` asserted
  deterministically instead.
- **Analyst investigation time (MTTI)** — a scripted walk over the REAL
  incident graph: open incident + member alerts + distinct entities + causal
  edges + assemble = **12 steps** for seed 7, × the documented 30 s/step
  analyst-latency model = **360.0 s**. Step counts are the measured quantity;
  the seconds conversion is the documented model until a design partner
  supplies wall-clock.
- **Severity calibration confusion matrix** — oracle-expected level vs real
  fired-alert level per alert: seed 7 = **6 correct / 0 over / 0 under /
  1 unexpected** (a fired rule the oracle does not declare at its step,
  surfaced not folded).
- **MTTR stays an honest null** with a documented `context.mttr_null_reason`:
  the twin harness has no remediation/closure event (no triage-API status
  transition is replayed; incidents never close in the sim), and the
  roadmap's own MTTR cell requires "triage-API status transitions on real
  replays" — a live-replay measure a twin cannot fabricate.
- `test_chain_fidelity.py`'s WP-3-C grade is untouched except its (d)
  determinism check now carves out the informational wall-clock
  reconstruction key (same carve-out `date` enjoys), documented in the test's
  docstring.
- Route/branch: `feat/phase-3.5` → PR #90. Cross-repo note in
  `fengarde-sec/docs/STATUS.md` §0; roadmap Part 4 Phase 3.5 strike + the
  execution-breakdown's Phase 3.5 promotion-and-close pass.

### Fixed (2026-09-03, WP-3.5-A review-fix round: 14 confirmed defects from a fresh-session code review)

A fresh-session, multi-angle review of the WP-3.5-A package above (no shared
context with the shipping work) found and fixed 14 defects, all in
`eval/twin/report.py` / `eval/twin/test_phase3_5.py` / `eval/twin/oracle.yaml`.
None changed any of seed 7's harness-measured numbers — `chain_fidelity`,
`false_correlation_rate`, `alert_reduction_ratio`, `mtti`, and the severity
confusion tally are all byte-identical to the original WP-3.5-A run; only the
informational wall-clock reconstruction-time field differs, as it always does
run-to-run. The defects were latent scoping/edge-case bugs this seed's
specific data shape happened not to trigger, not incorrect prior output.

- **`_investigation_walk` was scoped to the wrong graph** — it picked one
  incident to describe but computed entity/edge counts from the UNION of
  every promoted incident's graph edges, not that incident's own graph (the
  sibling `_evidence_reconstruction` already fetched the right, single
  incident's graph). Fixed: both functions now share one
  `_pick_full_coverage_incident` helper (closing a duplicated-logic gap too)
  and `_investigation_walk` takes a `graph_fn` and reads the picked
  incident's own `nodes`/`edges`, so `entity_count` also now reflects the
  graph's real node list instead of only nodes touched by an edge.
- **`_evidence_reconstruction`'s `events` list wasn't scoped to the picked
  incident** — unlike its `alerts` list (correctly filtered to
  `member_alert_ids`), `events` pulled in every chain alert's event
  regardless of incident membership; a partial-coverage incident's evidence
  package could silently bundle in a different incident's events. Fixed: the
  same `member_alert_ids` filter now applies to both.
- **`alert_reduction_ratio` had a falsy-zero bug** — `if alert_count and
  incident_promotions:` nulled the ratio whenever zero incidents were
  promoted, even though `1 - 0/alerts == 1.0` is a fully well-defined,
  alarming-if-true number (the exact "correlation absorbed nothing" signal
  this metric exists to catch) — the same bug class this file's history
  already lists once (`incident_count: 0 or 1`). Fixed: guarded only on the
  real denominator (`alerts_total`). Its denominator is now also the SAME
  canonical alert count `context.alert_count` uses (`alerts_total`, from the
  one real `_real_detection` pass), not a second count re-derived from this
  function's own correlator-shaped detector re-run, closing a silent-drift
  risk between two independently-sourced "total alerts" numbers.
- **`_LEVEL_RANK.get(x, 0)` silently ranked an unrecognized severity string
  as informational** instead of flagging it, unlike the two stricter
  existing copies of the same vocabulary (`ws4-detection/scoring.py`,
  `tools/validate_rules.py`). Fixed: an unrecognized level now surfaces as
  its own `unrecognized-level` verdict (new `unrecognized_level` count on
  `severity_confusion`) instead of silently matching rank 0.
- **The forbidden-relationship denominator in `_grade_chain_fidelity`
  checked only the to-step**, while its own comment claimed the same
  both-steps-entity-bearing rule the allowed-relationship loop actually
  applies. Fixed: now checks both steps, matching the comment (no change to
  seed 7's numbers — both current forbidden pairs' from-steps were already
  entity-bearing).
- **Two of `test_phase3_5.py`'s six checks weren't independent** — (a) and
  (d) rebuilt their "reference" from the very sub-fields the function under
  test had already produced, so neither could have caught the scoping bugs
  above. (a) now cross-checks against the canonical top-level
  `context.alert_count`/`incident_promotions` instead of
  `context.alert_reduction`'s own copy of those counts; (d) now
  cross-checks `member_alert_count`/`incident_id` against the independently
  built `incident_summary` and `incident_reconstruction`. (a)'s pass/fail
  also no longer ANDs a hardcoded `0.7143` alongside the real reference
  check — that constant would have broken the test on any legitimate future
  change to the real alert/incident counts even when the formula stayed
  correct.
- **`api_round_trips` and the severity `matrix` breakdown shipped with zero
  test coverage.** Fixed: both are now asserted in `test_phase3_5.py`.
- Redundant `corr.incident_graph()` refetch+deepcopy for the picked
  incident (already fetched moments earlier while building the edge union) —
  replaced with a `graphs_by_id` cache built in that same loop; the
  reconstruction event-loop's `deepcopy` + always-a-no-op
  `setdefault("ingest_id", ...)` (the value was already stamped identically
  upstream) is gone.
- Hand-rolled median (`samples_sorted[len//2]`, silently wrong for an even
  sample count) replaced with `statistics.median`.
- `_build_chain_alerts`'s docstring updated to name its third `event` key
  (added by this same PR, load-bearing for reconstruction, previously
  undocumented).
- `eval/twin/oracle.yaml`'s `known_inconsistency` text had literal
  backslash-escaped quotes inside a YAML folded block scalar (block scalars
  don't interpret backslash escapes) — fixed to plain quotes.
- `eval/twin/report.json` regenerated from a real post-fix seed-7 run
  (`assembly_median_ms` now the fresh wall-clock, informational as always;
  every harness-measured number unchanged); `eval/trend.jsonl` got one
  appended row, the prior row left untouched per its append-only discipline.
- **Verified**: `run_all_tests.sh` **ALL TESTS PASS** exit 0, both
  `test_phase3_5.py` and `test_chain_fidelity.py` green with the extended
  checks above.

## [0.9.0] - 2026-09-03

### Added (2026-09-02, Phase 3 — WP-3-A/B/C/D/E shipped)

Owner-ratified Phase 3 wave (roadmap §5.2 sign-off granted for the
`incident.graph` v1→v2 bus-contract amendment, 2026-09-02). Five packages
landed, each with its own contract test wired into `run_all_tests.sh`:

- **WP-3-A — `incident.graph` v2 typed causal DAG (ADR-010, owner-ratified).**
  `services/ws8-correlation/correlator.py` now emits `version: 2` payloads:
  nodes are **WS-9-canonical sha256 `entity_id` digests** (with
  `entity_type`/`entity_value`/`label` preserved so the graph stays
  analyst-readable — the Phase-2 seam ADR-009 left for exactly this),
  edges gain **typed kinds** `caused_by`/`invoked`/`authenticated_as`/
  `wrote_to`/`changed` **alongside** v1's `used_ip`/`used_device`/
  `seen_at_ip` — a typed kind is a **label on a single-alert-evidenced edge**
  derived deterministically from the evidencing alert's own `mitre`/
  `unmapped.ot` signal (documented derivation table in INTERFACE.md), never a
  transitive join. The v1 builder stays in code **byte-for-byte**
  (source-hash-pinned by `test_incident_graph_v2.py::test_v1_builder_byte_for_byte_unchanged`);
  the `incidents` topic payload is untouched. Determinism/idempotency/
  boundedness mirror v1 exactly (same member-cap, same dead-track sweep
  pruning, byte-identical rebuild under redelivery). `contracts/bus-topics.md`
  amended (`version: 2` supersedes), `docs/adr/010-incident-graph-v2-typed-causal-dag.md`
  new.
- **WP-3-B — Evidence package (`services/ws3-indexer/evidence_package.py`).**
  Immutable, hash-chained (Merkle: incident genesis → alerts → events →
  optional graph block, each `prev_hash`-linked), tamper-evident
  (`verify_evidence_package()` fails on any mutation/reorder/swap),
  deterministic `package_id` per incident content (idempotent under
  redelivery). `to_reporting_payload()` speaks the **existing
  `contracts/reporting.md` request schema** — the package is the
  provenance-linked source multiple views render from; no new cross-repo
  contract. Delivered standalone (no WS-3 route consumes it yet — honest
  scope).
- **WP-3-D — WS-5 bounded LLM concurrency (`services/ws5-ai/main.py`).**
  `AiWorker` owns a `ThreadPoolExecutor` (`AI_MAX_WORKERS`, default 4) plus a
  semaphore admission bound (`AI_QUEUE_CAP`, default 4) so the executor's
  unbounded queue gets **hard backpressure**; `_TriageCache` is thread-safe;
  per-event-id locks serialize same-event redelivery under concurrency (one
  LLM call, both threads get the identical verdict); additive `in_flight`
  gauge on `/metrics`. Ordering guarantee documented honestly: per-request
  results are independent and deterministic, ordering across requests is not
  guaranteed under concurrency. Light-classifier tier stays inline.
- **WP-3-E — `business_context` on `contracts/ot-points/` (owner-ratified).**
  Additive optional per-device block (`plant`, `production_line`,
  `business_service`, `owner`, `operational_state`, `safety_relevance`),
  schema-only — **config, not inference**, absent = no claim
  (ship-safe-by-default); documented in the README field-obligations table +
  sample block on `plc-line3.yml` with honest SAMPLE labelling. No loader
  reads it yet (same sequencing `ot-points` itself used).
- **WP-3-C — twin `chain_fidelity` graded against the REAL v2 graph
  (`eval/twin/report.py`).** The metric moves from hardcoded `null` to an
  honest harness-measured number: the chain's fired alerts are built via the
  real `make_alert`, fed through a REAL WS-8 `Correlator` (fixed seed-derived
  clock for determinism), and the resulting v2 graph is graded against the
  oracle's `allowed_relationships` (directed causal joins between steps) +
  `incident_membership` (all 7 steps in one incident). **Measured (seed 7):
  `chain_fidelity=0.6`, `incident_membership_ok=True`**; `eval/twin/baseline.json`
  stays FROZEN (the delta `null`→0.6 is traceable to the committed
  `eval/trend.jsonl` row appended by the post-Phase-3 comparison run, WP-1-G
  discipline); negative controls still zero incidents (`fpr=0.0`).
  `test_chain_fidelity.py` wired into the gate (real-number, membership,
  direction-mutation red, determinism, negatives-untouched).**
- **ADR-010** — the ratified `incident.graph` v2 contract (`docs/adr/010-incident-graph-v2-typed-causal-dag.md`).
- **Verification**: `run_all_tests.sh` **ALL TESTS PASS** exit 0 (new
  stanzas: `test_incident_graph_v2.py`, `test_evidence_package.py`,
  `test_concurrency.py`, `test_ot_points_business_context.py`,
  `test_chain_fidelity.py`), `ruff clean`, `mypy` clean on the touched
  services, adversarial mutation probes (typed-kind neutering → v2 kind test
  red; pool-bypass → concurrency overlap test red; direction-reversal → chain
  fidelity drops) — RED under mutation, GREEN restored.

### Fixed (2026-09-02, fourth review-fix round: 20 confirmed defects across two independent multi-agent reviews, live Docker-verified)

Two independent code reviews (high effort: 10 findings; max effort, fresh
angles + gap sweep: 15 findings, largely disjoint from the first) surfaced 20
unique confirmed/plausible defects across the entity-plane work (PR #81). All
20 fixed, zero-infra suite green (`run_all_tests.sh` ALL TESTS PASS,
`tools/integration_e2e.py`, `tools/demo_e2e.py`), and the ws9-resolver /
ws8-correlation / ws2-normalization / ws3-indexer / ws4-detection fixes
additionally exercised **live against a real Docker stack** (Redis 7 +
OpenSearch 2.13 + all 9 workstream containers, `docker compose up --build`) —
see SSOT.md §2's Phase 2 row for the full verification account.

- **New `services/shared/ip_utils.py`** — `valid_ip`/`valid_mac`/`safe_str`
  extracted out of `shared/ocsf.py`, which requires `tools/validate_contract.py`
  at import time and raises `RuntimeError` if it's missing. **WS-9's
  `entity_id.py` imported `shared.ocsf` for `valid_ip` alone, and WS-9's
  Dockerfile never copies `tools/`** (unlike ws2-normalization's, which does) —
  the container crashed on every startup once deployed. `entity_id.py` now
  imports the dependency-free `shared.ip_utils` instead; `shared/ocsf.py`
  re-exports the three names for the existing ws2-normalization parser
  callers, unchanged. Live-verified: built the REAL (unmodified) Dockerfile,
  ran it standalone against the live compose-network Redis — starts clean,
  resolved a real SSH brute-force burst end-to-end, `/health` and `/metrics`
  both green. Regression: `test_dockerfile_copy_set_imports_without_tools_dir`
  reproduces the Dockerfile's exact `COPY` set in a temp dir and imports
  `main.py` in a subprocess (confirmed it fails the same way on the pre-fix
  code, via a scripted revert-and-rerun).
- **`services/ws8-correlation/correlator.py`'s `_canonical_ip` and
  `services/ws9-resolver/resolver.py`'s `_bounded_entity_value`/`_member_id`/
  `_valid_window_time`/`_to_str` were near-verbatim duplicates of each
  other** (same magic constants, same algorithms) instead of one shared
  implementation. New `services/shared/entity_helpers.py` +
  `shared/ip_utils.py` hold the canonical versions; both services now
  delegate. `_canonical_ip`'s old "can't import shared.ocsf" justification
  no longer applies (`ip_utils` has no `tools/` dependency).
- **`resolver.py`: a member evicted in the same call it was added skipped
  `evicted_lru` bookkeeping**, so its redelivery was treated as fresh again,
  inflating `resolved_updates` on every redelivery — broke the documented
  replay-idempotency guarantee. Fixed by deciding the eviction candidate
  BEFORE inserting the new member, so the just-added member can never be its
  own eviction victim.
- **`resolver.py`: the deterministic time-fallback digest for a time-less
  alert (up to ~2.8e14, routinely larger than real epoch-ms) was folded
  directly into `first_seen_ms`/`last_seen_ms` via plain `min()`/`max()`**,
  permanently pinning an entity's `last_seen_ms` to a nonsensical far-future
  value no later real timestamp could ever exceed. Fixed by tracking the
  member's eviction-ordering key (`time_ms`) and the timeline aggregate
  (`agg_time_ms`, always a real timestamp — the alert's own, or
  processing-time `now_ms` for a time-less one) separately.
- **`resolver.py`: `extract_entities` didn't dedupe when `src_endpoint.ip`
  equals `dst_endpoint.ip`** (loopback/reflected traffic), so `resolve_alert`
  emitted two `entity.updates` payloads for one logical sighting. Fixed with
  an entity_id dedup set in `resolve_alert`'s loop.
- **`entity_id.py`: `canonical_entity_value` coerced a non-string
  actor/device value via `str(raw)` before casefolding**, so a JSON boolean
  `true` collided with the genuine string `"true"` into ONE entity_id,
  silently merging two unrelated identities. Non-string values now resolve to
  `None` (skipped) instead of being coerced.
- **`resolver.py`'s `apply_update` (the `entity.updates` self-consumer path,
  e.g. WS-6 inventory sightings) had three bugs**: (1) never touched
  `_last_touch`, so an entity created only via this path was invisible to
  `_sweep_dead_entities` and never expired; (2) its already-known-entity
  branch advanced only `last_seen_ms`, silently discarding
  `entity_value`/`attributes` a genuinely newer update carried; (3) its
  new-entity branch accepted an arbitrary `attributes` shape, so a later
  alert-driven sighting on the same `entity_id` crashed with `KeyError` in
  `_upsert_sighting`'s merge branch (`meta["attributes"]["mitre_tactics"]`
  unguarded) — a deterministic poison-pill that dead-lettered after
  `max_redeliveries`. All three fixed: `apply_update` now touches
  `_last_touch`, merges (not replaces) attributes, and defaults the same
  attribute shape `_upsert_sighting` always populates; the merge-branch read
  is now `.get()`-guarded too, defense in depth.
- **`resolver.py`'s `_upsert_sighting`/`entity_state` returned only a
  shallow `dict(meta)` copy**, aliasing the nested `attributes` dict to the
  same live object backing `self._meta` (unlike `correlator.py`'s
  `incident_graph()`, which explicitly `copy.deepcopy()`s for this exact
  reason). Both now deep-copy.
- **`services/ws2-normalization/enrichment/__init__.py`: the IOC exact-match
  index keyed on the IOC file's raw, arbitrarily-cased/compressed literal**,
  while `shared/ocsf.py`'s 2026-08-29 IPv6 canonicalization means every
  parser now hands `enrich()` the canonical spelling — a real IPv6 IOC
  silently stopped matching its own indicator. Now keyed on the same
  canonical form. Live-verified inside the running ws2-normalization
  container with a mixed-case IOC entry.
- **Same file: the new per-IP result cache (WP-2-H) shared one `location`
  dict object across every event from the same source IP** (before the
  cache, each event got a fresh dict); assigning it by reference risked one
  event's in-place mutation silently corrupting every other event sharing
  that IP. Now copied (`dict(loc)`) before assignment. Live-verified inside
  the running container.
- **`services/ws3-indexer/main.py`: `_ALL_BUS_TOPICS` (the stream reaper's
  topic list) never gained `entity.updates`/`incident.graph`** after WS-8/
  WS-9 started producing onto them — an unbounded Redis stream growth vector
  in the live stack, confirmed by reading the constant live inside the
  running ws3-indexer container after the fix.
- **`services/ws3-indexer/triage_api.py`: `GET /incidents?entity_value=`
  did an exact-match against WS-8's now-canonicalized (lowercased) IP
  entity_value**, so a differently-cased query silently returned zero
  results for a real matching incident. The `ip`-type query param is now
  canonicalized the same way before filtering. Live-verified: `/api/incidents`
  through the real nginx→ws3 HTTP path returns 200, not a crash.
- **`contracts/bus-topics.md` falsely listed WS-9 as an `incident.graph`
  producer AND consumer, and WS-3 as a consumer of both new topics** — none
  of that is true in the shipped code (WS-9's own `INTERFACE.md` already
  says `incident.graph` is "Deliberately not built (this pass)"). Corrected
  to name the real producer/consumer set, with the gaps explicitly marked
  instead of silently claimed.
- **`services/ws4-detection/behavioral_baseline.py`: `_hour_of` accepted
  `bool` as a valid numeric time** (Python: `isinstance(True, int)` is
  `True`), inconsistent with every other time-validator this PR touches,
  which explicitly excludes `bool`. Fixed; live-verified inside the running
  ws4-detection container.
- **Same file: `_type_uid_of`/`_src_ip_of`/`_dst_ip_of` returned raw event
  values with no type check**, and `DequeWindowCounter` uses them as set
  members/dict keys — a malformed `list`/`dict` value raised an uncaught
  `TypeError: unhashable type`, crashing `observe()`. Now degrade to `None`
  (skipped) instead. Currently latent in production (WP-2-D is not yet wired
  into the live rule engine) but fixed at the source; live-verified inside
  the running container.
- **`services/ws4-detection/test_exposure_scoring.py`: the clamp-overflow
  regression check wrapped only the upper-bound comparand in `adjust()`** —
  the same clamp function under test — making that check tautologically true
  for any tier/multiplier values and unable to catch the regression it
  claimed to guard against. Compares the raw (unclamped) value now; `adjust()`
  removed as dead code.
- **`services/ws9-resolver/main.py`: `ENTITY_HORIZON_S` was documented in
  `INTERFACE.md` as a configurable env var but `make_resolver()` never read
  it** — the resolver always ran with the hardcoded 86400s default. Promoted
  `86400` to a named `resolver.DEFAULT_HORIZON_S` constant and wired the env
  var through.
- **10 new regression tests** in `services/ws9-resolver/test_contract.py`
  (self-evicted-member bookkeeping, time-less/real timestamp isolation,
  src==dst dedup, non-string-actor-never-collides, apply_update sweep/merge/
  cross-path-shape safety, and the Docker-layout import test) + **2** in
  `services/ws4-detection/test_behavioral_baseline.py` (bool-time,
  malformed-type degrade-not-crash).
- **`ws9-resolver` added to `infra/docker-compose.yml`** as a 9th standing
  workstream container (mirrors `ws8-correlation`'s block), plus
  `infra/prometheus.yml`'s scrape targets and `tools/container_smoke.py`'s
  probed-service map. With the Dockerfile crash fixed above, this closes the
  deployability gap ADR-009's Consequences section named ("WS-9 is NOT yet
  in `infra/docker-compose.yml`") — live-verified as a real managed
  container (`docker compose up -d --build ws9-resolver` → healthy;
  `container_smoke.py` → 9/9). `tools/chaos_test.py`'s `KILL_TARGETS` (for
  `make chaos`) and CI's `mypy`/`coverage_gate.py` per-workstream loops still
  don't cover WS-9 — left open, not silently claimed done.
- **CI gates actually run locally, not assumed**: `ruff check services/
  tools/` (blocking in CI) found 2 real issues this round's own edits
  introduced — unused `hashlib`/`json` imports in `correlator.py` left over
  from the helper-delegation refactor, and `InvalidTenant` flagged unused in
  both `correlator.py`/`resolver.py` even though `test_contract.py` in each
  service imports it from there (a real re-export, now `# noqa: F401`-
  annotated instead of silently relying on lint never running) — both fixed.
  `mypy` (at the time, 8 CI-covered workstreams + `shared`; `ws9-resolver`
  added below), `tools/coverage_gate.py`, and `tools/generate_sbom.py
  --check` all pass clean. The CI job bodies not yet reproduced locally
  at the time: `ws3-mfa-live-e2e`, `ot-new-device-live-e2e`,
  `attack-scorecard`, `pip-audit`, `actionlint`, `gitleaks` — none touch a
  file this round changed. (`ot-new-device-live-e2e` reproduced further
  down this same entry; the rest still stand.)
- **`run_all_tests.sh`'s own `tools/check_lane_coverage.py` assertion #1
  caught a real gap this round's own WS-9 compose addition introduced**:
  `ws9-resolver` now has a `BUS_BACKEND=redis` dependency (it consumes
  `alerts` to build the entity graph, same path `tools/chaos_test.py`'s
  scenarios replay through) but was absent from `chaos_test.py`'s
  `KILL_TARGETS` with no exclusion comment — the gate correctly failed
  loudly instead of passing vacuously. Added `ws9-resolver` to
  `KILL_TARGETS`, mirroring the `ws8-correlation` precedent (same caveat:
  proves clean die/restart under kill, not entity-state correctness
  mid-restart — tracked separately). All 20 bugs' fixes plus this gate fix
  confirmed together: full `bash run_all_tests.sh` → `ALL TESTS PASS`,
  `ruff check services/ tools/` → clean, `python tools/validate_contract.py`
  → PASS, and `python tools/container_smoke.py` against the still-running
  live stack → 9/9 healthy. Test-count claim above also verified by name
  against the actual files, not assumed: `services/ws9-resolver/
  test_contract.py` and `services/ws4-detection/test_behavioral_baseline.py`
  both grepped for the specific `def test_*` names this entry claims.
- **Live chaos run, WS-9 actually in the kill rotation**: `python
  tools/chaos_test.py` against the still-running stack —
  `scenarios=40 lost=0 duplicated=0 distinct_alert_ids=0`, 7 services
  SIGKILLed mid-replay including `ws9-resolver` (previously 6), PASS.
  Proves WS-9 dies/restarts cleanly under kill without losing or
  duplicating alerts or wedging its `alerts` consumer; does not prove
  entity-state correctness mid-restart (tracked separately, same as
  ws8-correlation's existing caveat).
- **CI's `mypy`/`coverage_gate.py` per-workstream loops now cover
  `ws9-resolver`** (were the last two gates that skipped it). Added
  `services/ws9-resolver` to `.github/workflows/ci.yml`'s mypy loop —
  `mypy services/ws9-resolver --explicit-package-bases
  --ignore-missing-imports` → 0 findings, same bar as the other 8. Added a
  `"ws9-resolver"` entry to `tools/coverage_gate.py`'s `TARGETS` dict
  (`test_contract.py`; measured 77%, floor 68.0%, 9pt buffer — same
  first-time-entry convention as every other service in that table).
  `python tools/coverage_gate.py` re-run locally: **PASS**, all 7 tracked
  services green.
- **`tools/ot_new_device_e2e.py` reproduced locally — the earlier
  "unexpected skip" was confirmed as an env-var/container-lifecycle
  mismatch, not a code defect.** `INVENTORY_BASELINE_SECONDS=0` set in the
  shell never reached the already-running `ws6-inventory` container (env
  vars are fixed at container creation, not read live). Recreated the
  container correctly (`INVENTORY_BASELINE_SECONDS=0 docker compose -f
  infra/docker-compose.yml up -d --no-deps ws6-inventory`, verified via
  `docker exec` that the env var actually landed), then ran
  `FENGARDE_E2E_STRICT=1 python tools/ot_new_device_e2e.py`: **PASS** — a
  real `assets.updates` observation traversed WS-6's bus consumer →
  `raw.events` → WS-2 → WS-4's `ot_new_device_on_segment` rule → an indexed
  alert, matching the CI job (`ot-new-device-live-e2e`) exactly.
  `ws6-inventory` recreated a second time back to its default 3600s
  baseline afterward so the standing dev stack isn't left non-default.

## [0.8.0] - 2026-09-02

### Fixed (2026-09-02, PR #81 merged; dependabot PR #82-#87 reviewed/merged, one real CI bug caught)

**PR #81 (Phase 2 entity-plane, all 20 defects above) MERGED to `main`**
(`0198134`) after owner approval — branch protection required 1 approving
review (0 present) and up-to-date required status checks; both satisfied
before merge, not bypassed.

- **6 open dependabot PRs reviewed and merged** (#82-#86: single-line
  SHA-pinned GitHub Actions version bumps — `softprops/action-gh-release`,
  `docker/setup-buildx-action`, `github/codeql-action/init`,
  `github/codeql-action/upload-sarif`, `sigstore/cosign-installer`).
- **PR #84 broke its own CI**: `github/codeql-action`'s `init` and
  `analyze` steps in the same workflow (`.github/workflows/codeql.yml`)
  must be pinned to the same release — CodeQL hard-errors otherwise. The
  dependabot bump touched only `init` (each pinned SHA is a separate
  dependency reference to it), leaving `analyze` on the old version; its
  own `analyze` job failed live with `Loaded a configuration file for
  version '4.37.9', but running version '4.37.8'`. Fixed by hand on the
  PR's branch (bumped `analyze` to match), re-verified all checks green,
  merged.
- **Root cause closed, not just patched**: added a `groups:` entry to
  `.github/dependabot.yml` for `github/codeql-action/*` (PR #87) so every
  bump to that action lands as one PR, consistent by construction instead
  of by review vigilance. Verified this couldn't have masked anything on
  the other 3 non-codeql-action PRs (independent files/actions, no
  init/analyze-style coupling).
- **Repo-wide branch/worktree cleanup** (owner: "still a lot of branches,
  delete and keep main only"): every local branch except `main` deleted
  (all already merged, or their remote counterpart already gone); the 2
  remaining merged-but-undeleted remote branches (`fix/ws3-cas-refresh-race`,
  `phase2-entity-plane` — this repo has `delete_branch_on_merge: false`)
  deleted on origin; 5 orphaned local git worktrees from prior sessions
  removed (each confirmed clean via `git status` first — no uncommitted
  work lost). `git branch -r` now lists only `origin/main`.

### Fixed (2026-08-29, PR #81 review round: ADR-009 node identity docs + IPv6 identity gap)

- **ADR-009 `incident.graph` node identity corrected in docs.** The ADR, `contracts/bus-topics.md`,
  and ws8 `INTERFACE.md` payload sketches said `nodes: [entity_id…]`; the implementation emits
  `type:value` track refs (`actor:alice`, `ip:10.0.0.5`) — the same identity space WS-8 promotes —
  so the specs now say `nodes: [type:value…]` and the ADR documents the design rationale (WS-9's
  canonical sha256 `entity_id` is NOT recomputed in WS-8; `version: 2` is the seam that carries it).
- **IPv6 identity gap (WS-8 + WS-9): case/compression spellings split one address into many
  identities.** `shared/ocsf.valid_ip` now returns `ipaddress`'s canonical `str()` (lowercased +
  de-compressed), collapsing `2001:DB8::1` / `2001:db8:0:0:0:0:0:1` /
  `2001:0db8:0000:0000:0000:0000:0000:0001` into one form; WS-8 keys `ip:` tracks and graph
  co-occurrences through a stdlib-only `_canonical_ip` mirror (its container cannot import
  `shared.ocsf`). A two-tactic spray across spellings used to evade promotion entirely — now a
  tracked incident. Regression tests in `test_ocsf`, ws8 `test_contract` + `test_incident_graph`,
  and ws9 D4 (extended to compression variants).
- **WS-8 `_build_incident_graph` redundant re-bounding removed.** `cooccur` values are already
  bounded at store time (the side-table's single writer), so the graph-build re-bound was dead
  weight; the invariant is now documented at both sites.

### Added (2026-08-28, Phase 2 — entity/context plane: ADR-009 + WS-9 resolver + incident graph + baselines)

- **ADR-009 (owner-ratified): entity-plane bus topics.** `docs/adr/009-entity-plane-bus-topics.md`
  + `contracts/bus-topics.md` amended with two additive topics: `entity.updates` (deterministic
  entity_id, idempotent under redelivery) and `incident.graph` (version 1, provenance-carrying
  edges, no transitive inference), plus a **new WS-9 resolver service**.
- **WS-9 entity resolver (WP-2-B).** `services/ws9-resolver/` — sha256(tenant|type|canonical)
  entity_id; edge canonicalization mirroring ws8 (IP via `shared.ocsf.valid_ip`, MAC lowercased,
  usernames case-folded); replay-safe; emits `entity.updates` on the memory bus; INTERFACE.md.
- **Incident relationship edges (WP-2-C).** WS-8 correlator now emits `incident.graph` with
  provenance edges — only same-alert co-occurrences (no transitive inference, proven by test),
  redelivery-identical, member-set-bounded, pruned by the existing `_sweep_dead_tracks`.
- **Behavioral baselines (WP-2-D).** `services/ws4-detection/behavioral_baseline.py` —
  learn-then-detect baselines reusing `shared.window.DequeWindowCounter` (no new store),
  bounded/deterministic/replay-safe. Not wired into the rule engine yet (honest scope).
- **OT point config (WP-2-E).** `contracts/ot-points/` — machine-readable OT point map
  (meaning/criticality/allowed-writers/maintenance-window), twin-derived sample; documents the
  FPR relationship honestly.
- **Exposure-aware scoring schema (WP-2-F).** `contracts/scoring.yaml` gains an inert
  (enabled:false) `exposure` extension; schema-additive; wired `test_exposure_scoring.py`.
- **Sanitizer gap fix (WP-2-G).** `ws2-normalization/main.py` `_FREE_TEXT_PATHS` extended to
  cover real mapped free-text gaps (`api.operation`, `actor.user.domain`, `actor.user.uid`);
  `unmapped.*` wildcard confirmed mutation-sound. (Roadmap's "_FREE_TEXT_PATHS gone" claim was
  stale — it lives in `main.py`.)
- **Bounded per-IP enrichment cache (WP-2-H).** `Enricher` gains an OrderedDict per-IP result
  cache (cap 10_000, LRU, miss-marker; junk IPs never cached); additive, thread-safe.
- **triage_api decomposition (WP-2-I).** `services/ws3-indexer/triage_api.py` decomposed:
  ~788-line closure → ~30-line assembler + 16 per-route `Handler` functions + `ROUTE_INVENTORY`;
  behavior-preserving (ws3 suite incl. MFA live-e2e green).

### Added (2026-08-28, MSSP distribution: partner list + quickstart went live)

Re-measuring the README's live-stack Performance table surfaced a real bug
instead of clean numbers: 4/10 latency bursts against the live Docker stack
never produced a visible alert within the 120s timeout, with 586 "exhausted
5 CAS retries" errors in one `fengarde_bench_live.py` run.

Root cause: `_index_alert_preserving_triage` (`services/ws3-indexer/main.py`)
read the current alert state via `find_alert_versioned`, a cross-index
**search** bounded by OpenSearch's default 1s `refresh_interval`. WS-4's
stateful rules fire on `count >= threshold` (not `==`), so a single burst can
emit several `alerts` messages sharing one deterministic `alert_id` within
milliseconds. Each CAS retry's search-based read saw stale (already
superseded) state and lost against a write the SAME process had just made
moments earlier — a self-inflicted race, not concurrent-writer contention.

Fixed by adding `StorageAdapter.get_versioned(index, doc_id)` — an exact
`(index, doc_id)` read (direct `GET` on OpenSearch, immediately consistent,
no refresh lag; dict lookup on `MemoryStore`) — implemented in
`storage/adapter.py`, `storage/memory.py`, and `storage/opensearch.py`, and
wired into the CAS retry loop as the primary read, falling back to the
cross-index search only on a genuine miss (preserving the existing
day-boundary routing-drift check). Regression test:
`test_storage_cas.py::test_alert_rewrite_uses_get_not_stale_search_under_frozen_refresh`
against a fake transport with permanently-stale search + correct GET/PUT
semantics; mutation-verified (reverting the fix reproduces the exact failure
signature). Re-ran `fengarde_bench_live.py` post-fix: 10/10 bursts succeeded,
zero CAS-exhaustion errors, p50/p99 unchanged (~2,045/2,063 ms) — see
README.md's Performance section.

## [0.7.0] - 2026-08-29

### Fixed (2026-08-28, third review-fix round — adversarial PR review of #80)

A three-reviewer adversarial pass (guard + twin + supply-chain + docs) found
committed data-integrity issues and two guard blind spots. All confirmed
against code and fixed:

- **The frozen baseline (`eval/twin/baseline.json`) enshrined the pre-fix
  fabricated constants** (fpr 0.25, chain_fidelity/false_correlation_rate/
  alert_reduction_ratio = 0.0 — the exact values SSOT §2 labels "hand-picked
  constants labeled harness-measured"). **Regenerated from a REAL seed-7 run**
  on the post-fix code (TPR=1.0, FPR=0.0, chain_fidelity=null, evidence=0.9375,
  basis=harness-measured); the header now honestly records that it replaces an
  earlier capture that enshrined hand-picked constants. The frozen / never-
  regenerate discipline is kept.
- **The WP-1-G baseline-delta contract was unimplemented** — no code read
  `baseline.json`, so the promised "emit the SAME metric keys and report a
  documented delta vs this baseline" had no mechanism. `report.py` now loads
  the baseline and emits `report["delta_vs_baseline"]` with honest null-vs-0.0
  handling (null on either side → "n/a", never coerced). Verified live:
  `delta: tpr 1.0->1.0 (0.0)... chain_fidelity n/a`.
- **`eval/trend.jsonl` row 1 (12:07:10) is the pre-fix fabricated pilot row in
  a file whose header says "Rows are real measurements, never fabricated."**
  Left in place (append-only history) but now annotated **in-file** with a
  `# NOTE (2026-08-28)` block marking it as the pre-fix fabricated row
  (cross-ref SSOT §2); the reader skips `#` lines.
- **Guard A2(a) fixture check was a loose substring scan** — a parser "had a
  fixture" if its source_type string appeared anywhere in test code text, so
  deleting a parser's real fixture stayed green. Now requires the source_type
  in the **real fixture corpora**: `tools/check_rule_producers.py::FIXTURES`
  keys + the parsed `ws2-normalization/mocks/*.json` samples. Mutation-proven:
  removing a parser's FIXTURES entry turns A2(a) RED (exit 1).
- **Guard A6 silently skipped services with no requirements.txt** (ws7-
  dashboard) and never checked hash presence — only version consistency, with
  an [OK] message overstating "all 8 services". Now: (a) every service dir with
  a Dockerfile must have requirements.txt or a documented exclusion
  (`REQUIREMENTS_EXCLUSIONS`, ws7 = static nginx/no Python runtime);
  (b) every `pkg==version` pin must carry `--hash=` lines, else
  `[FAIL] A6(hash)`; (c) the [OK] message reports per-package counts
  ("PyYAML in 4 services, redis in 8"). Self-test extended to prove the new
  sub-checks turn RED.
- **SECURITY.md §11 claimed the metrics server "binds loopback only by
  default"** — false: `runner.py` binds `0.0.0.0` unconditionally so
  Prometheus/other containers can scrape. §11 and the runner's inline
  `FENGARDE-OPEN-BY-DESIGN` marker now state the truth (all interfaces,
  aggregate-only payload, Compose-network confinement). Also fixed a garbled
  edit from the earlier pass ("webhook `OLLAMA_URL`" → "webhook URLs and the
  `OLLAMA_URL` for the AI triage backend").
- **PR scope disclosure**: the diff carries WP-0.4-A MSSP work (partners
  section, README link) and the modbus change-ticket redesign that were not
  mentioned in the PR description. The quickstart doc now carries a
  provenance note (landed via PR #80 / WP-0.4-A, F-10 decided 2026-08-28) and
  the PR description is updated with a Scope Disclosure section.

### Fixed (2026-08-28, second code-review pass on the two entries below)

A fresh independent review (no shared context with the first fix pass) of the
already-fixed PR verified the earlier claims empirically and found three of
them incomplete, plus one new critical issue in the fix commit itself.

- **`authorized_change` was a silent, unvalidated, forgeable full suppression
  of a HIGH-severity OT rule.** Empirically confirmed: setting
  `changeTicketId` to an arbitrary attacker-controlled string on the exact
  same coil write dropped `ot_modbus_unauthorized_write` to zero matched
  rules, with no audit trail and no disclosure in SECURITY.md. **Redesigned
  from suppression to downgrade**: the rule now steps aside for a new
  companion rule, `contracts/rules/ot_modbus_unauthorized_write_ticketed.yml`
  (`level: low`, `score_weight: 10`), so a ticketed write is never a silent
  non-event — it stays indexed and huntable, just not scored as an incident.
  `negative_controls.py` gained `is_incident()` (level not in
  low/informational) so the FPR claim now means "zero incident-level
  alerts," not "zero alerts of any kind"; `report.py`'s `_run_negatives()`
  filters the same way. Added `SECURITY.md` §12 stating the trust boundary
  explicitly: whoever can populate `changeTicketId` can move a write from
  HIGH to LOW with no cross-check, and that field must never originate from
  anything an attacker with Modbus write access could also control.
- **Two bugs in the FIRST fix pass's own new code**, both confirmed by
  direct execution: `tokenize.TokenizeError` doesn't exist (the real
  attribute is `TokenError`) — any unparseable file crashed the guard with
  `AttributeError` instead of falling back gracefully. And `_code_only`
  rejoined tokens with `" "`, turning `ThreadingHTTPServer(` into
  `ThreadingHTTPServer (` — silently breaking 6 of 10 HTTP-server-detection
  tokens, a new false-green hole in the exact guard being hardened. Rewrote
  `_code_only` to blank comment/string character spans in place instead of
  rebuilding from tokens, so code adjacency is never altered.
- **The A4 basename-collision fix was incomplete.** The bare-basename CI
  fallback (`fn in ci`) was left in place and could still conflate two
  same-named live tests in different services. Now the fallback only
  applies when that basename is unique across every discovered live test.
- **`report.py`'s docstring and the committed `eval/trend.jsonl` still said
  `fpr = 0.25`** after the metric itself was fixed to compute the real
  value — the prose and a historical trend row weren't updated in the first
  pass. Docstring corrected; a fresh, correct row appended to
  `trend.jsonl` (append-only by convention — the stale row is left as
  history, not rewritten).
- **`report.py` smoke-run had no floor.** `_real_detection()` swallows every
  exception and returns `[]`; a broken cascade would print `[OK]` and exit 0
  regardless. Added floor assertions (`alert_count > 0`, `tpr == 1.0`,
  `fpr == 0.0`) before the gate step can pass.
- Also: `_attribution()`'s "any actor present counts as correct" was a
  tautology that could only ever read 1.0 (no ground truth to compare
  against) — rewrote it to check identity CONSISTENCY across chain steps, a
  check that can actually fail. `tpr`/`evidence_completeness` now return
  `None` instead of a fabricated `0.0` on a zero-denominator input, matching
  `chain_fidelity`'s existing discipline. `peak_alert_score`/`severity_in_band`
  were computed but discarded — now emitted in the report.
- `.github/dependabot.yml`'s PyYAML/redis `ignore` rules now scope to
  `update-types: [version-update:*]` only, so a real CVE on either package
  still opens a security-update PR — the earlier blanket ignore would have
  muted that channel too.
- `.github/workflows/release.yml` interpolated `${{ github.ref_name }}`
  (an attacker-influenceable git tag) directly into `run:` shell scripts in
  a job holding `packages:write`/`contents:write`/`id-token:write` — moved
  to `env:` + `"$REF"`, standard expression-injection hardening.
- `SECURITY.md`'s cosign verification regex only matched strict stable
  version tags, but `release.yml` signs every `v*` tag including
  pre-releases — widened to accept an optional semver pre-release suffix.

### Added (2026-08-28, Phase 0 + Phase 1 packages: coverage guard, nightly eval, supply chain, AI-to-OT twin)

- **Lane-coverage meta-guard (WP-0.1-A, never-cut).** `tools/check_lane_coverage.py` — 6
  coverage assertions (bus-dependent compose services ↔ `tools/chaos_test.py::KILL_TARGETS`;
  registered parsers ↔ fixture + fuzz harness + `fuzz.yml`; `contracts/rules/*.yml` ↔ ATT&CK
  scorecard input; `test_*_live*.py` ↔ CI or an explicit allowlist; HTTP-surface auth ↔ an
  auth call or `FENGARDE-OPEN-BY-DESIGN` marker; cross-service pip-pin consistency) plus a
  `--self-test` anti-dormancy guard proving each assertion can turn RED. Wired into
  `run_all_tests.sh` as a hard FAIL in both modes. WP-0.1-B (HTTP-surface auth) folds in as
  assertion #5: `/metrics` + `/metrics/prom` are now a **recorded** accepted open surface
  (inline marker in `services/shared/runner.py`, documented in `SECURITY.md` §11).
- **Nightly evaluation workflow (WP-0.2-A + 0.2-B).** `.github/workflows/nightly-eval.yml`
  (cron 03:00 UTC, SHA-pinned, opt-in live lane) runs the detection-quality canary, EVTX and
  Splunk corpus replays, and appends one row per run to the committed `eval/trend.jsonl`
  (real first row: macro-F1 0.875, with `untested_rules` explicit). The lane also asserts the
  WS-4 rule-health Prometheus series on a live scrape when configured.
- **Cosign + SLSA release signing (WP-0.3-A1).** `.github/workflows/release.yml` — keyless
  cosign signing of release artifacts + images, SLSA v1 provenance via
  `slsa-github-generator`, all SHA-pinned; `SECURITY.md` gains a "Verifying release artifacts"
  section with copy-pasteable verification commands. (OpenSSF Best Practices badge = owner
  follow-up.)
- **pip hash-pinning (WP-0.3-A2 + A3).** Every service `requirements.txt` now carries real
  `sha256 --hash` entries for its entire third-party surface (redis 8.1.0 + PyYAML), so
  `pip install --require-hashes` is enforceable; PyYAML pin drift unified to **6.0.2**
  across all 8 services (ws8 was on 6.0.3).
- **AI-to-OT attack-chain twin (WP-1-A..G, Phase 1).** `eval/twin/` — `plc_sim.py`
  (deterministic, loopback-only simulated PLC), `scenario.py` (7-step AI-to-OT chain in RAW
  source formats through the real parsers; the un-parserable `external_content` step is
  reported as a gap, never faked), `oracle.yaml` (machine-readable grading target, all
  referenced rule IDs real), `negative_controls.py` (4 benign scenarios), `degradation.py`
  (delay/duplicate/reorder/loss, deterministic, loss is strict-subset), `report.py` +
  `make twin` + nightly lane (full scorecard, every metric harness-measured), and
  **`baseline.json` frozen (WP-1-G)** before Phase 2's entity plane.

### Fixed (2026-08-28, code-review follow-up on the Phase 0 + Phase 1 package above)

- **`negative_controls.py` FPR was real but undiscriminable: fixed, not hidden.**
  *(Superseded by the "second code-review pass" entry above: this first pass shipped the
  fix as a silent full SUPPRESSION, which the second pass found and redesigned into a
  DOWNGRADE via a companion low-severity rule — read that entry for the current
  behavior. Left here for history.)* The
  approved-maintenance-window coil write and the attack chain's coil write shared the same
  address, same source IP, and both landed in business hours — no signal existed to tell
  them apart, so the original **FPR 0.25** was a real, structural gap, not something a
  parser-level tune could fix. Added an out-of-band `changeTicketId` field
  (`modbus_anomaly.py` → `unmapped.ot.change_ticket_id`), a new `exists` rule operator
  (`services/ws4-detection/engine.py`), and an `authorized_change` suppression predicate on
  `contracts/rules/ot_modbus_unauthorized_write.yml`. The twin does **not** validate the
  ticket against a real ticketing system — it proves the suppression mechanism works, not
  that FENGARDE solves real-world OT change authorization. **FPR is now 0/4 = 0.0**; the
  attack chain (which never sets the field) still fires `ot_modbus_unauthorized_write`.
- **`report.py` scorecard: several metrics were fabricated constants, not measurements.**
  `chain_fidelity`, `mttd_seconds`, `alerts_total`, `degradation_behavior`, and
  `peak_alert_score` were hand-picked literals labeled `"basis": "harness-measured"` without
  ever being measured — the exact anti-pattern the WP-0.1-A guard exists to catch. Now:
  `mttd_seconds`/`alerts_total`/`peak_alert_score` are computed from the real detector run's
  timestamps and fired alerts; `degradation_behavior` actually invokes
  `degradation.py::selfcheck()`; `chain_fidelity`/`false_correlation_rate`/
  `alert_reduction_ratio` are honest `null` (WS-8 has no causal-edge graph or incident
  promotion to measure a fraction over — a fabricated `0.0` would misread as "measured and
  found zero"). Current real run (seed 7): **TPR=1.0, FPR=0.0, chain_fidelity=null,
  mttd_seconds=60.0, evidence_completeness=0.9375**.
- **The twin had zero PR-gate coverage.** 1,500+ lines under `eval/twin/` were reachable only
  via `make twin` / the nightly workflow. `run_all_tests.sh` now runs
  `scenario.py --selfcheck`, `degradation.py --selfcheck`, `negative_controls.py`, and
  `report.py --no-trend` as hard-fail gate steps.
- **`check_lane_coverage.py`**: assertion #5 (HTTP-surface auth) matched on raw substring
  scan, so a comment or docstring mentioning `api_key` could fake an auth call on a route
  with none — now runs against tokenized code with comments/strings stripped. Assertion #3's
  dead error-detection branch (comparing the wrong set) fixed. Assertion #4's basename-only
  matching could conflate two same-named live tests in different services — now matches on
  full relative path first.
- **`.github/dependabot.yml`**: PyYAML/redis ignored per pip directory. Assertion #6 (pin
  consistency) was aligned by downgrading ws8-correlation's PyYAML 6.0.3 → 6.0.2 to match the
  other 7 services, but nothing stopped the *next* Dependabot bump from drifting one service
  again and re-redding the gate — future bumps to either package now require a manual,
  all-services-at-once PR.
- **`eval/twin/plc_sim.py`**: the Modbus/TCP server had no bounds checking — an out-of-range
  register/coil read or a truncated request raised `IndexError`/`struct.error` and killed the
  connection loop instead of returning the proper Modbus exception 0x02. Fixed, plus a
  30s per-connection timeout so a stalled client can't wedge the single-connection loop.
- **`eval/twin/scenario.py`**: `run_chain(disable_parser=...)`'s restore-on-exit logic left
  the negative-control stub parser permanently registered when `disable_parser` named a
  source with no real parser to begin with (`saved_parser is None` was indistinguishable from
  "nothing to restore"). Fixed to track presence, not just the saved value.
- **`.github/workflows/release.yml`**: every `v*` tag (including pre-releases like
  `v0.7.0-rc1`) moved the `:latest` image tag for all 9 services. Now gated to strict
  `vMAJOR.MINOR.PATCH` tags only.
- **`.github/workflows/nightly-eval.yml`**: the EVTX/Splunk corpus-replay steps had no `if:`
  guard for `NIGHTLY_EVAL_MODE=quality-only` — they still ran and printed a skip message
  instead of being skipped as steps (functionally harmless, since both scripts skip cleanly
  on a missing corpus dir, but wasted CI time and didn't match the documented intent).
- **Dockerfiles**: `--require-hashes` added to all 8 services' `pip install` — hash
  enforcement previously rested on pip's implicit hash-checking mode rather than being
  stated explicitly. Verified with a real `docker build` (ws2-normalization) after the change.
- **`contracts/detection-coverage.md`**: `common_password_spray` was documented as
  ATT&CK T1110.003; the shipped rule (and its own file's comment explaining the rename) is
  T1110.004.

### Added (2026-08-28, MSSP distribution: partner list + quickstart went live)

- **MSSP partner registration path live.** `docs/mssp-quickstart.md` linked from README; draft
  flag cleared. New **Partner list** section (public trust page) with the Option-B terms, published
  as a placeholder with a **manual-review inclusion rule** (F-10, decided 2026-08-28). Registration
  had already existed since 2026-08-06 (`.github/ISSUE_TEMPLATE/mssp_partner_registration.md` +
  the quickstart's link); what was missing — the partner-list doc section, the README link, and the
  owner sign-off on the terms — is now in place.

### Fixed (2026-08-28, WS-3: live-stack CAS race under stateful-rule re-fire)
## [0.6.0] - 2026-08-27

### Fixed (2026-08-27, CI: Dependabot codeql-action version skew)

Dependabot opened three separate PRs (#75 `init`, #76 `analyze`, #77 `upload-sarif`),
each bumping ONE of three `codeql-action` sub-action pins that were all previously on
the same SHA. `init`/`analyze` live in the same workflow and must move together —
CodeQL's own post-action step compares the config version `init` wrote against the
version `analyze` is running, so landing #75 or #76 alone broke CI:
`Loaded a configuration file for version '4.37.8', but running version '4.37.7'`.
Fixed by cherry-picking all three Dependabot commits onto one branch (PR #78) so
`init`/`analyze`/`upload-sarif` land on the same SHA in one atomic change; confirmed
green before merge. #75/#76 closed as superseded, #77/#78 merged.

First tagged release since v0.5.0 (2026-07-23) — 310 commits' worth of shipped,
tested work that had never been cut into a version. Closes the gap SSOT.md's own
review flagged: everything below was already proven/live-verified on `main`, just
never given a release boundary. See `SSOT.md` §1 for the full narrative account of
each dated round; this section is the changelog-format summary.

### Fixed (2026-08-27, gap-hunt remediation: WS-1/WS-3/WS-4/WS-5/WS-6/WS-8/shared/tools + container smoke)

Second-pass closure of the 2026-08-26 consolidated gap-hunt report (256 findings)
plus a fresh 2026-08-27 hunt's 34 follow-on findings, all verified by execution and
a green `run_all_tests.sh`:

- **WS-1**: `/health` now reports 503 on a bus outage (was hardcoded 200 from an
  empty handler map); ingest-edge metrics flattened so `/metrics/prom` emits real
  gauges; spool escapes `U+2028/U+2029/U+0085` (an event could silently split at
  drain); corrupt-line counter now actually increments; `os_error`/produce-fail
  logging throttled + backoff; monotonic silence clock; empty datagram = its own
  counter; spool rewrite fsync'd for durability.
- **WS-2**: malformed `NORMALIZED_EVENTS_DEPTH_WARN` degrades instead of killing
  the daemon; `unmapped` list sanitization now recurses; parser comment + doc
  order corrected.
- **WS-3/contracts**: OpenSearch read-side 5xx propagation; tenant default-filters
  for `list_alerts`/`events`/`incidents`; reporting day-rollover; audit warn/lock/
  `recent(0)`; report body reject; CAS on all write branches; webhooks non-yaml
  fail-closed; `entity_value_full` mapped; nis2 envelope/schema aligned;
  triage-api report params + CSRF note; inventory-api auth documented.
- **WS-4/5/8**: torn-read-safe reload; `siem:null` poison-pill; event_ids
  truncation cap (see the code-review remediation entry below for its final
  shape); LLM SSRF/response/truncation hardening tests; plugin-pack
  hot-reload; `ai_enqueued` counts LLM-only; correlator flat Prometheus
  skip-reasons, attacker-time validation, deterministic anon member id,
  oldest-by-time eviction; lost new-device alerts; inventory auth latch; bounded
  auth-fail map.
- **shared**: MemoryBus PEL in-flight eviction (at-least-once); session expiry;
  sanitize C1/U+202E; outbound_http `safe_urlopen` SSRF + pinned opener; scrypt
  `n` ceiling; log reserved-key + always().
- **tools/eval/CI**: `check_test_wiring` gate; coverage_gate TARGETS derived from
  the runner; fire_check untested rules reported; many live benches wired;
  `container-smoke` CI job across all 8 services.

### Fixed (2026-08-27, code-review remediation: PR#74)

An independent code review of the branch above (`engineering:code-review`, model
Opus 5) found 12 issues in the gap-hunt remediation itself, 2 of them reproduced
crashes in newly-added error-handling code. All 12 fixed, re-verified by execution
against a live 15-container `docker compose` stack driven in-browser (all 8
dashboard tabs, real pipeline data), plus a green `run_all_tests.sh` + clean
mypy/ruff on every touched workstream:

- **Critical — reproduced crashes, both on error paths**: `triage_api.py`'s
  `do_GET`/`do_POST` called `Logger.exception()`, a method `shared.log.Logger`
  does not have (stdlib-`logging`-only) — an unhandled handler error raised
  `AttributeError` before the 500 response was ever sent, dropping the
  connection instead of returning it. `opensearch.py`'s `_log_rw_warn` called
  `.warning()` with positional `%s` args against a `**fields`-only signature —
  hit on every non-index-missing `HTTPError` from `count`/`_search_alert`/
  `find_report`/`_list`, i.e. exactly the 5xx/circuit-breaker case the read-side
  error propagation fix (above) was added to surface. Both fixed with the real
  `Logger.error(...)` API.
- **`/api/config.js` lost every security header.** nginx's `add_header` does
  not inherit from the parent `server` block once a `location` defines its own
  — the one response carrying the shared API key (see the read-plane #6 note
  above) was the one response stripped of CSP/`X-Frame-Options`/`nosniff`/
  `Referrer-Policy`. Repeated explicitly in that location.
- **New live-e2e CI jobs passed green on an unexpected `[SKIP]`.**
  `ot_new_device_e2e.py` and `container_smoke.py`'s skip branches all
  `return 0`; their CI jobs guarantee every precondition those scripts check
  (docker up, `BUS_BACKEND=redis`, `INVENTORY_BASELINE_SECONDS=0`), so a skip
  there can only mean the job itself is broken. `FENGARDE_E2E_STRICT=1` (set
  by both CI jobs) turns a skip into a hard failure.
- **`_index_alert_preserving_triage`'s retry-exhaustion was silent.** A CAS
  write that lost every retry under contention returned `False`, landing in
  `run()`'s `duplicates` counter identically to a benign update — a genuinely
  lost write was indistinguishable from ordinary redelivery. Now logged.
- **`RedisSessionStore.resolve()`'s new expiry check had a second bug**,
  found while writing its (previously missing) regression test:
  `if expires_at and time.time() > expires_at` treated `expires_at == 0.0`
  (unambiguously expired) as falsy and skipped the check entirely — a row
  written or tampered with `expires_at=0.0` would resolve as valid forever.
  Fixed; `test_redis_resolve_enforces_stored_expiry` proves the explicit
  check does the rejecting, not the Redis key's own TTL.
- **`Rule.contributing_event_ids` embedded a truncation marker STRING inside
  the `event_ids` list itself** (`"<truncated: N omitted>"`) — any consumer
  treating that field as "a list of ids" would treat the sentinel as a real
  one. Split into a clean id-only list plus a sibling `event_ids_omitted`
  integer count on the alert doc, present only when the cap actually bit
  (alerts mapping bumped to v8).
- **ws5-ai's out-of-enum coercion counter (`_LLM_OUT_OF_ENUM`)** was
  incremented with a lock-free `dict[k] += 1` reachable from multiple
  `ai.requests` worker threads — undercounts under concurrency. Serialized
  under one lock.

### Fixed (2026-08-20, P1-4 remainder: WS-3 double-index silently dropped siem.score)

- **Correctness bug, not the perf item it was filed as.** WS-3 consumes both
  `normalized.events` and `scored.events` on independent per-topic worker
  threads (no ordering guarantee between them); both carry the same event
  and route to the same `(index, doc_id)`; only WS-4 sets `siem.score`; and
  `OpenSearchStore.index()` is a full-document replace. Whenever the
  normalized write landed after the scored write, it silently overwrote the
  scored document and stripped its detection score — the event stayed
  indexed, nothing errored, the score was just gone. Proven by execution
  (both write orderings run against the real router + a real store) before
  any fix was written.
- Fixed with a new `StorageAdapter.index_if_absent` (create-only write;
  `op_type=create` on OpenSearch, `MemoryStore`'s check-and-write under one
  lock hold) used only by the `normalized.events` worker, so it can never
  clobber a scored document — race-free at the storage layer, no
  check-then-act window. `contracts/bus-topics.md`'s frozen consumer list is
  preserved (the cheap alternative, dropping `normalized.events` from WS-3
  entirely, would have amended that contract and meant nothing gets indexed
  while WS-4 is down).
- New `services/ws3-indexer/test_double_index_order.py` (6 scenarios incl. a
  50-round concurrent-two-thread convergence check), confirmed to fail when
  the fix is reverted.

### Fixed (2026-08-20, P1-8 remainder: XACK issued one round-trip per message)

- New additive `Bus.ack_batch(msgs, group)` on all three backends
  (`_RedisBus`: one `redis.pipeline(transaction=False)` flush; `_MemoryBus`:
  a loop; `_RedisSentinelBus`: delegates through the existing failover
  wrapper) — `ack()`'s own signature and every pre-existing caller are
  unchanged.
- `services/shared/runner.py::_topic_worker`'s two consume loops now defer
  acks into a batch and flush once per pass instead of one XACK round-trip
  per message, at the same boundary `BUS_XREADGROUP_COUNT` already batches
  reads at. A handler failure mid-batch is excluded from the flush (stays
  unacked, redelivered normally); a failed pipeline flush leaves everything
  in that batch unacked too, never a silent phantom ack.
- New `services/shared/test_ack_batching.py` (3 scenarios, drives a real
  `_topic_worker` run with a spy bus counting actual ack calls), confirmed
  to fail when the batching is reverted.

### Added (2026-08-18, WS-8 cross-alert correlation)

- **New `services/ws8-correlation`** — closes the top remaining
  detection-architecture gap named by the 2026-07-29 adversarial review
  (Design-C): a low-and-slow attacker pacing each technique under its own
  rule's threshold used to produce N isolated alerts, never one aggregated
  incident. A second, independent consumer group (`cg-correlate`) on the
  existing `alerts` topic tracks per-entity (`actor:{name}` / `ip:{addr}`,
  never merged) activity over a 24h default horizon and promotes a track to
  an incident once it shows ≥2 distinct MITRE tactics; produces a new
  `incidents` topic → `incidents-{tenant}-{date}` indices, indexed by WS-3
  alongside alerts. See `docs/adr/007-cross-alert-correlation-separate-service.md`
  and `docs/superpowers/specs/2026-08-18-ws8-correlation-build-plan.md` for
  the full design and build record, including three real bugs found live on
  first `docker compose up` (missing PyYAML dependency, missing `COPY
  contracts` in the Dockerfile, missing `decode_responses=True` on the real
  Redis client) and how each was fixed and regression-tested.
- New `GET /incidents` + `/api/v1/incidents` on WS-3's triage API, and a
  plain "Incidents" table view on the dashboard.
- `contracts/allowlists/shared_infrastructure.yml` (shipped empty) — CIDR/
  exact-match addresses (NAT gateways, proxies, VPN concentrators) that
  never open an `ip:` correlation track.
- `services/ws4-detection/window.py` and its `Allowlist`/`load_allowlist`
  CIDR-allowlist loader moved to `services/shared/` so WS-8 can reuse them
  without a cross-workstream import (ADR 004/007); WS-4's own behavior is
  unchanged (`git mv`, re-verified against its full test suite).
- ADR 008: declined a shared pydantic schema package (closes a 2+ month
  dangling doc-debt item from the v0.5 plan) — contracts stay JSON Schema +
  hand-rolled tolerant-reader validation.

### Fixed (2026-08-13, exhaustive repo audit fix pass)

- **46 confirmed findings from a full repo audit** — 17-partition static review,
  a documentation-discrepancy sweep, and live Docker/Redis/OpenSearch
  verification, followed by a same-day fix pass. Full writeup, methodology,
  and the (small) list of deliberate exceptions in `docs/archive/audit-2026-08-13.md`.
- **Correctness/crash fixes**: `timeutil.py`/`base.py` no longer raise on a
  JSON `Infinity`/`NaN` timestamp (previously dead-lettered real security
  events); `ws4-detection/engine.py`'s class_uid-bucketing satisfiability
  probe no longer silently narrows which events a rule is ever evaluated
  against; `ws4-detection/main.py`'s hot-reload no longer resets in-flight
  sliding-window state on the default in-memory backend; `ws3-indexer/
  router.py` no longer lets a malformed timestamp abort an entire batch
  drain; `ws3-indexer/storage/memory.py`'s read paths are now lock-protected
  against the same concurrent writes `index()`/`index_cas()` already guard
  against; `ws2-normalization` parser routing no longer misroutes a crafted
  `%ASA`-containing SSH username away from the real parser.
- **Security hardening**: `shared/bus.py`'s `_MemoryBus` no longer loses
  un-yielded messages on shutdown mid-batch, and a handler exception is now
  reclaimable via a minimal in-memory PEL instead of permanently lost;
  `_RedisBus.claim_pending` now streams reclaim rounds instead of buffering
  the whole backlog in memory; the dashboard's nginx `/api/alerts` route now
  actually enforces `X-Api-Key` (previously open even with auth "enabled",
  since OpenSearch itself ignores that header); `ws3-indexer/webhooks.py`
  gained SSRF host validation for operator-configured webhook URLs;
  `ws1-collectors` empty-datagram floods no longer bypass rate limiting
  invisibly, and gained per-source-IP token bucketing alongside the existing
  tenant-level bucket; `shared/users.py`'s scrypt cost was raised with a
  self-describing, backward-compatible hash format.
- **Rule content**: `dc_mass_vm_delete.yml` scoped to its real producer,
  closing cross-source pooling with `k8s_audit`; `bank_db_priv_esc.yml`
  retitled to match its actual (untimed) detection logic;
  `tools/validate_rules.py` gained a load-time check blocking a `not_in`
  fail-open/fail-closed inversion footgun for future rule contributions.
- **Test/CI/ops**: wired 4 previously CI-orphaned test files into
  `run_all_tests.sh`; added `ws6-inventory/test_manage_keys.py` (coverage
  69%→74%); parser fuzz coverage expanded from 5/17 to 17/17; dead-letter
  queue depth now surfaced on `/metrics`/`/metrics/prom`; added the missing
  `reports-*` OpenSearch mapping template; `preflight.sh` now checks UDP
  5514; `dependabot.yml` now covers `devkit-feeder`.
- **Documentation**: corrected `SECURITY.md`'s stale "v0.6" labeling (6
  sites), `SSOT.md`'s false "zero cross-workstream imports" claim, the
  `ws4`/`ws5` `INTERFACE.md` fair-consume default contradiction, and several
  smaller doc/code drift findings.

### Added

- **Failover-scoped live verification lane** (`make ha-verify`): two proofs
  that needed a real primary kill and therefore never ran. Both drive an
  in-network probe over `docker exec` while performing the kill from the
  host — the HA Redis nodes are not host-published, and both defect classes
  require ONE long-lived client spanning the promotion, so a fresh
  per-step client would resolve the new master trivially and prove nothing.
  - `tools/sentinel_failover_live.py` +
    `services/ws4-detection/test_window_sentinel_failover_live.py`: the
    distributed window counter across a Sentinel promotion. Builds its
    client exactly as ws4's HA branch does and holds it across the kill.
    The defect guarded is a client pinned to a demoted master, which answers
    `READONLY` forever while every health check stays green and every
    stateful rule silently stops firing. Asserts a VALUE, not just write
    success — a promoted replica that had not replicated the window would
    accept writes happily while having lost the count.
  - `tools/chaos_failover_test.py` + `tools/chaos_failover_probe.py`: the
    acked-tail durability class `make chaos` structurally cannot see, since
    no SIGKILL of a *consumer* replays a primary acking a write it never
    replicated. Contract: every `produce()` that returned success must be
    readable after the promotion; a produce that raised is not covered,
    because refusing the write is FIX 23's `min-replicas-to-write`
    guarantee working rather than a violation.
- **Three more live verification lanes**, each closing a SSOT.md §2 row that
  had been reviewed but never executed against real infrastructure:
  - `services/ws3-indexer/test_mfa_live_e2e.py` — the full MFA/TOTP flow over
    real HTTP against the deployed handler. Steps 4 and 5 (password-only
    login must be REFUSED once TOTP is active, and a wrong code must be
    refused indistinguishably from a wrong password) are the load-bearing
    ones; a build with MFA not enforced at all still passes step 6 alone.
    This test found the inert-MFA defect listed under Fixed.
  - `tools/ot_new_device_e2e.py` — WS-6 bus consumer → `raw.events` → WS-2
    parser → WS-4 rule → indexed alert, the first time
    `ot_new_device_on_segment` has fired from a real producer rather than its
    own anti-dormancy fixture. Uses a MAC and a tenant unique per run so a
    stale alert cannot be misread as a fresh pass.
  - `tools/backpressure_load_test.py` — a real 120k-datagram flood at ~2.2x
    the configured cap, from inside the docker network (a host→container
    flood loses ~75% to Docker's NAT, so nothing engages and the test passes
    while proving nothing). Its own guard refuses to report evidence when the
    achieved send rate did not clear 2x the cap.
- **Live OCC/CAS concurrency test**
  (`services/ws3-indexer/storage/test_opensearch_cas_concurrency_live.py`,
  wired into `make test-live`): 8 concurrent read-modify-write triage
  updates against one alert on a real cluster, asserting all 8 notes
  survive. A lost update is invisible to a serial test — every write
  succeeds and the final document is well-formed — so only a marker that
  should be present and isn't reveals it. Sensitivity-verified by
  disarming `index_cas`'s version guard, which loses 7 of 8 notes.

- **Stateless-rule near-miss probes** (`eval/attack/fire_check.py`
  `_near_miss_probe`): closes the last standing gap in the rule-boundary
  gate. The 15 stateless rules previously had no negative probe at all —
  they carry no threshold to step under and no window to overrun, and the
  gate reported them "untested, not passing" on the stated grounds that no
  near-miss was generatable and each needed a hand-authored fixture. That
  reasoning was wrong: every shipped stateless rule's condition is a pure
  conjunction of field predicates, so violating exactly ONE declared
  predicate on the fixture the rule fired on must silence it — generatable
  per predicate. Each predicate kind has its own constructor (perturbed
  value for equality, one step across the boundary for `gt/gte/lt/lte/ne`,
  a non-member for `in`/`contains`/`glob`, an INSIDE-business-hours
  timestamp for `outside_hours`), and `not_in` is inverted on purpose: the
  event is left untouched and the rule is rebuilt against a throwaway
  allowlist directory in which its value IS listed, so the suppression path
  itself runs. **Result: 15 of 15 stateless rules hold, 46 predicate
  near-misses, none skipped** — every MITRE-tagged rule is now negatively
  verified by one half of the gate or the other, none by neither.
  The claim is deliberately narrow — single-predicate NECESSITY, not
  well-scopedness, the same limit the stateful probes carry on declared
  thresholds. It catches what the positive fire check passes silently: a
  condition evaluated as `or` where `and` was declared, a `not_in`
  allowlist that is never consulted, an `outside_hours` window ignored (a
  rule that ignores time-of-day fires on its own off-hours fixture exactly
  like a healthy one), and a compile step that drops a selection field. It
  proves nothing about whether the declared predicate set is the right one.
  Rules with non-conjunctive conditions are declined rather than probed
  (under `or`, violating one predicate legitimately leaves the rule firing,
  so asserting silence would assert a defect), a rule whose positive
  control does not reproduce is declined rather than reported all-held, and
  any predicate with no constructible violation is reported skipped and
  keeps its rule out of the "fully held" count. Sensitivity-tested end to
  end in `eval/attack/test_fire_check.py`: dropping a declared field from a
  rule's compiled selections — declaration intact, engine no longer
  checking it — must make `main()` exit 1, asserted separately for a plain
  equality predicate and for an `outside_hours` one.
### Fixed

- **MFA/TOTP was inert in every deployed container** (`services/shared/mfa.py`,
  moved from `services/ws6-inventory/mfa.py`). `shared/users.py` located the
  TOTP primitive by walking `parent.parent / "ws6-inventory"` — correct in a
  source checkout, wrong in every image, since ws3-indexer's Dockerfile copies
  `services/shared` and never `ws6-inventory`. The import failed, a bare
  `except` set `_TOTP_AVAILABLE = False`, and in the shipped container
  `provision_totp()` raised while `verify_totp()` rejected every code — so an
  operator could believe MFA was enforced while it was not, with all zero-infra
  tests green because the checkout path resolves fine. Found by running the MFA
  flow against a real container for the first time. ws6 never imported the
  module (its own `INTERFACE.md` said "hosted here, NOT wired into this
  service's own auth"), so `shared/` was always the right home. The degrade is
  no longer silent either: it now emits a `RuntimeWarning` that names the
  consequence, and the new live e2e treats an unavailable TOTP primitive as a
  FAILURE rather than a skip.
- `infra/docker-compose.yml` never exposed `INVENTORY_BASELINE_SECONDS`, a
  documented WS-6 tunable, so the only way to change the per-tenant baseline
  window was editing the compose file. Now a passthrough with its documented
  3600s default.
- `make test-live`'s session step never set `FENGARDE_SESSION_SECRET`, which
  `RedisSessionStore` has required since the mandatory-signing change (FIX 5).
  CI supplied one in its own job env, so the lane was green there and broken
  for anyone running it locally — found by running it by hand. The target now
  passes a throwaway `SESSION_TEST_SECRET` (overridable).

### Added (continued)

- **Per-tenant fair consume ordering** (`services/shared/fairness.py`):
  WS-4 detection and WS-5 AI triage now round-robin each consume batch by
  tenant instead of raw FIFO, so one tenant flooding a shared deployment can
  no longer occupy every consecutive processing turn ahead of another
  tenant's events. Reorders only, never drops or delays a message — the
  single serial consumer thread per topic ruled out a token-bucket-style
  delay (it would just add latency to everyone, not redistribute it).
  Default on; a single-tenant deployment sees byte-for-byte unchanged
  behavior (round-robin over one bucket is plain FIFO). Honest scope: bounds
  delay within one raw consume batch (MemoryBus's full drain, or Redis's
  `BUS_XREADGROUP_COUNT`-sized read) — a flood large enough to fill an
  entire raw batch by itself still delays a quiet tenant until the
  underlying bus's own read reaches it; see the module's docstring and
  `services/shared/test_fairness.py`'s batch-boundary test.
- **Detection-quality precision/recall/F1 canary** (`docs/detection-quality.md`,
  `tools/detection_quality_eval.py`): the real engine scored against a small
  hand-labeled corpus, including two deliberately adversarial labels (an
  off-hours admin logon with no timestamp, a service-account logon against
  the intentionally-empty allowlist) that keep the numbers honest instead of
  a trivial 1.0. This is *engine-versus-labels* agreement, not a real-world
  detection-fidelity claim — a regression trip-wire (macro-F1 floor 0.5,
  deliberately low), not a quality bar. Wired into `run_all_tests.sh`.
- **OpenSearch 3-node HA writer failover, live-kill-tested**
  (`services/ws3-indexer/storage/test_opensearch_ha_failover_live.py`):
  brought up the real `make ha-up` 3-node cluster, `docker kill`'d a node
  directly, confirmed a write still succeeds via round-robin failover to a
  surviving node, confirmed the cluster returns to `status: green` after the
  node restarts. The test's own kill mechanism was previously broken (it
  invoked `docker compose kill` against an override file with no image/build
  context, so every prior run silently skipped the actual kill and reported
  a false PASS) — fixed to kill the container directly, and a failed
  kill/restart now hard-fails the test instead of silently downgrading to a
  skip.

### Fixed

- **WS-5 LLM triage now dedups on redelivery**: at-least-once bus delivery
  meant a redelivered event could trigger a second, duplicate (real-cost, if
  `OLLAMA_URL` points at a paid endpoint) LLM call for content already
  triaged. A bounded per-event-id cache (`services/ws5-ai/main.py`, keyed on
  `siem.ingest_id` falling back to `event_id`) now returns the prior verdict
  on a redelivery instead of re-calling the LLM; oldest entries evict first
  once the cache is full, so memory stays flat under sustained load. Stores
  and returns copies, not shared references — a downstream mutation of a
  produced message can no longer corrupt the cached entry for a future
  redelivery.
- **Log-injection sanitizer gap**: `unmapped.*` (any depth, any parser
  extension) and `api.request.data` were not in the fixed free-text sanitize
  path (`services/ws2-normalization/main.py`), so attacker-controlled
  content riding in those extension fields reached downstream log sinks
  unsanitized. Fixed with a recursive wildcard walk over the whole
  `unmapped` subtree; non-string leaves pass through untouched.
- **`_MemoryBus.consume()`'s check-and-pop race**: the old `while q:
  q.popleft()` loop was not atomic — two concurrent consumers on one shared
  `_MemoryBus` (e.g. a worker-thread pool) could both pass the emptiness
  check before either popped, causing a double-delivery or an unhandled
  `IndexError` on an already-drained queue. Fixed by snapshotting and
  clearing the queue under a lock, released *before* any message is yielded
  (a service's own handler can produce back onto the same bus from inside
  the consume loop — holding a non-reentrant lock across the yield would
  have self-deadlocked that path).
- **`engine.py`/`tenants.py` broke every tool that imports the detection
  engine directly**: a new module-level `from shared.log import get_logger`
  assumed `services/` was already on `sys.path`, which only holds when the
  module loads through its normal service entrypoint — `tools/validate_rules.py`
  and several WS-4 rule-firing tests import `engine`/`tenants` directly and
  don't set that path themselves. 14 test failures, one root cause; fixed
  with the same `sys.path` bootstrap already used in `ws6-inventory`.
- **`_SECTORS`'s dormant `"dc"` alias** removed (`tools/validate_rules.py`)
  — `"datacenter"` was the only value any shipped rule actually used.
- Assorted `print()`-based logging (auth warnings in
  `services/shared/authz.py`, `services/ws6-inventory/authz.py`, rule/tenant
  load warnings in `services/ws4-detection/engine.py`/`tenants.py`, keystore
  warnings in `services/ws6-inventory/keystore.py` and `store.py`, triage-API
  warnings in `services/ws3-indexer/triage_api.py`) converted to the shared
  structured logger — no functional change, consistent machine-parseable
  logs everywhere a service is meant to run long-lived.
- `demo_e2e.py`'s T7 acceptance test now asserts what it actually claims:
  it previously only proved a *new*, window-overlapping event dedups to the
  same deterministic `alert_id` (real, but not literal replay); a second
  assertion now also replays the exact original event byte-for-byte and
  confirms it maps to the same id with no new document.

- **M7 Track Y — OT inventory-diff detection, end to end**: a new
  `ot_new_device_on_segment` rule fires on a genuinely new device appearing
  on an OT segment. `services/ws6-inventory`'s `InventoryStore` now tracks a
  first-ever sighting of a MAC per tenant, gated behind a per-tenant baseline
  window (`INVENTORY_BASELINE_SECONDS`, default 1h) so standing the service
  up against an existing segment populates inventory instead of alerting on
  every device already there, and durable in SQLite so a restart is never
  mistaken for the whole segment reappearing. A new bus consumer
  (`services/ws6-inventory/bus_consumer.py`) closes a gap that predates this
  feature — `contracts/bus-topics.md` had named WS-6 as `assets.updates`'
  consumer since Phase 0, and `requirements.txt` had carried the dependency
  comment since an earlier audit, but nothing had ever implemented it: WS-6
  now consumes `assets.updates` and republishes an alertable first sighting
  onto `raw.events`, giving the rule a real producer for the first time.
  `redis` is opt-in in WS-6's image (only pulled in when `BUS_BACKEND` is
  set), so the zero-infra HTTP-only path is unaffected. Two independent
  adversarial reviews returned DO NOT SHIP on the first cut of this work (no
  baseline, no durable state, unproven tenant isolation, no producer at all)
  — all fixed; see `SSOT.md`'s M7 Track Y rows for the full history.
- **Partial SigmaHQ rule importer** (`tools/import_sigma_rules.py`): converts
  a subset of SigmaHQ's public detection rules into this repo's own rule
  format — selection sanitization, dict/list/OR selection shapes, condition
  rewriting (`and`/`or`/`not`), `contains`/`startswith`/`endswith`/`re`
  modifiers (regex translated to a bounded glob under ADR-005's no-ReDoS
  constraint, or rejected). Honest about scope: roughly the basic
  detection/condition layer, an estimated 10-20% of real-world SigmaHQ
  constructs — full regex fields, additional modifiers, timeframes, and
  complex condition syntax are still open. Two independent review rounds
  found and this fixed 5 real bugs, the sharpest being that a Sigma
  list-selection (OR-of-items) referenced by its original name silently kept
  only the first branch, and a selection named `and`/`or`/`not` imported
  cleanly into a syntactically dead condition with no error reported.
- **Sigma-style `glob` operator** in the rule grammar
  (`services/ws4-detection/engine.py::_glob_match`, `*`/`?`/`[seq]`/`[!seq]`
  via `fnmatch`) — the cheap partial step toward Sigma-rule portability;
  explicitly not a regex layer, so ADR-005's no-ReDoS guarantee is unchanged.
- **Rule-health / dead-rule watchdog**: `Detector.record_fire()` stamps a
  real timestamp per rule id on every match; `rule_health_metrics()` renders
  one gauge per rule that has actually fired (never fabricated as 0 for one
  that hasn't) on the existing `/metrics/prom` route, closing the gap where
  a rule proven fireable (`fire_check.py`) could still go silently dead in
  production with no distinguishable signal from "no attacks happened."
- **Non-zero rule-count floor** in `eval/attack/fire_check.py` and
  `tools/check_rule_producers.py`: both gates passed while examining **zero
  rules**. Every check in either is vacuously true over an empty set, so a
  rule set that failed to load printed `[OK] all 0 rules ...` and exited 0 —
  with the event-side counts still large and convincing (`32 events, 83 paths,
  297 (path,value) pairs checked`). Reachable without anyone noticing:
  `load_rules()` on a missing directory returns `[]` without raising,
  `_contracts_dir()` falls through to a path that need not exist, and renaming
  the `mitre:` key would make every rule skip the tagged-rule filter. This is
  the genuine "the suite silently stopped testing anything" failure, and a
  one-line count floor is the only thing that catches it.
- **Harness attribution canary** in `eval/attack/fire_check.py`: a synthetic,
  unconditionally-satisfiable rule replayed against every fixture event before
  any rule result is reported; on failure `main()` exits 1 blaming **the
  harness** and overwrites the JSON artifact so a stale green report cannot be
  read as current. Scope, corrected by adversarial review after the first
  version of this entry overstated it: this does **not** close a detection
  blind spot. A dead fixture pipeline or broken `Rule.evaluate()` *already*
  turned the gate red — all 26 tagged rules, including the 14 stateless ones,
  must fire or `main()` returns 1. What it buys is attribution: without it a
  dead harness reports "26 rule(s) ... never fire -- a real defect
  (dead-on-arrival detection)", sending someone to hunt 26 rule bugs that do
  not exist. It also does not catch *partial* harness death (a degraded
  `enrich()`, one parser dropping out of `_REGISTRY`), where it stays green
  while real rules are falsely accused — documented in its docstring rather
  than left to be discovered.

- **Action-pin gate** (`tools/verify_action_pins.py`, blocking in CI and in
  `run_all_tests.sh`): every `uses:` in every workflow must be SHA-pinned, and
  any trailing `# vX.Y.Z` comment must actually resolve upstream to the pinned
  commit. Closes a structural hole rather than an instance of one:
  `scorecard.yml` has no `pull_request` trigger, so **nothing in PR CI ever
  read that file** and a bad edit reached `main` unexamined — which is exactly
  how `ossf/scorecard-action@v2`'s unresolvable tag shipped broken and sat
  until its first live run. A workflow with no PR trigger is still a file on
  disk, and this validates it without executing it. Mutation-tested against
  three defect classes (stale version comment, floating tag, nonexistent
  commit); `tools/test_verify_action_pins.py` requires each to exit non-zero.
  Scope stated honestly: it proves a pin **resolves**, not that an action still
  **behaves** — the `codeql-action` init/analyze split that broke #26 resolves
  perfectly.
- **`workflow_dispatch` on the Scorecard workflow**, so a change to it can be
  exercised on demand right after merging instead of waiting for the weekly
  cron to discover a problem. Adding a `pull_request` trigger would be the
  wrong fix — that workflow runs with `publish_results: true` and
  `id-token: write`.

- **Boundary (negative) probes in the MITRE firing check**
  (`eval/attack/fire_check.py`): the existing check proved every tagged rule
  fires AT its threshold. A rule that is too **loose** — off-by-one count, a
  window wider than declared — fires at threshold too, passes the
  anti-dormancy gate too, and is invisible to both; it surfaces months later
  as false-positive volume nobody traces back to the rule. Every stateful
  rule that fires is now also replayed at `threshold - 1` in-window, and at
  a full `threshold` spread so its total span lands just past
  `window_seconds`, and must stay silent for both. **12/12 stateful rules
  hold their boundary; the 14 stateless rules are reported NOT
  boundary-tested rather than counted as passing** — the near-miss of a
  single-event field match is the entire remaining value space, so no
  near-miss fixture is generatable and each needs a hand-authored one.
- **`eval/attack/test_fire_check.py`**: mutation tests that make the probes
  falsifiable — real rules are mutated until they ARE too loose (engine
  fires one event early, window 10% wider than declared) and the gate is
  required to exit 1 **end to end through `main()`**, with a control
  asserting exit 0 unmutated. A negative assertion that cannot fail is not a
  test. Wired into `run_all_tests.sh`, `make attack-scorecard`, and CI's
  blocking `attack-scorecard` job.

### Fixed

- `fire_check.py` reported a rule as having held its boundary when some or
  all of its probes had been **skipped** rather than run, and selected its
  FAILING verdict by exact-matching the prose string `"FIRED"` while the
  passing verdict used a prefix match — so editing the failure message
  disarmed the gate with every test still green. Verdicts are now a machine
  `status` field and coverage is counted only from probes that actually ran.
- Off-hours anchoring is span-aware: a replay is not an instant, and an
  anchor that is itself off-hours could still drag its oldest event back
  into business hours, which made a healthy stateful `outside_hours` rule
  report as dead-on-arrival. An unconstructable replay is now reported as a
  **harness** failure, distinct from a rule defect. The anchor search steps
  by minutes, not hours — stepping by hours held minute-of-hour fixed across
  the whole search and made the result depend on what minute CI started.

### Changed

- SSOT.md and `docs/superpowers/specs/2026-07-22-mitre-fire-check.md`
  corrected on two overclaims: the firing check exercises `Rule.evaluate()`,
  **not** `Detector.process()`'s `class_uid` prefilter or per-tenant disable
  (a mis-bucketed rule still reports FIRED); and the boundary probes prove
  the engine agrees with each rule's **declared** threshold, not that any
  threshold is well *chosen* — lowering a declared threshold keeps the gate
  green.

### Added (2026-08-06, security-hardening + enhancements, PR #54)

An independent security/architecture/CI audit (28 findings, plus a
cross-check against a prior swarm review and a dedicated HA audit — full
detail in `SSOT.md`'s two new §1 rows and `docs/archive/reviews/implementation_report_2026-08-06.md`)
drove a 39-finding fix pass, followed by a second independent review that
caught 1 CRITICAL + 4 HIGH regressions the fix pass itself introduced and
fixed those too (commit `983efc7`).

- **Opt-in MFA/TOTP** (`services/ws6-inventory/mfa.py`, RFC 6238,
  stdlib-only): provision → confirm two-step activation, login gates on
  `totp_code` once active, additive `users` schema columns (existing
  accounts untouched). Both `/auth/mfa/enable` and `/auth/mfa/verify`
  require the acting user's own current password — a session cookie alone
  cannot touch an account's MFA config — rate-limited and audited.
- **Append-only admin-scoped audit log** (`services/ws3-indexer/audit.py`):
  JSONL, capacity-capped (ring-buffer tail-trim), fail-open (an audit
  outage never breaks login/triage/report), wired into login
  success/failure, triage updates, and report generation; `GET /audit`
  requires `admin`.
- **OpenSearch multi-node write failover** (FIX H6): `OpenSearchStore`
  accepts a comma-separated node list and rotates to a surviving node on a
  connection-level failure; `infra/docker-compose.ha.yml`'s `ws3-indexer`
  now actually points at all 3 nodes (it shipped pointed at one, making the
  failover code dead in the one profile meant to exercise it).
- **Per-source syslog metrics** (E6): a bounded, LRU-evicted, thread-safe
  per-peer-IP breakdown on WS-1's `/metrics`.
- **Dashboard**: saved alert-search filters (client-side), dark/light theme
  toggle, alert-lifecycle guidance and per-rule playbook rendering
  (E11/E12/E13).
- **`FENGARDE_REQUIRE_AUTH`** boot-time gate (`services/shared/authz.py`):
  refuses to start when auth is required but the configured surface is
  incomplete, instead of silently booting default-open.

### Fixed (2026-08-06, same pass)

- **HA `BUS_BACKEND` env-gate** only matched the exact string `"redis"`,
  silently ignoring `redis-sentinel` — 12 stateful rules fell back to
  per-process window counters under the HA profile and would never fire at
  scale. Now accepts both, and the Redis Sentinel window-counter client
  uses `Sentinel.master_for()` (re-resolves on every reconnect) instead of
  a one-shot `discover_master()` that kept writing to a demoted master
  after a real failover.
- **Poison-pill rule guard**: `window_seconds`/`threshold` type-validated
  at rule load, plus a runtime fail-closed wrapper around stateful
  evaluation, so a malformed rule can no longer crash the detection
  consumer.
- `Detector.process()` evaluated the `class_uid=None` catch-all rule bucket
  twice for a classless event.
- `db_audit.py`'s substring-match operation map misclassified `GRANT
  SELECT` as a read instead of a privilege-escalation event; reordered
  privilege-first.
- `shared/ocsf.py::valid_ip` now normalizes IPv4-mapped IPv6
  (`::ffff:a.b.c.d`) so dual-stack auth events stop dead-lettering.
- Session rows written to the Redis session backend are now HMAC-signed
  and **required** to be — `RedisSessionStore` refuses to start without
  `FENGARDE_SESSION_SECRET` set, and `resolve()` rejects any row without a
  valid signature (an earlier version of this fix left an unsigned
  backward-compat path open, which a process able to write to Redis
  directly could use to forge a session — closed in the review pass).
- SSRF hardening: `shared/http.py` was renamed to `shared/outbound_http.py`
  (the old name shadowed the stdlib `http` module and silently broke
  `import urllib.request`) and every outbound call (webhooks, reports, LLM
  triage) now uses a no-redirect `urllib` opener.
- **UDP syslog dedup**: an intermediate version of this pass hardcoded
  `deterministic_id=True` for every UDP datagram on the theory that "UDP
  retransmission is normal" — false, and it collapsed N genuinely repeated
  identical log lines (e.g. N real brute-force attempts) into one
  content-hashed `ingest_id`, which WS-4's window counters dedup by member,
  silently zeroing threshold-rule counts. Reverted to honoring the
  constructor's `deterministic_id` flag (default `False`).
- Sigma regex-to-glob translation (`tools/import_sigma_rules.py`, M18): a
  bare `.` outside a `.*` wildcard is rejected on **both** translation
  branches now — the first pass only closed the fully-literal branch,
  leaving `^cmd.exe .*payload$` silently narrowed to a literal-dot glob.
  Both Sigma test files are now wired into `run_all_tests.sh` (they
  existed but were never CI-gated).
- The `not_in` allowlist module-level cache (`_ALLOWLIST_CACHE`) was never
  invalidated, so an operator repairing a broken allowlist file would see
  the fix ignored until process restart; cleared at the start of every
  `load_rules()` pass.
- CI's mutmut step was flipped to "blocking" against a config with no
  actual threshold field to gate on (`mutmut run` fails on any survivor,
  which would fail every PR at the measured ~72% baseline); reverted to
  informational.

### Security

- Redis `AUTH`/primary now runs with `--min-replicas-to-write 1
  --min-replicas-max-lag 10` (FIX 23) so it refuses writes while no replica
  is connected, rather than silently accepting an acked tail a subsequent
  failover could lose — see `SSOT.md`'s chaos-gate row for the honest scope
  this adds (consumer-failure durability was already proven; primary
  failover durability is what this closes).
- `SECURITY.md` gained sections on the Grafana default credential, the
  empty-by-default `FENGARDE_API_KEY_PEPPER`, webhook-secret sourcing, and
  the now-mandatory `FENGARDE_SESSION_SECRET` for the Redis session
  backend.

## [0.5.0] - 2026-07-23

### Added (M2 proof artifacts + M7 continuous tracks, 2026-07-22)

- **mypy blocking gate**: re-measured the stale "20 findings" baseline before
  trusting it — a live re-run found 47 across all 8 workstreams, not 20.
  Fixed all 47 with narrow, behavior-preserving changes; CI's `|| true` on
  the mypy step removed. Regressions now fail CI the same way ruff/coverage
  already do.
- **Mutation-testing gate (mutmut)**: first-ever run in this repo, scoped to
  `services/shared/sessions.py` (a directory-wide run would take hours per
  mutant re-run here). Measured baseline: 142 mutants, 50 covered, 36
  killed / 14 survived (72% kill rate) — informational in CI, same
  measure-first sequencing mypy went through before it was flipped blocking.
- **MITRE empirical firing check** (`eval/attack/fire_check.py`): closes the
  gap between the existing declared-coverage scorecard and the dataset-gated
  real-world replay lane — every MITRE-tagged rule is replayed against its
  own real producer fixture through the actual detection engine. 26/26
  tagged rules fire. Found and fixed a real harness bug along the way
  (synthetic timestamps stepping into the future tripped the anti-poisoning
  clock-skew guard, falsely showing 2 real rules as silent).
- **Observability: Prometheus + Grafana**: new `/metrics/prom` exposition-
  format route (hand-rolled, stdlib-only — no new runtime dependency),
  opt-in `observability` compose profile with auto-provisioned Grafana
  dashboard. Live-verified: all 5 scrape targets up, real pipeline counters
  queryable. OTel tracing stays explicitly out of scope (bigger lift, still
  an ADR-only aspiration).
- **Modbus/TCP protocol-anomaly detector** (`modbus_anomaly.py`), the second
  OT source after OPC UA — deliberately scoped as an anomaly detector over
  the protocol's own public function-code table, not a vendor-log parser
  (Modbus has no audit-log format to parse). New rule
  `ot_modbus_unauthorized_write.yml` (ATT&CK-ICS T0855) ships with a real
  producer and passes both the anti-dormancy gate and the new firing check.

### Added (post-merge CI hardening, PR#2 → `main`)

- **CodeQL's first-ever live scan (2026-07-18/19)** found 5 HIGH alerts, all fixed at
  the design level, zero dismissed: `tenant_id` path-injection in `rules_view.py`
  closed by never letting request data into a path expression (trusted-dir glob +
  stem match); the RBAC first-boot admin password redesigned to operator-supplied
  via `FENGARDE_ADMIN_PASSWORD` (the service never generates/logs/stores plaintext;
  unset + empty store now fails closed with a loud warning). Open CodeQL alert count
  on `main`: 0.
- **Three new CI gates**: `pip-audit` (CVE audit of every pinned `requirements.txt`,
  the deliberate replacement for disabled Dependabot), `docker-build` (all 8 images
  must build — nothing previously proved this in CI), `actionlint` (lints the
  workflows themselves; immediately caught a real dead-var in the mypy step).
- **Supply-chain pinning**: every workflow `uses:` SHA-pinned, all 8 Docker base
  images digest-pinned, least-privilege `permissions:` on every workflow — Scorecard
  alerts 54→19. The remaining 19 are accepted, not open work (11 want full
  transitive pip *hash*-pinning, declined as maintenance-disproportionate given
  version-pins + the pip-audit gate; 8 are practice/settings-level signals that
  accrue with repo history or are an explicit choice — Dependabot's own removal
  below is one of them).
- **Dependabot removed** (`.github/dependabot.yml`) in favor of `pip-audit`'s
  CVE-driven gate — a deliberate choice, not an oversight; see the pinning note above.
- Fixed since PR#2 landed red: ruff `F401` in `runner.py`; `ossf/scorecard-action@v2`
  pinned to `v2.4.3` (no such floating tag existed); `quality` job missing
  `hypothesis`; the coverage gate's hand-synced test list re-synced post-merge.

### Added (v0.5: closed the five disclosed post-M6 gaps + full Track X backlog)

Live-verified on Docker Desktop where the gap required it; SSOT.md has the
full evidence trail per item.

- **ILM → ISM retention policies, live-verified**: rewrote the four
  retention policies in real OpenSearch 2.13 ISM schema
  (`contracts/opensearch-mappings/ism-*.json`, replacing the Elasticsearch-
  syntax `ilm-policies.json` that never worked on this stack), rewired
  `infra/provision.sh` to real idempotent PUTs. Also found and fixed a
  second, older bug the same live run surfaced: `assets`/`events-bank`/
  `events-dc`/`alerts` templates each had a top-level `_comment` field
  OpenSearch's real `_index_template` PUT rejects outright — silently
  masked forever by `curl -sf` swallowing the error. Only `events-common`
  had ever actually installed on a live cluster before this fix.
- **Redis-backed RBAC sessions**: `services/shared/sessions.py` gained
  `RedisSessionStore` + a `make_session_store()` factory
  (`FENGARDE_SESSION_BACKEND=memory|redis`, fails loud rather than
  silently falling back — a session store is a security boundary).
  Live-verified against Docker Desktop's real Redis.
- **Live migrate/CAS verification**: `tools/migrate_opensearch.py`'s
  plan/apply cycle now has a live test proving real template PUTs, zero
  drift on a second `plan()`, and `mapping_version` round-tripping through
  a real cluster — previously wire-format tested only.
- **Open-core section in README** stating the free/paid split explicitly
  (was previously only implicit in SSOT.md).
- **B3 dual-backend test verified live** (was already built by prior work,
  never live-confirmed): `BUS_BACKEND=redis test_runner.py` passed all six
  parametrized bodies against Docker Desktop's real Redis.
- **B4 rule hot-reload** (opt-in, `RULES_RELOAD_INTERVAL_S`, default off):
  `Detector.reload()` atomically swaps in a freshly parsed rule set,
  fail-closed on a malformed edit.
- **C2 dashboard auto-refresh**: polls every 10s when data is live and the
  tab is visible, skips the DOM rebuild when nothing changed (protects an
  in-progress triage-note edit).
- **C3 MITRE ATT&CK/ATT&CK-ICS/ATLAS coverage heatmap**: optional, shape-
  validated `mitre: {tactic, technique}` block on rule YAML (24 of 25
  rules tagged), propagated onto every alert, rendered as a new dashboard
  "Coverage" tab. Surfaced and fixed two real, previously-undetected bugs
  while live-verifying this: `rules_view.py`/`webhooks.py` computed their
  `contracts/` path with container-incompatible math (GET /rules and
  webhook config loading had returned nothing on every live deployment
  since they shipped), and the dashboard's `getAlerts()` never mapped
  `rule_id` through.
- **Four new parser packs** (DNS query log, Kubernetes audit, CEF, AWS
  CloudTrail) closing the long-standing class-4002 (DNS/HTTP Activity) gap
  and adding the first Kubernetes and cloud-control-plane producers. Five
  new rules ship with real producers: `common_dns_exfil`,
  `dc_privileged_container`, `cloud_root_console_login`,
  `bank_mass_card_read` (one additive field on the existing `db_audit.py`),
  `common_rapid_account_lifecycle`.
- **Periodicity/beaconing primitive**: `hit_periodic()` on both window
  backends (coefficient of variation of inter-arrival deltas, reusing
  existing window state — no new storage), wired into the rule grammar as
  `siem.periodicity: {max_cv}`, and `common_beaconing.yml` — the design
  item flagged "design-first" since the v0.3 plan.
- **S7/PROFINET decision gate re-investigated**: found the original
  "proprietary-shaped" deferral reasoning was too broad (S7-1500 ships a
  real, public RFC 5424 syslog security-event feed) but the concrete event
  vocabulary needed to parse it honestly is access-gated, not
  undocumented — still deferred, now for an evidenced reason with a
  concrete unblock path recorded.
- **B5 HA design doc**: Redis Sentinel + OpenSearch multi-node
  recommendation, decision only, no code — closes the last open Track X
  item.

### Added (M3 remainder: dashboard session login + CSRF)

Closes two items the M3 milestone had left genuinely open (verified by grep before
starting, not assumed from the plan doc): the RBAC session API (`/auth/login`,
`/auth/logout`, `/auth/me`, M4.2) was real and tested at the HTTP level, but nothing
in `services/ws7-dashboard/` actually called it, and CSRF protection didn't exist.

- **Dashboard login UI** (`services/ws7-dashboard/index.html`) — a login form gates
  the app behind a real session when `FENGARDE_RBAC_DB` is set; a user badge
  (username + role + Sign out) replaces it once authenticated. Wired to a new nginx
  proxy path (`/api/auth/` → ws3-indexer's `/auth/*`, `services/ws7-dashboard/
  templates/default.conf.template`). **RBAC off (the default, every existing
  deployment) is byte-for-byte unaffected**: `GET /auth/me` 404s (no such route), the
  login gate is skipped entirely, and the app renders exactly as before — same
  "opt-in, zero behavior change" convention as every other auth layer in this
  project. Found and fixed two real bugs while browser-testing this (Playwright/
  Chromium, not just the static contract test): a CSS-specificity trap where
  `#loginScreen`'s own ID-selector rule silently outranked the `hidden` attribute
  (toggling `.hidden` in JS did nothing), and clearing an inline `style.display` with
  `""` fell back to a stylesheet rule that was still `none` instead of becoming
  visible — both fixed by always setting an explicit display value, documented
  inline where a future edit could easily reintroduce either trap.
- **CSRF protection** (`services/ws3-indexer/triage_api.py::_check_csrf`,
  `services/shared/sessions.py`) — a second, independent layer on top of the session
  cookie's existing `SameSite=Strict`: login now also mints a `csrf_token` (returned
  in the login/`. /auth/me` response body, never a cookie), and every state-changing
  (POST) request made with an active session must echo it back as `X-CSRF-Token` or
  get a 403 — enforced centrally in `do_POST`, a true no-op when RBAC is off or the
  request carries no session cookie at all (pure API-key callers are unaffected).
  Verified end-to-end in a real browser: login → write → reload persists; a wrong
  token 403s; logout invalidates the session and re-locks the app.

### Added (M5 — NIS2 public template layer)

- **NIS2/§32 BSIG incident-report generator** (`services/ws3-indexer/nis2_template.py`,
  `contracts/nis2-de-schema.json`) — deterministic German/English draft generator for
  the Art. 23 / §32 BSIG notification, additive on the existing
  `POST/GET /alerts/{id}/report` route via `?template=nis2`. Zero LLM, zero paid
  dependency — every draft states its own NIS2-vs-DORA scope caveat inline
  (financial entities are typically DORA-governed, not NIS2) and carries the same
  mandatory `status: "draft"` + disclaimer discipline as the generic report backend.
  The paid, legally-validated layer stays `fengarde-sec`'s, via the unmodified
  `REPORT_BACKEND=http` seam. `docs/nis2-report-generator.md` has the full scope/limits.
  Dashboard gained a "Rapport (NIS2)" option alongside the existing generic report
  button. Live-verified: a real bank-DB privilege-escalation alert through to a real
  German NIS2 draft, zero infra, zero manual steps (see `make nis2-demo`).

### Added (M4 — MSP-grade)

- **Multi-tenancy**: tenant-scoped OpenSearch indices, per-tenant rule enablement
  (`contracts/tenants/<id>.yml`), `siem.tenant` (Envelope v1) as the isolation key
  end-to-end. `tools/test_multi_tenant_isolation.py`.
- **RBAC**: opt-in (`FENGARDE_RBAC_DB`) — SQLite user store with scrypt password
  hashing, session cookies, role enforcement (`services/shared/{users,sessions,rbac}.py`).
  Off by default; every pre-existing deployment is byte-for-byte unaffected.
- **Versioned REST API**: `contracts/triage-api.yaml` (OpenAPI 3.1) formalizes
  `/api/v1/...` alongside the unchanged bare paths — spec-vs-code drift is
  CI-tested (`test_api_v1.py`).
- **Outbound HMAC-signed webhooks**: `contracts/webhooks/`,
  `services/ws3-indexer/webhooks.py` — per-tenant/per-score-threshold alert delivery
  with signature verification, retry policy, and its own consumer group (`cg-webhook`)
  so a slow/down receiver never delays indexing.
- **Entry-points parser/rule plugin interface**: `docs/plugin-development.md` — an
  external pip package can register additional parsers/rule packs via
  `fengarde.parsers`/`fengarde.rule_packs` entry points, never overriding a built-in.
- **Ops lifecycle**: `services/shared/users.py` schema migration via
  `PRAGMA user_version`, `tools/backup.py`/`restore.py`, `tools/migrate_opensearch.py`
  (versioned, diffable index-template migration), `services/shared/diskguard.py`
  (free-space guardrails for the spool/backup paths).
- **Disclosed while building this, not hidden**: OpenSearch ILM/retention policies
  were never actually installable on a live cluster — `contracts/opensearch-mappings/
  ilm-policies.json` is written in Elasticsearch ILM syntax, but this stack runs
  OpenSearch's ISM plugin, a different schema at a different endpoint. Everything
  else in M4 is real and tested; this pre-existing issue surfaced during the
  versioned-index-mappings work and was tracked, not silently worked around (later
  actually fixed — see the ISM rewrite entry earlier in this file).

### Fixed (adversarial repo-wide bug hunt, post-M4/M5)

A repo-wide (not PR-only) reviewer/bug-hunter pass over the M4/M5 surface, each finding
adversarially verified against the real code path, each fix shipping a regression test
independently confirmed (via a revert/run/restore cycle on the fix's own diff) to fail
without the fix and pass with it restored. Full findings + severity ranking + discarded
false positives are in the review that produced this list; six real bugs were fixed:

- **F1 (HIGH)** — WS-4's stateful window rule counter (`engine.py`) keyed sliding-window
  state only on `f"{rule_id}:{group}"`, with no tenant component. Two tenants sharing a
  `group_by` value (e.g. overlapping RFC1918 IPs — the normal case for an MSP) had their
  event counts pooled in one shared window, letting one tenant's traffic trip another
  tenant's threshold and misattribute the resulting alert — a direct breach of the M4.1
  tenant-isolation guarantee. Fixed by namespacing the counter key on `siem.tenant`.
  **Follow-up caught by a dedicated review of this fix**: `Rule.alert_key()` — which
  computes the actual `alert_id` persisted to storage, separately from the counter key —
  was still unnamespaced, so two tenants firing in the same window bucket on a shared
  `group_by` value got the identical `alert_id` and WS-3's cross-index `find_alert()`
  lookup could return the wrong tenant's doc. Fixed the same way, with the same
  revert/run/restore-verified regression test discipline.
- **F6 (MEDIUM/HIGH)** — `active_directory.py` assigned raw, un-typechecked fields
  (`IpAddress`/`MacAddress`/`TargetUserSid`) straight into OCSF schema-constrained fields,
  unlike every sibling parser, which already goes through `shared/ocsf.py`'s
  `valid_ip`/`valid_mac`/`safe_str` guards. A malformed upstream field silently
  dead-lettered the whole event instead of just dropping the bad field, which can blind
  `common_bruteforce`/`common_password_spray`/`common_lateral_movement` on real AD
  authentication events.
- **F2 (MEDIUM)** — `GET /alerts/{id}/report` only applied the tenant gate when the
  backing alert doc was still present. Once the alert aged out (reports have independent
  retention), the gate was skipped and any authenticated caller could read another
  tenant's incident report. Now fails closed (404) for non-admins when the alert doc is
  absent.
- **F5 (LOW/MEDIUM)** — `LoginRateLimiter` (`rbac.py`) grew its per-username dict without
  bound and had no lock despite being mutated from multiple `ThreadingHTTPServer` handler
  threads — a memory-DoS risk on `/auth/login` plus dropped failure records under
  concurrency. Added a lock around all three methods plus a periodic sweep, mirroring the
  pattern `window.py` already uses for its own counters.
- **F4 (MEDIUM)** — `tools/restore.py` extracted the archive before verifying checksums,
  and its traversal guard only checked each member's *name* — not enough to stop a
  symlink member written "through" by a later member (the CVE-2007-4559 class). Switched
  to `tarfile.extractall(filter="data")` (PEP 706), which rejects symlinks, absolute
  paths, and `..` traversal before anything is written.
- **F3 (MEDIUM)** — `tenant_id` flowed unvalidated into an OpenSearch index name
  (`router.py`) and a `contracts/tenants/<id>.yml` path (`tenants.py`). An uppercase or
  space-containing tenant_id produced an OpenSearch-invalid index name that silently
  dead-lettered every event for that tenant; a path-traversal-shaped tenant_id could
  construct a config path outside `contracts/tenants/`. Added
  `shared/envelope.py::valid_tenant_id()` (DNS-label-style allowlist): `router.py` now
  rejects (never normalizes — normalizing "Acme"/"ACME" to the same slug would silently
  merge two tenants' data) an invalid tenant with a `ValueError` on both the alert and
  event branches; `tenants.py` fails open (no rules disabled, same as a missing config
  file) rather than ever constructing the unsafe path.

New/extended tests: `services/ws3-indexer/test_router.py`, `services/ws4-detection/test_tenants.py`,
`services/ws2-normalization/parsers/test_active_directory.py` (new files), plus extensions to
`tools/test_multi_tenant_isolation.py`, `services/ws3-indexer/test_reporting.py`,
`services/shared/test_rbac.py`, `tools/test_backup_restore.py`.

### Added (v0.5 M1 — correctness gates)

- **Envelope v1**: `schema_version`, `trace_id`, `tenant_id` (formalizes `siem.tenant`, declared since Phase 0 but never wired), documented `event_time`/`ingest_time`/dedup-key semantics. Additive bus-schema change to `contracts/bus-topics.md` + `contracts/ocsf-event.schema.json`, owner-authorized. `services/shared/envelope.py`; wired through all 10 parsers via `base_event(meta=...)` and all 4 live WS-1 collectors.
- **`make chaos`** (`tools/chaos_test.py`): kills each of ws1-ws5 mid-replay across 40 independent brute-force scenarios, asserts zero lost/duplicate alerts. **Live-verified 2026-07-18** on a fresh Docker stack: `scenarios=40 lost=0 duplicated=0`, all 5 pipeline services SIGKILLed mid-replay — a genuine passing gate, not just reviewed (took 4 real harness-bug fixes across 4 runs to get an honest verdict; see SSOT.md §2 for the full history).
- **`docs/degradation-matrix.md`**: every dependency's down-behavior, sourced from the actual fail-open/fail-closed code paths.
- **Hypothesis property tests** (`parsers/test_property_hardening.py`): 100 generated examples per parser, all 10 pass. Found and fixed a real bug: 6 structured-record parsers (db_audit, mcp_agent, n8n_audit, opcua_audit, vmware_vsphere, windows_eventlog) assigned unguarded JSON-field values into schema-constrained `ip`/`mac`/hostname/name fields; `services/shared/ocsf.py` gains `valid_ip`/`valid_mac`/`safe_str` to fix all six.
- **Log-injection defense** (`services/shared/sanitize.py`): strips ANSI escapes (blocks terminal/OSC-52 injection when viewing raw event content) and C0/DEL control chars (blocks newline-based log forging), wired into `normalize_one()` as a new sanitize stage between parse and enrich.
- **atheris fuzz harnesses** for the top 3 parsers by regex complexity (linux_ssh, cisco_asa, windows_eventlog) + nightly CI job (`.github/workflows/fuzz.yml`). Locally spot-verified (millions of executions, zero crashes); full nightly budget runs only once merged to `main`.

### Added (v0.5 M2 — public proof artifacts)

- **`tools/fengarde_bench.py`**: one-command load generator, published real numbers in README (~13,750 EPS / ~84 MB peak RSS, zero-infra baseline — explicitly not a live-stack throughput claim).
- **Code quality floor**: `pyproject.toml` (ruff/black/mypy/coverage config), `.pre-commit-config.yaml`. ruff clean and CI-blocking; black configured but not force-applied (98/100 files would reformat against this codebase's established style — a deliberate, documented, separate decision); mypy informational-only (20 real findings, honest baseline, not a strict gate on a largely-unannotated codebase); coverage gate blocking at measured baseline (WS-2 90%, WS-3 71% — the latter below the ~85% target, documented as an open gap, not silently lowered).
- **ADR backfill** (`docs/adr/001-006`): Redis Streams, OCSF, OpenSearch, microservice split, fail-closed rules, local-first LLM triage.
- **Supply chain**: found and fixed every service's `requirements.txt` being decorative prose, never actually installed from (each Dockerfile hardcoded its own unpinned inline `pip install`). Rewrote all 6 as real pinned manifests, switched Dockerfiles to install from them, dropped two never-imported "extras" (pysnmp, scikit-learn). `.github/dependabot.yml`, `tools/generate_sbom.py` (CycloneDX, CI-blocking freshness check), `.github/workflows/codeql.yml`, `.github/workflows/scorecard.yml`, README badges.

### Added (v0.5 M3 — product completeness)

- **Agent rule pack complete**: R4 (`agent_egress_non_allowlisted_domain.yml`) and R5 (`agent_destructive_command.yml`) join R1-R3, reusing the engine's existing `not_in`/Allowlist mechanism (R4) and single-shot pattern-match (R5, not a burst threshold). All 5 rules proven firing on real `mcp_agent` parser output, including R1+R3 together on one session log (`services/ws4-detection/test_v05_agent_rules.py`).
- **`tools/agent_log_shipper.py`**: the missing real ingestion path for MCP/agent JSONL logs (file, `--follow`, or stdin) into `raw.events` — found while writing the doc below that this didn't exist yet. Proven end-to-end (`tools/test_agent_log_shipper.py`): a JSONL file with one malformed line ships, normalizes, fires R1+R3, and both alerts reach the index.
- **`docs/agent-monitoring.md`**, **`docs/deployment.md`** (reverse-proxy TLS via Caddy, documented not built), **`docs/vs.md`** (honest FENGARDE vs Wazuh/Elastic Security/Security Onion comparison), new-rule issue template.

### Changed — product rebrand to FENGARDE

Second rename in two months (see the ARGUS rename below). Adopted while merging
the M1-M6 roadmap branch into `main`; branch-local env vars/identifiers
(`FENGARDE_API_KEY`, `FENGARDE_RBAC_DB`) already used the new name before the merge,
`main` did not — this merge is what makes the rename repo-wide. No functional change.

### Fixed / Added (deep-hardening pass — P0+P1+P2, 2026-07-16)

Full audit-and-fix pass across parser logic, the detection engine, and pipeline
robustness, ahead of public launch. Details and evidence in `SSOT.md` §1.

- **P0 (detection-integrity, `9e2745b`)**: window-poisoning (far-future/non-numeric
  `time`) now fails closed instead of collapsing sliding-window counts or crashing
  the daemon; memory-vs-Redis window counters now agree on redelivery dedup; idle
  window keys are evicted (bounded memory); parser registry routing rewritten
  (source_type-authoritative — fixes a bank DB privileged op being silently
  mis-parsed as a vSphere read, meaning `bank_db_priv_esc` could never fire);
  vmware port-crash guard + any raising parser now dead-letters one record instead
  of aborting the batch; out-of-range IP octets are dropped, not dead-lettered;
  `status_from_outcome()` shared helper (vmware/db/n8n no longer hardcode
  `"Success"`, masking failed logins from the brute-force rules); `alert_id` no
  longer collapses distinct no-ingest-id events onto one alert.
- **P1 (robustness, `c84c8f6`/`625f4f8`/`7e354bb`)**: `/health` probes the bus and
  returns 503 when degraded; compose healthchecks on ws1-5; `tools/dlq_peek.py`
  DLQ inspector/requeue tool; OpenSearch `index()` retries transient errors with
  backoff, surfaces 4xx immediately; HTTP servers get read timeouts (slowloris
  guard); dashboard (8080) + inventory (8000) bind to `127.0.0.1` by default
  (syslog 5514 stays open, must receive remote logs); shared `to_epoch_ms()`
  replaces 9 copy-pasted, FILETIME/ISO-mishandling time heuristics; rule tuning
  (service-account allowlist on after-hours-admin, documented brute-force/
  impossible-travel tradeoffs).
- **P2 (enhancements, `b645b13`..`2f807ec`)**: `in`/`contains` grammar operators;
  cross-source severity rubric (`SEV_BY_CATEGORY`) so the same action (e.g.
  delete) gets the same severity regardless of source; `siem.sector` override now
  validated + honored consistently across all 10 parsers; `/metrics` endpoint
  (per-topic acked/failed/deadlettered + ws1 ingest-edge counters); backpressure
  depth-watchdog on internal topics; IPv6 capture in ssh/ASA parsers + full 0-7
  ASA severity map; opt-in live Redis/OpenSearch test lane (`make test-live`);
  anti-dormancy CI gate now checks per-event satisfiability, not just "producible
  somewhere across all fixtures" (catches a rule that's dormant in practice
  because its group_by field is only ever produced by a different class).

### Changed — ARGUS rebrand (`717f4ed`, 2026-07-15)

Renamed the project after a trademark/domain collision check on the prior name.
239 occurrences across 42 files, GitHub repo renamed (old clone URLs redirect),
`ARGUS_API_KEY` → `FENGARDE_API_KEY`. No functional change.

## [0.4.0] - 2026-07-12

### Added (v0.4 Track S — opt-in auth)

- **`FENGARDE_API_KEY`** shared-secret auth on the WS-3 triage API and WS-6 inventory API (`X-Api-Key` header, constant-time compare). Unset (default) = every request allowed + a startup warning; set = 401 on missing/wrong key. `services/shared/authz.py` (ws3) + `services/ws6-inventory/authz.py` (ws6 doesn't bundle `shared`, so it gets its own copy).
- **Dashboard basic-auth**, opt-in via `infra/docker-compose.auth.yml` override (nginx `auth_basic` + htpasswd) — not baked into the main compose file, so `docker compose up` stays zero-prerequisite.
- **Redis `AUTH`**, opt-in via `REDIS_PASSWORD`, embedded in `REDIS_URL` for every service.
- Dashboard nginx converted to an envsubst template (`templates/default.conf.template`) so it can inject `X-Api-Key` server-side on the triage proxy — the browser never holds the key.
- OpenSearch/Redis/OpenSearch-Dashboards ports bound to `127.0.0.1` by default (were `0.0.0.0`). OpenSearch's security plugin stays disabled — a documented scope cut, not an oversight (`SECURITY.md` §2).

### Added (v0.4 Track R — incident-report hook)

- **`contracts/reporting.md`** — frozen cross-repo contract with `fengarde-sec`: `POST/GET /alerts/{id}/report` on the WS-3 triage port, `REPORT_BACKEND=template|http` seam, frozen response schema. Hard rules enforced structurally: `status` must be `"draft"`, `disclaimer` mandatory non-empty, `citations` optional (additive-field discipline) — a non-conforming backend response is rejected and WS-3 falls back to the builtin template (fail-open).
- **`services/ws3-indexer/reporting.py`** — generic markdown template renderer (rule/severity/timeline/source/actor/triage state, explicit `[ANALYST MUST PROVIDE]` blocks, zero regulatory claims), HTTP-backend caller + response validator, deterministic `report_id` (idempotent re-generation).
- Dashboard "Rapport" button per alert row; renders the draft as text (never `innerHTML`, same XSS discipline as the rest of the UI).

### Added (v0.4 Track P — niche parser packs)

- **MCP/AI-agent parser** (`mcp_agent`) — tool-call audit logs → OCSF API Activity (6003). Pattern classification (credential-path access, prompt-injection indicators) happens at parse time as documented heuristic booleans (`unmapped.mcp.*`), since the rule engine has no substring-match operator. Three rules: `agent_credential_file_access`, `agent_tool_call_burst`, `agent_prompt_injection_indicator`.
- **OPC UA/OT parser** (`opcua_audit`) — industrial control-system audit events (IEC 62541 Part 5) → OCSF Authentication (session/cert events) + API Activity (write/method-call events). First OT source chosen over S7/PROFINET because Part 5 is publicly documented and fixturable honestly; S7 deferred, named not dropped. Three rules: `ot_write_outside_maintenance` (reuses `outside_hours`), `ot_new_engineering_connection` (distinct source IP per PLC), `ot_config_change`.
- **n8n automation-platform parser** (`n8n_audit`) — workflow/webhook/credential/login events → OCSF. Two rules: `n8n_new_webhook_exposed`, `n8n_workflow_modified_after_hours`.
- **Impossible-travel rule** (`common_impossible_travel`) — the first rule consuming v0.3's A5 geo enrichment (`src_endpoint.location.country`, distinct-count, no engine change needed). `tools/check_rule_producers.py` updated to run each fixture through the real `enrich()` step too, mirroring the actual parse→enrich pipeline — otherwise this rule would have looked dormant by the tool's own standard.

### Fixed

- **Stateful rules pooled unattributable events under a shared "None" group** — an event whose `group_by` field was missing was counted under the literal string `"None"`, pooling unrelated actors toward one threshold (e.g. two sessionless agent streams summing into one burst). Worse, a missing `distinct_field` value diverged across backends: memory counted `None` as one distinct value, Redis turned every None-valued event into a *fresh* distinct member — N unenriched events alone could satisfy any distinct threshold (impossible-travel firing on 2 logins with no geo enrichment). `Rule.evaluate()` now fails closed: no group → no count; no distinct value → no count. Regression tests cover both paths; convention documented in `contracts/sigma-convention.md`.
- **Report route: body not drained on malformed Content-Length** — an unparseable `Content-Length` header on `POST /alerts/{id}/report` was silently zeroed, leaving stray body bytes buffered (keep-alive connection corruption risk). Now a 400, mirroring the triage route.
- **Cross-source rule-scoping bugs** — `agent_tool_call_burst`, `ot_write_outside_maintenance`, and `ot_new_engineering_connection` keyed only on `class_uid`/`activity_id` (or grouped on a field only one source sets). Landing a third `class_uid: 6003` producer (`n8n_audit`) alongside the existing `vmware_vsphere`/`mcp_agent`/`opcua_audit` surfaced the bug: another source's event could silently mis-fire the wrong rule or pool into a shared "None" counter bucket. All three now add an explicit `siem.source_type` selection. `contracts/detection-coverage.md` documents this as a standing lesson for the next shared-class producer — `check_rule_producers.py`'s satisfiability check does not catch this class of bug (it proves a rule *can* fire, not that it fires on the *right* source).

### Added (v0.4 Track D — distribution)

- **`make demo`** banner fixed to reflect reality — `devkit-feeder` already injects a real SSH brute-force burst on every `docker compose up`, but the Makefile still claimed the feeder wasn't built.
- README repositioned to the validated wedge ("the open-source SIEM for the European industrial Mittelstand"), new "Quickstart (10 minutes)" section, capability table refreshed (10 parsers / 17 rules).
- Three architecture write-ups (`docs/posts/ocsf-native.md`, `opensearch-not-elastic.md`, `local-ai-triage.md`) + a launch checklist (`docs/posts/launch-checklist.md`).

## [0.3.0] - 2026-07-10

### Added

- **DB-audit parser** (`db_audit`) — vendor-agnostic database audit logs → OCSF Datastore Activity (6005), activity_id 5 for GRANT/REVOKE/ALTER. Un-dormants the `bank_db_priv_esc` rule, which matched a class no parser emitted.
- **Windows account-change coverage** — `windows_eventlog` parser extended to EventIDs 4720/4722/4726/4728/4732 (Account Change, class 3003), with acting admin in `actor.user` and target account in `unmapped.target_user`.
- **Password-spray rule** (`common_password_spray.yml`) — one account failing auth from ≥8 distinct source IPs (inverse of brute-force).
- **Privileged-group grant rule** (`common_priv_grant.yml`) — single-shot on Account Change activity 5.
- **After-hours privileged-logon rule** (`common_after_hours_admin.yml`) — Windows 4672 special-privilege assignment (class 1002 activity 2) outside a configurable business-hours window.
- **Rule grammar: comparison operators + allowlists + time-of-day** — `gt/gte/lt/lte/ne` operators, a `not_in: <allowlist>` suppression clause (`contracts/allowlists/*.yml`, CIDR + exact match), and an `outside_hours` time-of-day/day-of-week predicate (with `tz_offset_minutes` and midnight-wrapping windows) in the boolean evaluator. Operators fail closed on malformed input; a missing/malformed allowlist *file* fails open on the rule (keeps firing) but closed on suppression (never suppresses). Grammar documented in `contracts/sigma-convention.md`.
- **Rule prefilter** — the detector buckets rules by their `class_uid` equality selection and only evaluates candidate rules per event, replacing the O(rules×events) linear scan. Alert-firing behavior verified byte-identical before/after.
- **Anti-dormancy guardrail** (`tools/check_rule_producers.py`, in `run_all_tests.sh`) — proves each rule's equality selections/`group_by`/`distinct_field` are satisfiable by an actual (path, value) pair some registered parser emits against a real fixture.
- **Detection coverage map** (`contracts/detection-coverage.md`) — ground truth of OCSF classes emitted by shipped parsers vs. rule coverage.
- **Triage workflow (v0.3 C1)** — status + analyst note per alert: new WS-3 triage HTTP API (`GET/POST /alerts/{id}/triage`, `TRIAGE_PORT` default 8013), `find_alert()` cross-index lookup in both storage backends, dashboard status dropdown + note field wired via a same-origin `/api/triage` nginx path. Triage field is OCSF-additive with tolerant-reader defaults.
- **RedisBus test parity** — `services/shared/test_runner.py` parametrized so the full MemoryBus behavioral suite also runs against RedisBus in CI's redis-integration job.

### Fixed

- **Prefilter mis-bucketing of multi-class rules** — the detector bucketed a rule under the *first* selection's `class_uid`, so a rule spanning classes (e.g. `(class 3002) OR (class 4001)`) was never evaluated for the second class's events: a silent missed detection. Bucketing now probes the condition with the real T4 parser and only buckets under X when class X is provably *necessary* for any match (`a and b` with classless `b` stays bucketed; `a or b`, multi-class OR, and negations fall back to the always-evaluated catch-all). All 8 shipped rules keep their exact buckets — no shipped rule was affected; the bug bit only contributor-style multi-class rules.
- **Triage API lost-update race (single-replica)** — concurrent `POST /alerts/{id}/triage` to the same alert could silently drop one update: the read-modify-write over `ThreadingHTTPServer`'s one-thread-per-request model had no lock. Serialized the critical section with a process-wide write lock (triage writes are rare/cheap; GETs and writes to other alerts are unaffected).
- **Triage API lost-update race (multi-replica)** — an in-process lock can't serialize two *separate* ws3 replicas racing on a shared OpenSearch cluster. Added a second OCC layer: `find_alert_versioned()` retrieves `_seq_no`/`_primary_term` from OpenSearch; `index_cas()` writes with `?if_seq_no=N&if_primary_term=M` — a stale write gets HTTP 409 → the retry loop re-reads the fresh doc and re-applies (bounded at `_CAS_MAX_RETRIES=5`; exhaustion surfaces as an honest 409 to the client, never a silent drop). CAS wire format unit-tested via fake transport (`test_storage_cas.py`); MemoryStore gets a matching real version counter so tests and single-replica use the same interface.
- **Triage API note-clearing bug** — a status-only update unconditionally overwrote `note` to `""`, silently wiping an existing analyst note. `note` is now a true partial update: absent from the body → preserved; present as `""` → deliberately cleared (a distinct, intentional action).
- **WS-6 inventory upsert race** — the `SELECT`-then-`INSERT` in `InventoryStore.upsert` was not atomic; two concurrent observations of the same new MAC both saw no row and both inserted, the second hitting the primary key with an `IntegrityError` surfaced as a 500. Serialized the read-modify-write with an in-process lock (concurrency regression test added).
- Dashboard `renderGlobal()` called async `getAlerts()` without `await`, so live-alert rendering operated on a Promise and threw in the browser — silently broken since live alerts shipped.
- `storage/opensearch.py` used `urllib.parse.quote()` without importing `urllib.parse` — the first real OpenSearch `index()` call would have raised `AttributeError`.
- `storage/opensearch.py::find_alert()` returned an empty dict on a hit with missing/empty `_source`; a triage update on such a hit re-indexed only the triage field and wiped the alert's original fields. Now returns `None` (treated as not-found).
- Runner worker called `bus.consume()` with the default 5 s Redis `block_ms`, leaving it deaf to a shutdown set mid-block so `serve()`'s worker join could time out (CI `redis-integration` hang). Now bounded by a `consume_block_ms` (default 1 s) so shutdown latency stays under the join timeout.

### CI

- Added `.gitleaks.toml` allowlisting canonical-UUID values so rule/entity identifiers (`contracts/rules/*.yml` ids and their test constants) don't trip the `generic-api-key` heuristic. Default ruleset otherwise unchanged; real (non-UUID-shaped) secrets are still detected.

### Added (v0.3 A5 — event enrichment)

- **Offline event enrichment** (`services/ws2-normalization/enrichment/`) — a WS-2 post-normalize stage that adds OCSF-additive context to events from local data files only (no external calls; air-gap-safe): `src_endpoint.reputation` (score + categories) from a local IOC list (`contracts/enrichment/ioc.yml`, exact-IP and CIDR, longest-prefix match) and `src_endpoint.location` (country) from a local CIDR→country map (`contracts/enrichment/geoip.yml`, a lightweight stand-in for a full GeoIP DB, with `INTERNAL` tagging for RFC1918). Additive and fail-open: it never overwrites a parser-set field, and a missing/malformed data file, bad IP, or any error leaves the event untouched and flowing — nothing hard-depends on these fields (tolerant readers). Enriched events still validate against Contract A. Wired into `normalize_one` (parse → enrich → validate). Enriched fields added to the OpenSearch event mappings (common/bank/dc) so they're queryable. Unblocks reputation- and geo-keyed detection rules (a follow-up; no rule consumes these fields yet, so alert behavior is unchanged). 12 unit tests.

### Added (v0.3 B4 — rule validation gate)

- **`tools/validate_rules.py`** — a contributor-facing static validator for `contracts/rules/*.yml`, wired into `run_all_tests.sh`/CI. Reuses the real WS-4 engine's tokenizer/parser and operator set (so "valid" means exactly "the runtime will evaluate this") to check: schema (title, canonical-UUID id, level enum, `siem.score_weight` bounds, stateful window/threshold pairing), that the `condition` parses under the T4 evaluator and references only defined selections, that every selection operator is one the engine implements (unknown operators rejected, not silently fail-closed at runtime), that `not_in` allowlists and `outside_hours` windows are well-formed and reference existing files, and that rule ids are unique. Complements the anti-dormancy `check_rule_producers.py`. 20 unit tests (`tools/test_validate_rules.py`) — every check has an adversarial reject case.

### Added (v0.3 B2 — backpressure)

- **Ingest-edge shedding** — `SyslogUDPServer` now sheds excess datagrams via a token bucket (`SYSLOG_MAX_EVENTS_PER_SEC`, default 2000/s) before they ever reach the bus, rather than letting an unbounded flood grow the Redis stream toward OOM. UDP is connectionless, so shedding (not blocking) is the only lever at this edge; the shed-warning log is itself throttled to 1/sec so a flood can't become a logging DoS.
- **Stream-depth monitoring** — `Bus.depth(topic)` on both backends; `services/ws1-collectors/main.py` runs a background watchdog logging a warning when `raw.events` depth crosses `RAW_EVENTS_DEPTH_WARN` (default 100000). Monitoring-only — the hard cap is the ingest-edge shedding above, not this watchdog.
- No mid-pipeline `MAXLEN` trimming was added or is planned — trimming would silently drop unconsumed events, an audit-completeness violation for a bank.
- **Zero-loss-under-flood fallback (opt-in)** — `services/ws1-collectors/collectors/spool.py`'s `BoundedSpool`: a FIFO, byte-capped, disk-backed JSONL queue. A shed or produce-failed datagram is spooled instead of lost when `SYSLOG_SPOOL_PATH` is set (`SYSLOG_SPOOL_MAX_BYTES`, default 64 MiB); a background thread replays it into the bus in order once capacity/connectivity returns. Still bounded — once the spool itself is full, the event is truly lost, but distinctly counted (`events_lost`) rather than silently merged into the plain shed counter. Disabled by default.

## [0.2.0] - 2026-07-01

### Added

- **Generic syslog parser** (`generic_syslog`) — RFC 3164 syslog lines (with or without `<PRI>`) → OCSF, with PRI-severity mapping. Covers sources that don't match a product-specific parser.
- **Windows Event Log parser** (`windows_eventlog`) — broad coverage of security-relevant EventIDs (4624 logon, 4634/4647 logoff, 4688 process creation, 4672 special privileges) → OCSF. Complements the existing Active Directory 4625 parser without overlap.
- **Port-scan detection rule** — fires when one source IP hits ≥15 distinct DENIED destination ports within 60s (OCSF Network Activity, activity_id 6). Restricted to denies for precision; open-port scans are intentionally out of scope.
- **Lateral-movement detection rule** — fires when one account successfully authenticates to ≥5 distinct destination hosts within 300s.
- **Distinct-count windowing** — new `hit_distinct()` on both the deque (single-replica) and Redis (multi-replica, sorted-set) window counters, so rules can threshold on the number of *distinct* field values in a window, not just the event count. Rules opt in via `siem.distinct_field` in YAML.
- **Real local-LLM triage (Ollama)** — WS-5 now calls a local Ollama model (`OLLAMA_URL`/`OLLAMA_MODEL`) for alert triage, returning a structured verdict, and degrades gracefully to the passthrough stub when Ollama is unset, unreachable, or returns malformed output. The acceptance test still runs stub-only with zero infra.
- **Real syslog UDP listener (WS-1)** — collectors now accept live syslog datagrams (`SYSLOG_UDP_HOST`/`SYSLOG_UDP_PORT`, default `0.0.0.0:5514`, now published in `docker-compose.yml`) and feed them into `raw.events` for the generic syslog parser, alongside the existing mock collection path.

### Fixed

- Windows parser mapped the logon source and destination host to the same field, leaving the lateral-movement rule unable to ever fire on real data; auth events now correctly split `src_endpoint` (logon origin) from `dst_endpoint.hostname` (target host).
- Cisco ASA parser dropped both endpoints on `denied from IP/port to IP/port`-style deny messages (106001/106006/106015), making the port-scan rule blind to that message family; endpoint extraction now covers `src/dst`, `for/to`, and `from/to` syntaxes.

### Security

- Documented the two new v0.2 attack surfaces in `SECURITY.md`: the syslog UDP listener is unauthenticated/spoofable by protocol design (keep it on a trusted network segment), and LLM triage output is advisory and enum-constrained but not immune to prompt injection.
- Capped the Ollama HTTP response read at 1 MiB to bound memory use against a runaway/hostile local response.

### Verified live (2026-07-01)

Full Docker stack (Docker Desktop 4.80.0 / engine 29.6.1): a real UDP syslog packet sent from the host to the newly-published `5514/udp` port was received by the container's live listener and indexed; 15 Cisco ASA denies to distinct ports fired the port-scan rule; 5 Windows 4624 logons to distinct hosts fired the lateral-movement rule; the existing brute-force rule fired unaffected. All three produced a rule alert AND a WS-5 AI triage verdict (`StubLLM`, since no `OLLAMA_URL` was configured for this run — confirming the documented fallback path), and all three rendered live in the dashboard via `GET /api/alerts`.

## [0.1.0] - 2026-06-30

### Added

- **Full detection pipeline** — end-to-end flow: collect → normalize (OCSF) → detect → index → dashboard. Every stage is independently testable and wired together in a single `docker compose up`.

- **4 log source parsers** — Linux SSH (`/var/log/auth.log`), Cisco ASA syslog, Windows Active Directory EventID 4625 (failed logon), and VMware vSphere. Each parser emits a typed OCSF `Authentication` event.

- **Brute-force detection rule** — fires when a single IP accumulates 10 failed authentications within a 60-second window. Threshold and window are YAML-configurable; no code change required to tune sensitivity.

- **Contract-first architecture** — 7 machine-readable contracts (OCSF event schemas, OpenAPI specs for internal HTTP surfaces, Sigma rule schema) committed alongside code. Contracts are the source of truth; implementations are verified against them in CI.

- **Shared message bus abstraction** — a single `Bus` interface with two concrete backends: an in-memory implementation for unit and acceptance tests (zero infrastructure), and a Redis Streams implementation for production. Services never import a backend directly.

- **Shared runner** — common event-loop component used by every service. Provides ack-after-handler semantics, configurable redelivery on failure, a dead-letter queue for poison messages, and a `/health` HTTP endpoint that CI and Docker health checks hit.

- **Deterministic alert IDs (T7)** — alert IDs are derived from a stable hash of the triggering evidence. Re-processing the same log stream produces identical IDs, making the pipeline idempotent under at-least-once delivery.

- **Global window counter (T6)** — sliding-window counts are stored in Redis sorted sets (`ZCOUNT`). All replicas share a single counter, so horizontal scaling does not split detection windows or cause missed alerts.

- **Zero-infrastructure acceptance test (`make e2e`)** — the full pipeline (parse → detect → index) runs in-process with the in-memory bus. No Docker, no Redis, no OpenSearch required locally. The same test is the CI gate.

- **Live dashboard** — a browser-based UI served by nginx, which also acts as a reverse proxy to OpenSearch. No CORS configuration needed; the browser talks only to nginx.

- **Auto-feeder (devkit-feeder)** — a companion container that injects a synthetic brute-force log sequence on `docker compose up`. A real alert appears in the dashboard within seconds of the stack starting, with no manual curl commands.

- **Secret scanning in CI** — gitleaks runs on every push and pull request. Any credential committed by mistake blocks the build before it reaches reviewers.

- **Apache-2.0 license** — permissive license; use in commercial products, fork freely.

[Unreleased]: https://github.com/supermhel/fengarde/compare/v0.13.0...HEAD
[0.13.0]: https://github.com/supermhel/fengarde/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/supermhel/fengarde/compare/v0.11.3...v0.12.0
[0.11.3]: https://github.com/supermhel/fengarde/compare/v0.11.2...v0.11.3
[0.11.2]: https://github.com/supermhel/fengarde/compare/v0.11.1...v0.11.2
[0.11.1]: https://github.com/supermhel/fengarde/compare/v0.11.0...v0.11.1
[0.1.0]: https://github.com/supermhel/fengarde/releases/tag/v0.1.0
