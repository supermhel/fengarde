# Reproducing FENGARDE's results yourself

This page is for someone who does not want to take the project's word for anything. Each section is a
check you can run on your own machine, what a pass shows, and what it does not show. None of it needs
an account, a key or the maintainer.

> **Snapshot, 2026-12-02.** Written against `main` at `c73bc968`. Latest release then: **v0.12.0**
> (2026-11-19), with release assets `fengarde-v0.12.0.tar.gz`, `.tar.gz.bundle` and `.tar.gz.intoto.jsonl`.
> Numbers quoted below are from that snapshot; the commands give you today's. Section 1 was updated on
> 2026-12-08 for **v0.13.0** (2026-12-08), which has the same three asset names with `v0.13.0`.

Before you start: Python 3.11 or newer and a clone.

```sh
git clone https://github.com/supermhel/fengarde.git && cd fengarde
python3 -m venv .venv && . .venv/bin/activate   # Windows: python -m venv .venv && .venv\Scripts\activate
pip install -e .                                 # installs PyYAML and the fengarde-demo / fengarde-verify commands
```

On Windows, use `python` where this page says `python3`, and `make PYTHON=python ...` for make targets.

## 1. Verify a release: signatures and SLSA provenance

Releases from **v0.11.3** on are signed keylessly with Sigstore cosign and carry SLSA provenance. The
authoritative commands, the identity they pin and the scope notes are in
[SECURITY.md, "Verifying release artifacts"](../../SECURITY.md#verifying-release-artifacts). In short, with
[cosign](https://github.com/sigstore/cosign) v2 or later and the three files downloaded from the
[release page](https://github.com/supermhel/fengarde/releases):

```sh
V=v0.13.0
# the source tarball and its signature bundle
cosign verify-blob --bundle fengarde-$V.tar.gz.bundle \
  --certificate-identity "https://github.com/supermhel/fengarde/.github/workflows/release.yml@refs/tags/$V" \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  fengarde-$V.tar.gz
# the SLSA provenance, against the same tarball
cosign verify-blob-attestation --bundle fengarde-$V.tar.gz.intoto.jsonl --type slsaprovenance \
  --certificate-identity-regexp '^https://github.com/slsa-framework/slsa-github-generator/\.github/workflows/generator_generic_slsa3\.yml@refs/tags/v2\.1\.0$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --certificate-github-workflow-repository supermhel/fengarde \
  --certificate-github-workflow-ref "refs/tags/$V" \
  fengarde-$V.tar.gz
```

Both checks are pinned to this repository and to the tag in `$V`: a file signed for another tag, or a provenance
made by another repository with the same SLSA generator, fails.

SECURITY.md also shows how to verify a service image (`cosign verify ghcr.io/supermhel/fengarde-<service>:<VERSION>`)
and how to compare an image digest with the provenance subjects. With cosign 2.4.x add
`--new-bundle-format`.

- **A pass shows** the file you downloaded is byte for byte what this repository's release workflow built and
  signed for that tag.
- **It does not show** that the code is correct or free of vulnerabilities.
- **Who checked it:** CI, started by hand. v0.13.0 was verified on 2026-12-08 by
  [run 48035839289](https://github.com/supermhel/fengarde/actions/runs/48035839289), a manual
  (`workflow_dispatch`) run of the
  [Verify release workflow](https://github.com/supermhel/fengarde/actions/workflows/verify-release.yml)
  (`.github/workflows/verify-release.yml`; cosign v3.1.5), with the commands above pinned to v0.13.0:
  - tarball bundle and SLSA provenance `Verified OK`;
  - the provenance's `configSource` names this repository at `refs/tags/v0.13.0` and
    `.github/workflows/release.yml`;
  - all 10 service images verified, each digest found in the provenance;
  - four negative controls (the provenance or the tarball checked against another repository or another tag)
    rejected with cosign's identity-mismatch error.

  It was started by hand because the automatic trigger did not fire: the `workflow_run` trigger then in place
  started no run for the v0.13.0 tag push. The release workflow now calls the check as its last job on a tag
  push, and on pull requests that edit either workflow `.github/workflows/verify-release-selftest.yml` makes the
  same call against the latest release; only the release job's own `needs:` and `if:` are untested until the next
  tag. On #292 that self-test passed against v0.13.0 on 2026-12-08:
  [run 48052586545](https://github.com/supermhel/fengarde/actions/runs/48052586545).
  GitHub keeps run logs for 90 days. v0.11.0 to v0.11.2 do not verify as written (scope note in SECURITY.md).

## 2. Rerun the one-minute path

```sh
fengarde-demo                  # or: python3 tools/fengarde_demo.py
```

It ends with `[OK] raw lines -> OCSF -> 2 tactics -> incident -> evidence package built and hash-verified ->
NIS2 draft DE+EN`. 32 synthetic raw lines go through the real WS-2, WS-4, WS-5 (offline stub), WS-8 and
WS-3 code on an in-memory bus, in a few seconds, with no Docker. To see that each stage is really checked,
run the stage test, which skips each stage in turn and expects a failure naming it:

```sh
python3 tools/test_fengarde_demo.py
```

- **Shows:** the chain from raw line to NIS2 draft runs, end to end, on the real service code.
- **Does not show:** behaviour on real data (input is written by the script), a real model (the stub
  answers), or anything about scale.

## 3. Check the claim register

Every public claim in the README has a row in [CLAIMS.md](../CLAIMS.md) with a status (PASS, FAIL,
INSUFFICIENT, NOT TESTED, AHEAD-OF-EVIDENCE), evidence and an exit condition. The source is
[`docs/claims.yml`](../claims.yml).

```sh
python3 tools/claims.py --check     # every README claim has a row, quotes still match, evidence files exist
python3 tools/check_counts.py       # README and page counts match contracts/rules and the parser registry
```

- **Shows:** the register is complete for the claim anchors of the README and the claim pages and has not drifted from the wording.
- **Does not show:** that a PASS row is true. Read the row's evidence and run its `cmd`; that is the check.
  Rows marked FAIL, INSUFFICIENT or AHEAD-OF-EVIDENCE are the project saying where it falls short.

## 4. Rerun the evaluation scorecard

[`eval/SCORECARD.md`](../../eval/SCORECARD.md) is generated from the gate's own JSON artifacts, never typed in.
To regenerate it from scratch and compare with the committed card:

```sh
make scorecard-run     # = python3 tools/generate_scorecard.py --run --check, then --lint-docs
```

It takes several minutes and writes under `eval/*/out/` and `eval/twin/report.latest.json`; do not run it at the same time as `make test`.
`--check` fails if anything in your fresh render differs from the committed file.

- **Shows:** the committed numbers are what the harness produces at this commit.
- **Does not show:** detection quality on real traffic. The harness runs builder-authored synthetic
  storylines (the "digital twin"); the card's own "How to read this card" section lists each metric's blind spot.

## 5. Rerun the causal-link gate

FENGARDE calls a link between two alerts "causal" only under ADR-012
([`docs/design/adr/012-causal-evidence-keys.md`](../design/adr/012-causal-evidence-keys.md)): a source-assigned key
(Sysmon process tree, Suricata/Zeek flow), observed scope, forward order. The gate grades the real
pipeline on the keyed storylines and must be able to say no:

```sh
python3 eval/twin/test_causal_gate_wiring.py
```

It checks that the graded links are the pipeline's own output, that the controls (key shuffle, key forge,
mirror, swap, shift by one hour) hold on the real storylines, and that each control goes red on a planted
mutant. The current numbers and their limits are in claim rows `causal-key-linked` and `why-evidence`
in [CLAIMS.md](../CLAIMS.md).

- **Shows:** on the synthetic keyed storylines, the links the pipeline calls causal are the ones the
  scenario author keyed, and order manipulations are caught.
- **Does not show:** the same on real captures. That was measured apart from this command: a
  [Windows and a network recording in our own lab](../reports/windows-recording-2026-12-25.md) pass the gate together
  (82 of 82 process links and 36 of 36 network links, made-up attacks, not independent, sender token set by the grader). Only the files of the
  [network half](../reports/network-recording-2026-12.md) are public, with a command to grade it again.

## 6. Check an evidence package with the offline verifier

```sh
fengarde-demo --evidence-out pkg.json
fengarde-verify pkg.json
fengarde-verify fixtures/evidence/sample-evidence-package.json   # committed synthetic sample
```

[`tools/verify_evidence.py`](../../tools/verify_evidence.py) recomputes every block hash, every link, the chain
head and the package id, with no stack and no network, and names the block that fails. Try it: change one
character inside the `content` of any block in `pkg.json` and run it again; it fails and names that block.
The test that does exactly this is [`tools/test_verify_evidence.py`](../../tools/test_verify_evidence.py). A
package from a running stack comes from `GET /incidents/{id}/evidence`.

- **Shows:** the chained blocks (incident, alerts, events, graph) are consistent with their hash chain, so
  an edit to any of them after export is caught and named.
- **Does not show:** in a v1 package such as the committed sample, anything about the fields no hash
  covers. There the top-level `tenant_id`,
  `primary_alert_id`, `built_at_ms` and `provenance`, any extra top-level key and any extra key added
  inside a block can be edited and the file still passes; treat them as unverified (the test pins this
  as a known limit). In a v2 or v3 package, such as `pkg.json` above, editing them fails. Nor does it
  show that the stored alerts and events are the ones originally
  ingested. See limitations.

### Checking an evidence package offline

This subsection was in the README's Quickstart until 2026-12-16, when the README was shortened;
the wording is unchanged except the list of what a PASS does not cover, corrected 2026-12-25 for
packages newer than v1.

```sh
fengarde-demo --evidence-out pkg.json        # or: curl the console's GET /incidents/{id}/evidence > pkg.json
fengarde-verify pkg.json                     # or: python tools/verify_evidence.py pkg.json
fengarde-verify fixtures/evidence/sample-evidence-package.json   # committed synthetic sample
```

[`tools/verify_evidence.py`](../../tools/verify_evidence.py) runs WS-3's own `verify_evidence_package()` on the
file, with no stack, network or service config (it loads one standard-library-only module). It prints
`PASS`, or one line per failure naming the block (exit 1); a test flips one byte of the sample and
expects the failure ([`tools/test_verify_evidence.py`](../../tools/test_verify_evidence.py)).

What a PASS covers: the chained blocks (the incident, its alerts, their events and the graph). Their
content hashes, `prev_hash` links, the chain head, the block count and the `package_id` all recompute,
so an edit to any of those blocks after export is caught and named.

What a PASS does **not** cover:

- **Fields no hash covers, in a v1 package** (the committed sample). The top-level `tenant_id`,
  `primary_alert_id`, `built_at_ms` and
  `provenance` (the alert-to-event join list), any extra top-level key, and any extra key added inside
  a block can be edited and the file still passes. Treat them as unverified. The test pins this as a
  known limit of v1. Since v2 (ADR-013 WP-4) a manifest block hashes them all and an unknown key fails.
- **The store.** The package is rebuilt from the store on each request, so without `--trusted-key` a
  changed store, or blocks re-hashed end to end, gives a package that also passes.
  It does not show that the alerts and events are the ones originally ingested. The signed seal of alert and
  event blocks is checked only with `--trusted-key` (see Limitations); an anchor outside the
  deployment is not built.

## Limitations

Read these before you quote a result.

- **Synthetic data.** The one-minute path, the twin storylines, the scorecard and the causal-link gate
  all run on data written by the project. No number on this page comes from real production traffic;
  [SSOT.md](../../SSOT.md) says which fixtures are real captures and which are derived.
- **Laptop-scale capacity.** Throughput was measured on one contended laptop, on GitHub-hosted
  4-vCPU CI runners and on a shared 4-vCPU cloud machine (idle inside the guest, physical host
  unknown), never on server hardware. On that cloud machine the live stack with 60 rules and evidence
  sealing held 100 events/s for 12 minutes with three detection replicas and one WS-2, in all five runs, and did not
  hold 500 with two WS-2 in any of seven runs (370 to 498 stored a second), OpenSearch without its memory lock. Those are runs on five commits, the
  newest `7dadc7e4` of 2026-12-31; code merged after a run is not in it. On the laptop (Intel
  i5-8365U, 8 vCPU, 7.9 GB Docker VM): about 150 events/s for 12 minutes with one detection replica (event-path lag flat only for the
  first 6 minutes, so not a flat hold), 100
  events/s sustained with three. On the CI runners (two WS-2 and three detection replicas), one run
  held its whole 100-800 events/s ramp, the other held through 1,200 events/s and not at 1,600, and a
  12-minute soak at 500 events/s held on both. Nothing is extrapolated to other hardware; see
  [`docs/guides/sizing.md`](sizing.md) and [`benchmark/loadtest.md`](../../benchmark/loadtest.md).
- **Evidence is rebuilt, not sealed as a whole: only sealed blocks are checked against the seal.** The evidence package is built
  from the store on each request. Since ADR-013 WP-4 it is v2, and v3 once the sealer has signed its
  per-document map: each alert and event block that WS-10 has
  sealed carries an inclusion proof against a signed checkpoint, and a manifest block covers the
  top-level metadata. `fengarde-verify --trusted-key HEX` then detects a change made to a sealed alert or
  event after sealing. Claim row `evidence-tamper-evident` is PASS for sealed blocks against a pinned
  key; it is gate-tested, and on a live stack it ran only by hand
  ([2026-12-24](../reports/sealer-upgrade-live-2026-12-24.md): every alert block sealed, no document was changed there), not in CI. Without `--trusted-key`, and for v1 packages such as the
  committed sample, a PASS still means only "the blocks are consistent with their chain". Incident and
  graph blocks are not sealed, the seal log is local rather than write-once (the host admin is not
  covered), a document changed together with all its receipts deleted reads unsealed where that signed map does not
  hold the document (a pinned key fails it unless `--allow-unsealed` is given), and in a v2 package
  superseded is not signed: whoever holds the file can relabel
  a rolled-back block sealed, so there sealed means a version FENGARDE recorded, not the newest one. A v3
  package proves the newest version as of its checkpoint; a pinned key fails a sealed block without that
  proof, unless `--allow-unsealed` is given.
- **Stub AI in the demos.** The one-minute path and the twin use the deterministic offline stub, not a
  model. A model's verdict needs a local Ollama (`OLLAMA_URL`), and all four models measured miss the quality bar
  ([RESULTS.md](../../eval/llm_triage/RESULTS.md)).
- **The console on the project page runs on a recording** of a lab run (plus a generated, synthetic
  AI-to-OT chain), not on live data. The site's counts and rule list are generated from the repository
  by `tools/build_site.py` and checked in the gate (claim row `page-rule-count`, PASS).
- **Signatures are about artifacts, not correctness** (section 1).

## Report what you found

A result that contradicts a claim, or confirms one, is worth an issue:
[open one here](https://github.com/supermhel/fengarde/issues/new/choose) and name the claim row and the
exact commands you ran. Say whether only you have run it: the maintainer then labels the issue
`author-verified`, and the label comes off when someone else posts a rerun. A security problem goes to [SECURITY.md](../../SECURITY.md),
never a public issue.
