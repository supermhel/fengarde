---
date: 2026-12-16
area: [evidence]
prs: []
claims: [evidence-tamper-evident, sealing-core, try-verify-evidence, cap-evidence-package]
---
# ADR-013 WP-4: evidence package v2 and fengarde-verify v2

`GET /incidents/{id}/evidence` builds `fengarde.evidence-package.v2`: each alert and event block carries a
seal status, sealed blocks carry an inclusion proof against a WS-10 checkpoint that WS-3 reads from the
sealer's tiles through a read-only mount, and a manifest block covers the envelope and every seal.
`fengarde-verify --trusted-key HEX` checks the checkpoint signature and every proof offline. The deviations
from the ADR text (strict keys, manifest outside `package_id`, 409 on mismatch, receipts in OpenSearch) are
in ADR-013's WP-4 note.

| Item | Evidence | Level |
|---|---|---|
| Fresh package verifies; flipped leaf, wrong proof, bad signature, changed root, missing checkpoint, unpinned key each fail, also after a full re-hash | `services/ws3-indexer/test_evidence_v2.py` | PROVEN (zero infra, real WS-3 and WS-10) |
| A stored document changed after sealing reads mismatch; the route answers 409 naming the block | `test_evidence_v2.py` | PROVEN (zero infra) |
| A rollback to an earlier sealed version reads superseded (CLI exit 3) in the package WS-3 builds | `test_evidence_v2.py` | PROVEN (zero infra) |
| With a pinned key: pending and unsealed blocks fail unless `--allow-unsealed`; a v1 package fails; a malformed seal status fails without raising (review of #335, F1, F2, F4) | `test_evidence_v2.py` | PROVEN (zero infra) |
| Each check is needed: removing it by a source mutation makes its test fail | `test_evidence_v2.py` (in-test mutants) and a ten-mutant sweep over the real files | PROVEN |
| Forged receipts and checkpoints in OpenSearch are not cited | `test_evidence_v2.py` | PROVEN (zero infra) |
| v1 packages still verify as v1 | `tools/test_verify_evidence.py`, committed v1 sample | PROVEN |
| A document changed with all its receipts deleted | reads unsealed: fails with a pinned key, passes listed under `--allow-unsealed` | KNOWN LIMIT (pinned) |
| A rollback with the newer receipt deleted, or a superseded block relabelled sealed in the file | reads sealed (superseded is not signed) | KNOWN LIMIT (pinned) |
| Incident and graph blocks sealed | WS-3 publishes no leaves for them | NOT BUILT |
| Consistency proof against a later checkpoint, signed revocation list, missing-events leaf split | none | NOT BUILT |
| The path on a live stack (`seal-log` mounted read-only into ws3) | none | NOT TESTED |

Owner decisions on #335: strict keys and the manifest outside `package_id` accepted; the 409 stays, worded
"changed after sealing, or seal receipt pending; retry later" in the API and the console (EN and DE).

Next: an ADR-013 amendment, a WS-10 per-document index (latest leaf, plus hashes received but not yet
checkpointed), so the API answers "pending" only when WS-10 confirms it and anything else stays a 409 for
tampering; the signed checkpoint committing to each document's latest version for offline files;
`fengarde-verify --later-checkpoint`; a live run of the sealing path.
