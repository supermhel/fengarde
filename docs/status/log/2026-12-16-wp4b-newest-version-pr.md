---
date: 2026-12-16
area: [evidence]
prs: [340]
claims: [evidence-tamper-evident, sealing-core, try-verify-evidence, cap-evidence-package]
supersedes: 2026-12-16-wp4-evidence-v2-pr
---
# ADR-013 Amendment 1 / WP-4b (newest version signed, package v3) merged in PR #340

WS-10's checkpoints now sign a per-document map, and evidence package v3 carries a map lookup per sealed
block. With a pinned key, `fengarde-verify` proves a sealed alert or event block is the newest version of
its document as of the signed checkpoint, for leaves at or above `map_from`. A superseded block relabelled
sealed fails, and a rollback reads superseded even with its newer receipt deleted. A block below `map_from`
is not proven newest and fails with a pinned key unless `--allow-unsealed`. A leaf is below `map_from` when
the log was sealed before WP-4b, or its `inputs.log` was lost before the first v2 checkpoint and the index
restarted (after one, a missing `inputs.log` is refused at open); the opt-in `seal_catchup` repairs both,
gap-free. It cannot repair a forward gap, a leaf appended without a storable input; no production path
appends one (`seal.leaves` refuses such a leaf), only the library call `Sealer.append` with an opaque input.
Limits as in claim `evidence-tamper-evident`: incident and graph blocks
are not sealed, the seal log is local and not write-once (the host admin is not covered), no live-stack run,
and `map.bin` grows about 816 MB a day at the measured rate, so map compaction comes before any release
(owner decision 2026-12-16). Evidence: `services/ws3-indexer/test_evidence_v2.py`,
`services/ws10-sealer/test_seal_index.py`.

The SSOT `evidence` row this entry replaces, as it read before PR #340:

| Evidence package and sealing (`evidence`) | Package v2: with a pinned key, `fengarde-verify` detects a stored alert or event changed after sealing (sealed blocks only; superseded is unsigned, so sealed means a recorded version, not the newest). Sealing is proven zero-infra; incident and graph blocks are unsealed; no live-stack run yet. | `why-evidence`, `try-verify-evidence`, `cap-evidence-package`, `sealing-core`, `evidence-tamper-evident` | 2026-12-16, PR #335 | [2026-12-16-wp4-evidence-v2-pr](docs/status/log/2026-12-16-wp4-evidence-v2-pr.md); 12 entries |
