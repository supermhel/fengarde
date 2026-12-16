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
sealed fails, and a rollback reads superseded even with its newer receipt deleted. Below `map_from` (logs
sealed before WP-4b, until the opt-in `seal_catchup` runs) a block is not proven newest and fails with a
pinned key unless `--allow-unsealed`. Limits as in claim `evidence-tamper-evident`: incident and graph blocks
are not sealed, the seal log is local and not write-once (the host admin is not covered), no live-stack run,
and `map.bin` grows about 816 MB a day at the measured rate, so map compaction comes before any release
(owner decision 2026-12-16). Evidence: `services/ws3-indexer/test_evidence_v2.py`,
`services/ws10-sealer/test_seal_index.py`, external review `review-340` (approved after fixes M1, L1, L2).

The SSOT `evidence` row this entry replaces, as it read before PR #340:

| Evidence package and sealing (`evidence`) | Package v2: with a pinned key, `fengarde-verify` detects a stored alert or event changed after sealing (sealed blocks only; superseded is unsigned, so sealed means a recorded version, not the newest). Sealing is proven zero-infra; incident and graph blocks are unsealed; no live-stack run yet. | `why-evidence`, `try-verify-evidence`, `cap-evidence-package`, `sealing-core`, `evidence-tamper-evident` | 2026-12-16, PR #335 | [2026-12-16-wp4-evidence-v2-pr](docs/status/log/2026-12-16-wp4-evidence-v2-pr.md); 12 entries |
