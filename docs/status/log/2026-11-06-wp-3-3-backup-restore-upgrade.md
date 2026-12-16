---
date: 2026-11-06
area: [pipeline-core]
prs: []
migrated: true
---
# WP-3.3 backup/restore/upgrade (2026-11-06, branch wp/3.3-backup-restore)

Moved verbatim from `SSOT.md` section 1 (old line 50) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **WP-3.3 backup/restore/upgrade (2026-11-06, branch `wp/3.3-backup-restore`)** | `tools/backup.py` covered only the RBAC DB + contracts; the other host-only non-Docker stores (WS-6 inventory API-key sqlite — `INVENTORY_KEYSTORE_DB`/`--keystore-db`, hot `.backup()` like RBAC, `:memory:` skipped — and the WS-3 audit JSONL — `FENGARDE_AUDIT_LOG`/`--audit-log`) were absent from backups, so an upgrade/rollback could not restore them. Fix: both now bundle with the same fail-closed discipline (an explicitly configured store whose path is missing refuses the archive). Test (`tools/test_backup_restore.py`, fast tier): one archive carries RBAC + keystore + audit + contracts; every store is then MUTATED in place (user deleted, key revoked, lines appended) and the restore returns the ORIGINAL state (byte-identical audit, key verifies, user row back) — zero-infra, no Docker. Docs: new `docs/guides/upgrade.md` — per-release upgrade/migration-note convention (each CHANGELOG release section documents its own upgrade contract), standard no-migration upgrade procedure, migration-release guidance, and a two-layer documented rollback (image-tag rollback for functional failures; backup-then-restore for data). Honest boundary restated: events/alerts live in OpenSearch, NOT in the archive — that needs OpenSearch's native snapshot API. **Review-fix status (PR #167):** backup also covers `INVENTORY_DB` (keystore default), WS-1 spools and plugin rule dirs when configured; WAL sidecars, audit lock and `%` paths fixed with regression tests; OpenSearch, Redis and the GeoIP map are explicitly out of scope; the Docker-volume extraction steps in `docs/guides/upgrade.md` are UNTESTED (no compose run). Restore already verified every manifest sha256 before writing, refused overwrites without --force, and rejected traversal/symlink-escape members (previous M4.6 tests). |
