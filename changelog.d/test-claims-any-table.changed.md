- Claim register: `tools/claims.py --check` now reads every table in `README.md`, `SSOT.md` and `docs/guides/`, not
  only tables with one of five known headers. That covers indented tables, tables in lists and quotes, HTML tables
  and escaped pipes; a table in a code block is not a claim. A table needs a row in `docs/claims.yml` or an entry,
  with the reason, in its new `tables_without_claim` list. An unknown table fails with its line, its name and what
  to do. The row or entry of a whole table says how many lines it has (`table_rows`), so an added line needs a look.
  A changed column in the capability, "Try it", evaluation and performance tables fails too.
- The register grew from 80 to 110 rows: 30 tables made claims without one. Ten are PASS, 16 INSUFFICIENT, two FAIL
  (`agent-rules-table`, `testing-paths`) and two AHEAD-OF-EVIDENCE (`console-views`, `homelab-volumes`); 12 tables
  are listed as making no claim. What was measured for them is in `docs/reports/claim-tables-2026-12-24.md`.
- Guides corrected where a table was wrong: `upgrade.md` (the Compose file does pass the RBAC and HTTP spool settings,
  empty by default), `secure-defaults.md` (`FENGARDE_INGEST_DEV_LOOPBACK` opens the HTTP ingest on a loopback address
  without a token under `prod` too; `ws10-sealer` was missing), `homelab.md` (sealing records are kept 400 days) and
  `ci-gates.md` (which jobs were red without a plant of their own).
- New checks: the retention tables against the policy files, the sample class table against the class list, the
  upgrade table against the Compose file, and the ws1 HTTP ingest under `prod`.
- Not covered: a reworded cell in a table listed as making no claim, and the wording of a covered table outside the
  row's quote. Proven by `tools/test_claims.py`, which plants each shape and expects the check to fail.
