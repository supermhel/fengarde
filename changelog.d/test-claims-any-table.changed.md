- Claim register: `tools/claims.py --check` now reads every table in `README.md`, `SSOT.md` and `docs/guides/`, not
  only tables with one of five known headers. That covers indented tables, tables in lists and quotes, HTML tables
  and escaped pipes; a table in a code block is not a claim. A table needs a row in `docs/claims.yml` or an entry,
  with the reason, in its new `tables_without_claim` list. An unknown table fails with its line, its name and what
  to do. A row for a whole table says how many lines it has (`table_rows`), so a line added to a claim table needs a
  look at the claim.
- The register grew from 80 to 109 rows: 29 tables made claims without one. Nine are PASS, 16 INSUFFICIENT, two FAIL
  (`agent-rules-table`, `testing-paths`) and two AHEAD-OF-EVIDENCE (`console-views`, `homelab-volumes`); 13 tables
  are listed as making no claim. What was measured for them is in `docs/reports/claim-tables-2026-12-24.md`.
- Not covered: the cells of a table listed as making no claim, and the wording of a covered table outside the row's
  quote. Proven by `tools/test_claims.py`, which plants each shape and expects the check to fail.
