---
date: 2026-12-25
area: [governance]
prs: []
---
# The size limits of SSOT.md stop a pull request

Owner decision of 2026-12-25, step M4 of the SSOT split (issue #246): `CAPS_ENFORCED` in `tools/ssot.py` is `True`.
A limit that was only reported before now makes `python tools/ssot.py --check` fail, with the lines and what to do.
This corrects "report-only until M4" in the entry `2026-12-16-ssot-split-m2`, which stays as it was written.

| Limit | Current file | Evidence |
|---|---|---|
| 30 KB (30720 bytes) for the file | about 21 KB | `file_cap_stops_the_check` in `tools/test_ssot.py`: passes at the limit, fails one byte over |
| 600 characters per line | none longer | `line_cap_stops_the_check`: 600 passes, 601 fails |
| 800 characters per table row | none longer | `table_row_cap_stops_the_check`: 800 passes, 801 fails |
| no old-style section 1 row that says "not merged" | none | `legacy_not_merged_row_stops_the_check` |

The check is in the fast tier of the gate, which runs on every pull request and feeds the required check
`contract-tests`. There is no limit on the number or the size of the log entries here.

Still open from M4: the append-only guard as a CI job, and section 1 in the scorecard doc lint.
