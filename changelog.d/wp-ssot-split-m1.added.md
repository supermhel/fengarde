- **SSOT split, step M1 (issue #246): tooling, no SSOT.md text moved yet.** `docs/claims.yml` gains a top-level
  `areas:` list (22 slugs, one per future `SSOT.md` section 1 row) and an `area:` on all 64 claims; `tools/claims.py
  --check` fails on a missing or unknown area, and `CLAIMS.md` gains a per-area tally (every area, 0-row ones
  included) and an Area column. New `tools/ssot.py`: `--check` (in the gate) keeps the `## 1.` prefix and the
  section 2 heading verbatim and validates the append-only log in `docs/status/log/` (name, front matter, areas,
  claim ids, `supersedes`, 120-character wrapping with tables, code, URLs and `migrated: true` entries exempt) and,
  once M2 writes it, the new one-row-per-area section 1 (a row describes main: no "not merged"); `--print` renders
  the log index (not committed); `--base REF` is the append-only guard (merge-base comparison, as in
  `tools/changelog.py`); `--no-loss OLD` proves a migration lost no line (whitespace normalised); `--report` measures.
  The 30 KB, 600-character line and 800-character table-row caps are report-only until M4: today `SSOT.md` is 456,764
  bytes with 2 long lines, 151 long table rows and 10 section 1 rows that say "not merged". Proven by
  `tools/test_ssot.py` (42 planted-defect cases) and 5 new `tools/test_claims.py` cases. Not covered yet: the site
  rendering of the index and tally (M2), the CI guard job (M4).
