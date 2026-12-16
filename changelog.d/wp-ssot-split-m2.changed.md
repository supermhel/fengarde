- `SSOT.md`: SSOT split step M2 (issue #246). The file shrinks from 464,567 to about 21 KB (cap 30 KB, still
  report-only until M4). Section 1 is one row per claim area (state, claim ids, newest log entry, history link;
  same-day entries order by the highest PR number); the old dated rows, the section 2 claim table, closed section 4
  items and section 5 moved word for word into 209 `migrated: true` entries under `docs/status/log/`.
  `python tools/ssot.py --no-loss` against the old file proves every non-blank line is still there (a substring
  check: necessary, not sufficient).
- Project site claims page: a "Claims per area" table (EN/DE), the same counts as `docs/CLAIMS.md`; tested by
  `tools/test_build_site.py` (table matches the register; moving a claim's area makes the site stale).
- Late log entries, written from each PR's changelog fragment and claim rows: #320, #322, #324, #326,
  #327, and two that give an entry merged with `prs: []` its PR: the seal follow-up (#329) and WP-4 (#335).
- Claim row `causal-key-linked` cites the log entries of the W3b and W3c gate runs instead of `SSOT.md`.
