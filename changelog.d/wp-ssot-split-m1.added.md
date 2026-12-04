- **SSOT split, step M1 (issue #246): tooling, no SSOT.md text moved yet.** `docs/claims.yml` gains a top-level
  `areas:` list (22 slugs, one per future `SSOT.md` section 1 row) and an `area:` on every claim (74); `tools/claims.py
  --check` fails on a missing or unknown area, and `CLAIMS.md` gains a per-area tally (every area, 0-row ones
  included) and an Area column. New `tools/ssot.py`: `--check` (in the gate) keeps the `## 1.` prefix and the
  section 2 heading verbatim and validates the append-only log in `docs/status/log/` (name, front matter, areas,
  claim ids, `supersedes`, 120-character wrapping with tables, code, URLs and `migrated: true` entries exempt) and,
  once M2 writes it, the new one-row-per-area section 1 (a row describes main: no "not merged"); `--print` renders
  the log index (not committed); `--base REF` is the append-only guard (merge-base comparison, as in
  `tools/changelog.py`); `--no-loss OLD` proves a migration lost no line (whitespace normalised); `--report` measures.
  The 30 KB, 600-character line and 800-character table-row caps are report-only until M4: before this change
  `SSOT.md` had 2 long lines, 151 long table rows and 10 section 1 rows that said "not merged". Proven by
  `tools/test_ssot.py` (42 planted-defect cases) and 5 new `tools/test_claims.py` cases. Not covered yet: the site
  rendering of the index and tally (M2), the CI guard job (M4).
- **Truth pass 2026-12-04, the first status log entries.** Every PR merged from 2026-12-02 to 2026-12-04 (plus the
  Dependabot bumps, `hardened-boot` as a required check and roadmap decision 27) has a current-state row in its
  claim area's `docs/status/log/2026-12-04-truth-pass-*.md` entry (10 areas), each PROVEN with the gate test, CI job
  or recorded run named, or marked ASSUMED (live rotation and sender revocation, ISM deleting by age on a live
  cluster, a Sandbox capture, the post-tag release verification, sender-auth forgery on a live bus). `SSOT.md`
  section 1 is dated to the current main, gains one row pointing at the entries, and the rows that said "not
  merged" for merged PRs now name the PR.
- **Claim rows `sender-identity-by-credential` and `sender-auth-signed`, and their README rows (review N4 of
  #286):** they no longer say "not measured on a live stack". The hardened profile requires `FENGARDE_SENDER_AUTH_KEY`, and the required CI job `hardened-boot` checks
  that a per-sender token's event is indexed with `siem.sender.auth.id`, so the accept path runs live on every PR;
  only the forgery paths on the bus and the observed/asserted grade are zero-infra.
