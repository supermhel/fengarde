---
date: 2026-07-23
area: [supply-chain]
prs: []
migrated: true
---
# Doc debt closed: release tags v0.1.0, v0.4.0, v0.5.0 and the CHANGELOG split

Moved verbatim from `SSOT.md` section 4 (old lines 382-414) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

- ~~Only 2 real git tags existed (`v0.2.0`, `v0.3.0`); `CHANGELOG.md` had a
  `## [0.1.0]` section with no corresponding tag, and everything since
  `v0.3.0` sat under `## [Unreleased]` because nobody re-ran the tagging
  step the v0.4 build plan itself calls for.~~ **Fixed 2026-07-23** —
  `CHANGELOG.md`'s `[Unreleased]` split into dated `[0.4.0]` (2026-07-12,
  commit `153da94` — the last commit before the ARGUS rebrand SSOT.md calls
  the "v0.4→v0.5 bridge") and `[0.5.0]` (2026-07-23, commit `c3ec328` —
  current `main`) sections; annotated `v0.4.0`/`v0.5.0` tags created and
  **pushed to `github.com/supermhel/fengarde`** (confirmed live via the
  GitHub API: `v0.4.0`→`153da94`, `v0.5.0`→`c3ec328`), with full release
  notes at `docs/archive/releases/v0.4.0.md`/`v0.5.0.md` ready to paste into GitHub
  Releases. (An earlier attempt in a different session's environment hit an
  HTTP 403 pushing tag refs specifically — resolved this session; the 403
  was environment-specific, not a repo-side restriction.) ~~The `v0.1.0` tag
  gap is untouched — no commit in history documents that boundary as
  cleanly as `153da94`/`c3ec328` do for v0.4/v0.5, so retroactively tagging
  it would need someone to pick a commit by judgment call, not evidence;
  left as a known gap, not guessed at.~~ **Closed 2026-08-20 — and the note
  above was itself stale when written.** An annotated `v0.1.0` tag already
  existed *locally* (pointing at `ab63123`) and had simply never been
  pushed, so this file recorded a gap that a past session had already
  decided. The existing target was checked rather than trusted, and holds up
  on evidence, not judgment: `ab63123` is exactly one commit before the
  first v0.2 commit (`9158889`, "feat(v0.2): generic syslog parser"), and its
  parent `c009b75` is what adds the live dashboard, devkit-feeder, and
  gitleaks CI that `CHANGELOG.md`'s own `[0.1.0]` section lists as v0.1.0
  features — so it is the last commit that contains everything v0.1.0 claims
  and nothing from v0.2. Pushed to origin 2026-08-20 (`git ls-remote --tags`
  confirms `refs/tags/v0.1.0^{}` → `ab63123`). One residual inconsistency
  left as-is, not silently "fixed": `CHANGELOG.md` dates `[0.1.0]` as
  2026-06-30 while `ab63123` is dated 2026-07-01 — the content boundary is
  right, the date line is off by a day, and changing either to match the
  other would be picking one unevidenced answer over another.
