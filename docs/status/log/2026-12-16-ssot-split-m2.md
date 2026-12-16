---
date: 2026-12-16
area: [governance]
prs: [334]
---
# SSOT split M2: the history in SSOT.md moved to this log; section 1 is one row per area

Step M2 of the SSOT split (issue #246; tooling M1 in PR #290). `SSOT.md` went from 464,567 bytes to about 21 KB,
under the 30 KB cap, which stays report-only until M4 (`CAPS_ENFORCED`). The move is verbatim: 209 entries with
`migrated: true`, one per old section 1 row (4 rows were byte-identical duplicates and moved once), one per row of
the old section 2 claim table, one per closed or historical section 4 item, one for section 5 (the M6 launch and
traction log), one for the section 1 heading's as-of history and one for the section 3 doc-index rows that were
dropped or shortened. Dates come from each row's own title; rows without one carry the date of the commit that added
them (`git log -S`). Areas were set by keyword and then by hand, so a row can sit under more than one area.

| Item | Evidence | Level |
|---|---|---|
| No old line lost | `python tools/ssot.py --no-loss <SSOT.md at 714f6f0e>`: every non-blank line is in SSOT.md or a log body | PROVEN (whitespace-normalised substring check: necessary, not sufficient) |
| New section 1: one row per area, state at most 300 characters, known claim ids of that area, no "not merged" | `python tools/ssot.py --check` | PROVEN (gate) |
| Size and line caps met | `python tools/ssot.py --report`: no line over 600 characters, no table row over 800 | MEASURED (report-only until M4) |
| The AI-triage figures the eval test reads stay in SSOT.md | `eval/llm_triage/test_llm_triage_eval.py` (label ceiling, qwen2.5:3b k/n) | PROVEN (gate) |
| Claim row `causal-key-linked` cites the log entries of the W3b and W3c gate runs instead of SSOT.md | `python tools/claims.py --check` | PROVEN (gate) |

The section 1 state sentences are new text, written from the claim statuses in `docs/claims.yml` on `714f6f0e` and the
newest entries here, and checked again on `801ecd22` (the evidence row then follows WP-4, PR #335); they state the
proven level only and carry no number a test does not read. The column "Newest log entry" is the area's newest entry,
by date and then by the highest PR number on the same day (`newest_first` in `tools/ssot.py`, tested); an area whose
recent pull requests added no entry shows an older one, and its claim rows in `docs/CLAIMS.md` are current. This step
adds such entries after the fact, each written from the PR's changelog fragment and claim rows only: #320
(governance), #322 (causal-keys, hardened-access), #324 (causal-keys), #326 (parsers), #327 (ha), and
`2026-12-16-seal-followup-pr`, which supersedes `2026-12-15-seal-followup` to give it PR #329, and
`2026-12-16-wp4-evidence-v2-pr`, which does the same for `2026-12-16-wp4-evidence-v2` and PR #335. #323, #328 and #330
change no state sentence and stay unlogged, as do #331, #333, #336, #337 and #338, merged while this PR was open.

Not in this step: M3 (CONTRIBUTING.md and CLAUDE.md wording), M4 (caps as failures, the append-only guard in CI,
section 1 in the scorecard doc lint). The per-area tally is now on the project site's claims page too (same counts
as `docs/CLAIMS.md`, tested by `tools/test_build_site.py`).
