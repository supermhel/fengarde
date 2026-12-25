# Status log

Append-only history behind [`SSOT.md`](../../../SSOT.md) section 1 (SSOT split, issue #246). `SSOT.md` says what is
true on `main` now, one row per area; this folder says how it got there, one file per event. The index (by area and
by date, newest first) is generated, not committed: run `python tools/ssot.py --print`.

## One file per entry

Name: `YYYY-MM-DD-<slug>.md`, for example `2026-12-04-r1-claim-areas.md`. Each pull request adds its own file, so
two PRs never edit the same line here.

```markdown
---
date: 2026-12-04          # required, equal to the date in the file name
area: [governance]        # required, one or more slugs from the `areas:` list in docs/claims.yml
prs: [279]                # required, the PR numbers ([] when there is none)
claims: [why-honest]      # optional, claim ids from docs/claims.yml
supersedes: 2026-11-30-old-entry   # optional, an earlier entry this one corrects
migrated: true            # optional, only on entries moved verbatim from the old SSOT.md
---
# One-line title

Free prose. Wrap lines at 120 characters; tables, code blocks and lines with a URL are exempt.
```

`python tools/ssot.py --check` (in `run_all_tests.sh`) fails on a bad name, missing or unknown front matter keys, an
unknown area or claim id, a `supersedes` that names no entry (or itself, or an entry already superseded, or a loop),
an empty body, or an unwrapped line.

The same command stops a pull request that makes `SSOT.md` too big: 30 KB for the file, 600 characters per line, 800 per
table row. The way out is an entry here, with a link to it from the row.

## Append-only

Never edit or delete an entry once it is on `main`. A correction is a new entry with `supersedes:` naming the old
one; the index marks the old entry as superseded and keeps it. `python tools/ssot.py --base origin/main` fails when
the diff from the merge base changes or deletes an existing entry (the same merge-base comparison as
`tools/changelog.py --guard`). This README is the only file here that may change.

Entries carrying `migrated: true` were moved word for word from the pre-split `SSOT.md` and keep their original line
lengths; `python tools/ssot.py --no-loss <old SSOT.md>` checks that every old line still occurs in `SSOT.md` or a log
body (whitespace normalised). It is a substring check: necessary, not sufficient, since short common lines such
as a table separator always match.

## A row describes main

Write the `SSOT.md` section 1 row in post-merge words ("PR #N adds ..."), never "not merged" or "branch `wp/...`":
unmerged work is described in its pull request. The check fails on either phrase in a new-format section 1 row.
Update the row and add the log entry in the same PR as the change, so both land on `main` together.

## What does not read this folder

The scorecard doc lint (`tools/generate_scorecard.py --lint-docs`) scans `README.md` and `SSOT.md` sections 2 and 3
only, the scorecard staleness inputs (`FRESHNESS_INPUT_GLOBS`) exclude `docs/`, and `tools/rule_cascade.py` reads
`SSOT.md` alone. Everything here is history by definition; `tools/test_ssot.py` asserts all three exclusions.
