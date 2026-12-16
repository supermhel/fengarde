- `README.md` shortened from 574 to 278 lines (owner decision 2026-12-16). It keeps the hero and
  positioning, the Why bullets, Try it, a short Quickstart, the What is real tables, a short Architecture,
  Contributing, Security, Open core and a Links table. Moved sections keep their wording: prerequisites,
  the other `make` targets, Windows without `make`, the ports table and the console tour to the new
  `docs/guides/running-the-stack.md`; the architecture diagram and service table to the new
  `docs/design/architecture.md`; the performance summary to `docs/guides/sizing.md`; the evaluation lanes
  table to `docs/guides/detection-quality.md`; "Checking an evidence package offline" to
  `docs/guides/reproduce.md`. Prose paragraphs are re-wrapped at 110 columns.
- `tools/claims.py`: a register row with a `quote` but no README anchor must name its source file, and the
  quote must still be in it. The seven performance and evaluation rows now quote their new pages, so the
  move keeps them checked word for word (`tools/test_claims.py`: a changed quote and a missing source file
  each fail).
- `tools/claims.py`: the claim-table scan that the README had now also runs on the pages the tables moved
  to (`CLAIM_PAGES`: `docs/guides/sizing.md`, `docs/guides/detection-quality.md`). Each eval table row and
  each performance table needs a register row whose new `anchor` field names it, as on main when they were
  in the README (`tools/test_claims.py`: an unregistered row planted in the eval table, a renamed
  performance table and a misplaced `anchor` each fail). The `intro-limits` exit condition now also
  watches the performance summary in `docs/guides/sizing.md`.
- `tools/check_counts.py`: also sweeps `docs/design/architecture.md` for rule and parser counts, since the
  service table that states them left the README (`tools/test_claims.py` plants a wrong count there), and
  fails when that page no longer mentions either count, so rewording a number into words cannot pass
  silently. `tools/rule_cascade.py` lists the page among the files that quote the rule total.
- The Mittelstand page and `infra/preflight.sh` now point to "Windows without make" in the new guide.
