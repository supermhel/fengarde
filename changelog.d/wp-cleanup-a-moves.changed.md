- **Docs reorganised, root slimmed (repo cleanup, PR A; owner-approved plan of 2026-12-08).** `docs/` now has
  four folders:
  - `docs/guides/`: how-to and reference pages, including the shipping recipes, the old root `TESTING.md` (now
    `docs/guides/testing.md`) and `REPRODUCE.md` (now `docs/guides/reproduce.md`);
  - `docs/reports/`: dated run records;
  - `docs/design/`: ADRs, proposals and design notes;
  - `docs/archive/`: handoff notes, old specs, release notes and the pre-rebuild console feature matrix.

  `CLAIMS.md` is now generated at `docs/CLAIMS.md`. The OSS-Fuzz staging copy moved from `projects/fengarde/` to
  `tools/fuzz/oss-fuzz/`, and the blind oracles, a live eval input, moved to `eval/twin/blind_oracles/`. Every
  moved file keeps its history (`git mv`). Every relative link, repo URL, site link, tool path constant and code
  comment that named an old path now names the new one.

  Kept in place on purpose:
  - the site URLs (`docs/index.html`, `docs/<page>/index.html`), `docs/claims.yml` and `docs/status/` (an
    append-only log whose entries keep the paths of their day);
  - `sbom.json`, `SSOT.md` and the GitHub-convention files.

  No stubs are left at the old root paths, so outside links to `blob/main/CLAIMS.md`, `TESTING.md` or
  `REPRODUCE.md` now 404, which the owner accepted.

  Deleted (owner-approved list): `docs/fengarde-demo.cast`, `docs/handoff/review-areas.js`,
  `docs/handoff/live/live_props.py`, `docs/handoff/live/run_live.sh`.

  New `tools/check_doc_links.py`, in the gate (tier fast): every repo-internal link in the docs must resolve.
  Checked: relative links, `blob/main` repo URLs and the site strings' `{gh}/` links. Not checked:
  `CHANGELOG.md`, `docs/status/log/` and `docs/archive/`, which are dated records. Proven by
  `tools/test_check_doc_links.py`: planted dead links of every kind fail, code spans and fences are ignored, and a
  mutant that skips the existence test reports nothing.

  Not covered: the console source still names `docs/agent-monitoring.md` and `docs/adr/012…` in two UI strings and
  a comment. Changing them needs a console rebuild, so that is a follow-up.
