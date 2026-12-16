- `docs/console` (the GitHub Pages console demo) rebuilt from current main. It was one demo fixture behind: #266
  changed `services/ws7-dashboard/app/src/demo/fixtures-ai-ot.json` without a rebuild. Three chunks changed
  (`index`, `adapter`, `DemoBar`); CSS and fonts are unchanged. Built with Node 22.14.0 and npm 10.9.2 after
  `npm ci`; a second build is byte-identical.
- New fast-tier gate check `tools/check_console_build.py`. It fails when the console source or `docs/console`
  changed after the build recorded in `docs/console.build-stamp`, which lists git blob ids of every input and
  output file. `python tools/check_console_build.py --write` records a rebuild (`docs/guides/console-demo.md`,
  "Rebuilding docs/console"). It does not run Node, so it cannot prove the bundle is what the source builds to.
  Proven by `tools/test_check_console_build.py`: a changed, added or removed source file, a hand-edited bundle,
  and a rebuild without `--write` all fail; CRLF in a working-tree file does not change the stamp. Re-applying
  the pre-#266 fixture with this bundle fails the check.
