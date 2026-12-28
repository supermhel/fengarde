- GitHub builds the project site (`.github/workflows/pages.yml`): the files under `docs/` as they are, plus the demo
  console built from `services/ws7-dashboard/app`. `docs/console/` and `docs/console.build-stamp` are no longer in the
  repository; the addresses `/console/` and `/console.build-stamp` stay. Pull requests build the site and don't publish
  it. **The owner has to change the Pages source to "GitHub Actions" when this is merged**; the order and the way back
  are in `docs/guides/console-demo.md`. A commit that `main` has overtaken is not published: the build asks before
  the deploy job queues, and the deploy job asks again, so a re-run of an old run does not bring an older site back.
- `tools/check_console_build.py` builds the demo instead of comparing a recorded stamp (`--write` and `--check` are
  gone, `--site DIR` puts the whole site together). It fails when the demo does not build, names a file that was not
  built, no longer says in English and German that its data is recorded, or when build output is committed again.
  `tools/test_check_console_build.py` plants each of these. The gate now needs a few seconds of Node build for it.
- Proven by a rebuild outside CI: the build of the unchanged console is byte for byte the one that was committed. Not
  proven before the merge: publishing itself, and that the setting can be switched without a gap.
