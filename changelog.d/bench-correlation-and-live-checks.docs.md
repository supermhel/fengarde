- `docs/guides/upgrade.md`: step 3 of the upgrade procedure left the old release running. It now fetches the tag instead of
  pulling a branch (`git pull` stops on a tag checkout) and starts with `up -d --build`; without `--build` every service came
  up healthy on the old release's images. **If you upgraded with the old text, run `up -d --build` once.** Rolling back the
  images now uses `--remove-orphans`. The whole guide, both rollback layers included, was run on Linux with data written
  before and after.
- `docs/reports/live-checks-2026-12-24-correlation-cloud.md`: recorded live run on a shared cloud machine. Measured: how fast
  WS-8 works through alerts, alone and in the full stack, with alerts on many actors and on one, and where the time goes
  (also in `docs/design/ws8-shared-correlator-state.md`, next to the older numbers). Proven: index deletion by the shipped
  policies with their ages cut to 5 minutes, and a `compose up` that survives an OpenSearch start delayed by 160 s. Found and
  not fixed: the `make demo` alert is outside the console's time ranges; on a first start the first alerts can be lost before
  they are indexed; the first indices of the default compose get no deletion policy.
- `docs/guides/running-the-stack.md`, `docs/guides/homelab.md`, `docs/guides/sizing.md`: how to see a demo alert in the console,
  how to apply a changed retention age to existing indices, and how to find and repair indices without a policy.
