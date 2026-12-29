- `docs/guides/upgrade.md`: step 3 of the upgrade procedure left the old release running. It now fetches the tag instead of
  pulling a branch (`git pull` stops on a tag checkout) and starts with `up -d --build`; without `--build` every service came
  up healthy on the old release's images. **If you upgraded with the old text, run `up -d --build` once.** The backup step
  reads the volume names from your compose files: they differ on the homelab profile, and a wrong name gave an empty backup
  without an error. Rolling back the images now runs `down` before the checkout, so that services which only the newer release
  has do not keep running. The HA files need `--profile ha`. Both rollback layers were run on Linux with data written before
  and after; the homelab copy and the HA profile were not.
- `docs/reports/live-checks-2026-12-24-correlation-cloud.md`: recorded live run on a shared cloud machine. Measured: how fast
  WS-8 works through alerts, alone and in the full stack, with alerts on many actors and on one, and where the time goes
  (also in `docs/design/ws8-shared-correlator-state.md`, next to the older numbers); all before the member cap bounded WS-8's
  window list, not measured again since. Proven: index deletion by the shipped
  policies with their ages cut to 5 minutes, and a `compose up` that survives an OpenSearch start delayed by 160 s. The limit
  is about 270 s: with a delay of 300 s `compose up` still aborts, and a second `up -d` finishes the start. Found, and
  fixed since (`ws3-indexer` waits for `provision`): on a first start of the default compose the first indices could get
  no deletion policy (9 of 10 countable starts). Found, and fixed since by the demo's first-alert change (`docs/reports/first-alert-2026-12-24-cloud.md`): the
  `make demo` alert was outside the console's time ranges, and the first alerts could be lost before they were indexed
  (4 of 17 starts).
- `docs/guides/running-the-stack.md`, `docs/guides/homelab.md`, `docs/guides/sizing.md`: how to send another demo burst, how to
  apply a changed retention age to existing indices, how to find and repair indices without a policy, and why an install first
  started with an older version can lack its first alerts.
