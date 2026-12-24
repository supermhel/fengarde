- `services/ws10-sealer/INTERFACE.md`, "Upgrading a store from before the signed tail": the exact commands for the copy of
  the store, for the start (`docker compose up -d ws10-sealer`; `docker compose start` runs the old image and is refused)
  and for the other services (`up -d --build`), what to do if the whole stack was upgraded first, and a new "Going back to
  the copy" with what is lost. Run twice on a live Compose stack: `docs/reports/sealer-upgrade-live-2026-12-24.md`. Not
  covered: another machine, a large store, the hardened profile, the HA profile.
- `docs/guides/upgrade.md`: fetches the tag instead of `git pull` (which fails on a checkout that sits on a tag), starts
  with `--build` (without it Compose keeps the images of the old version), and lists the evidence sealer's log and key
  among the volumes to back up.
