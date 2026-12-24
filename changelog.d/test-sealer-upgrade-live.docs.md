- `services/ws10-sealer/INTERFACE.md`, "Upgrading a store from before the signed tail": the exact commands for the copy of
  the store, for the start (`docker compose up -d ws10-sealer`; `docker compose start` runs the old image and is refused)
  and for the other services (`up -d --build`), what to do if the whole stack was upgraded first, and a new "Going back to
  the copy" with what is lost. The copy and the way back find the volume from your compose files (homelab names it
  differently), and refuse a wrong directory, a wrong volume or project, and a directory that already holds files, before
  anything is changed. Run on live Compose stacks, base file and homelab profile:
  `docs/reports/sealer-upgrade-live-2026-12-24.md`. Not covered: another machine, a large store, Windows, the hardened
  profile, the HA profile.
- `docs/guides/upgrade.md`: fetches the tag instead of `git pull` (which fails on a checkout that sits on a tag), starts
  with `--build` (without it Compose keeps the images of the old version), lists the evidence sealer's log and key among
  the volumes to back up, and names the homelab profile's volumes.
- `docs/guides/homelab.md`: the loop that moves a base stack to the homelab profile and the backup loop left out the evidence
  sealer's volumes `seal-log` and `seal-key`. **After such a move the sealer starts with a new key and an empty log, without an
  error, and evidence from before the move no longer verifies: if you moved that way, keep the old `infra_seal-log` and
  `infra_seal-key`.** Both loops now cover them (the private key's archive goes to a directory of its own), refuse volumes in
  use, and there is a restore loop for the whole set; a check in `tools/test_homelab_compose.py` keeps the lists complete. The
  guide also says that `down -v` leaves volumes that these loops created, the signing key included.
