- **What the first live run of the second copy found** (`docs/reports/second-copy-live-2026-12-25.md`):
  - `make up-hardened` and `make check-surfaces` refuse if `SEAL_COPY_HOST_DIR` is set and `SEAL_COPY=1` is missing, as `rotate-hardened`
    does. **Running `tools/check_open_surfaces.py` yourself with a copy now needs `--seal-copy`.**
  - The overlay no longer asks for 32,768 open files, which kept the container from starting on a host with a lower hard limit. The base
    file's 16,384 is enough for 8,160 tenants with a copy; the new `SEAL_NOFILE` raises or lowers it.
  - After `copy not available` WS-10 says what helps: mount the copy, put the setting back, give its uid the files, or find out what
    put a link or a file there.
  - Guides: stop the sealer before unplugging the drive; the way out when Redis is already at its limit; what to do after a reboot
    without the drive; run `--copy stop` before going back to an older version.
  - The steps for a full Redis work when the password stands only in `infra/.env`, and say what a large backlog needs: a faster trim, room in
    Redis, and **4 GiB of memory for the sealer, also afterwards**. The homelab profile's 256 MiB are too little for it.
  - How long the homelab's Redis holds out while OpenSearch is down is now measured for 50 events per second: about 2.3 hours with short lines
    and 57 minutes with long ones. The old table was 10 to 14 % too high there (`docs/reports/live-claims-2026-12-25-cloud.md`).
