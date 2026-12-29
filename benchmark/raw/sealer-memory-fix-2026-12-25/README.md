# Sealer memory after the fix, 2026-12-25

Raw output of runs with the fix `9c2a51ba` (a finished checkpoint's data is freed at once). Shared cloud machine, not idle; not speed measurements.

| File | What |
|---|---|
| `limit-256m-<rate>-leaves-per-s-after.txt`, `limit.sh` | `mem.py` (folder `sealer-memory-2026-12-25`) in the sealer image with a 256 MB limit, 1,000,000 leaves |
| `live-300-homelab-after.*`, `live.sh` | the live stack in the homelab profile, 300 events/s for 25 minutes |
| `live-300-homelab-after-sigkill.*` | the same for 5 minutes, the sealer stopped three times with SIGKILL |
| `every_record.py` | the check at the end of both live runs: is every stored event and alert in the sealer's log |
| `same_bytes.py`, `same-bytes-seed1-*.txt` | the stored files and messages before and after the fix, for one of three workloads |
| `timeseries.tar.xz` | samples of the live runs |

Not covered: memory also grows with the number of leaves in one checkpoint.
