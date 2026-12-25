# Sealer memory without Docker, 2026-12-25

Raw output of `mem.py`, which feeds leaves to the real `SealerService` in one process (code: merge of `main` `311db01e`). Results
and reading: `benchmark/loadtest.md` section 11h. Values are MiB from `/proc/self/status`, sampled after the shown leaf count.

| File | Command after `python mem.py <repo>` |
|---|---|
| `py312.txt`, `py312-again.txt` | `3000000`; `1000000 --rate 860` (Python 3.12) |
| `py313.txt`, `py313-800k.txt` | `5000000`, stopped by hand after 4,000,000; `800000` (Python 3.13) |
| `py313-window-1000.txt` | `800000 --window 1000` |
| `py312-collect.txt`, `py313-collect.txt` | `600000 --collect`; `800000 --collect` |
| `py312-20-leaves-per-s.txt` | `600000 --rate 20` |
| `what.txt` | `20000 --what`: what only the garbage collector can free after one checkpoint |

Up to four of these ran at the same time, so the seconds are not a speed measurement. The `peak` line (KiB) is the process maximum
between samples; it probably includes pages of `map.bin`, which is mapped during a checkpoint. That was not checked. Some files
come from earlier states of the script and lack the counter of full passes or the `peak` line.
