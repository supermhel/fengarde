# The sealer before and after pull request 434

Asked: did pull request 434 (a damaged or unreadable log stops its own tenant only) move a cost of WS-10? It reached `main` after the live
runs of 2026-12-31 (`../cloud-2026-12-31-live/`). Register rows `perf-live`, `perf-measured-capacity` and `sealer-verify-time-linux`.

| Tree | What it is |
|---|---|
| `be24e6e3` | `main` before it. WS-10 and `services/shared` are those of `7dadc7e4`, the commit of the live runs |
| `c50832da` | `main` with it |

## The rule, committed before the runs

The one of `../cloud-2026-12-30-after-429-430-432/README.md`: one value per process, trees in turn, the order changes every round. A cost
**moved** when the medians differ by more than 5% **and** at least three quarters of the rounds point the same way.

* Nothing moved: the three rows keep their figures and name 434 and this comparison.
* A verify or open moved: `sealer-verify-time-linux` needs a new recorded run, as its exit says.
* Sealing or the memory moved for the worse: `perf-live` and `perf-measured-capacity` go to INSUFFICIENT until a live run on the new code.

Eight rounds (memory: three). None is dropped or repeated; if the series breaks, this file says so and it starts again from nothing.

## Files

| File | What |
|---|---|
| `run.sh` | the runs, in order |
| `seal_small.py` | sealing in batches of 20, written for this comparison. The other scripts are those of the older directories |
| `sealer_cost.txt`, `sealer_memory.txt` | the output |
| `host.jsonl` | the machine before, during and after |
| `evaluate.py` | medians, spread, the rule |
