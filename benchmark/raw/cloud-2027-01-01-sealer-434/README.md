# The sealer before and after pull request 434

Asked: did pull request 434 (a damaged or unreadable log stops its own tenant only) move a cost of WS-10? It reached `main` after the live
runs of 2026-12-31 (`../cloud-2026-12-31-live/`). Register rows `perf-live`, `perf-measured-capacity` and `sealer-verify-time-linux`.

| Tree | What it is |
|---|---|
| `be24e6e3` | `main` before it. WS-10 and `services/shared` are those of `7dadc7e4`, the commit of the live runs |
| `c50832da` | `main` with it |
| `82f3cfd4` | branch `feat/sealer-checkpoint-limit`: that `main` with one checkpoint limited to 10,000 leaves. Not on `main` when this ran |

## The rule, committed before the runs

The one of `../cloud-2026-12-30-after-429-430-432/README.md`: one value per process, trees in turn, the order changes every round. A cost
**moved** when the medians differ by more than 5% **and** at least three quarters of the rounds point the same way.

* Nothing moved: the three rows keep their figures and name 434 and this comparison.
* A verify or open moved: `sealer-verify-time-linux` needs a new recorded run, as its exit says.
* Sealing or the memory moved for the worse: `perf-live` and `perf-measured-capacity` go to INSUFFICIENT until a live run on the new code.

Eight rounds (memory: three). None is dropped or repeated; if the series breaks, this file says so and it starts again from nothing.

## Second series: the limit of 10,000 leaves per checkpoint

Asked for while the first series ran; `run2.sh` and this part were committed before the second one started. `c50832da` and `82f3cfd4` in turn, the same
scripts, rounds and rule. The three rows name the result as "compared, not yet on main"; it changes no status, because the code is not on `main`. If a
cost moved for the worse, the rows say that they need what the first list asks for once that branch is merged.

* **The memory is not for the same work.** `sign 100000` signs one checkpoint: on `82f3cfd4` that covers 10,000 of the 100,000 leaves.
* No script here leaves more than 10,000 leaves waiting while it seals, so what the limit costs when leaves have piled up is not in this series.
* Seen before the second series: the result of the first one, and one short trial of `seal_small.py` with 30,000 leaves (2.65 s on `c50832da`, 2.62 on
  `82f3cfd4`).

## What came out

* **First series:** sealing in batches of 20 moved (+8.8%, 7 of 8 rounds), nothing else. So `perf-live` and `perf-measured-capacity` go to INSUFFICIENT.
* **Second series:** no time moved; the memory for one checkpoint did, for the better. The branch was merged right after it (pull request 436, `3439658a`; WS-10's
  code is that of `82f3cfd4` but for one comment), so the rows now say that instead of "not yet on main".
* **Third series:** sealing in batches of 20 moved down from `3439658a` to `55f327d9` (-6.6%, 7 of 8 rounds): cheaper. From `be24e6e3` to `55f327d9` it has not moved
  (+4.3%, 6 of 8 rounds): taken back by the rule, not to zero. No verify or open moved. In the first round all three trees were slow, `3439658a` most (8.45 s); this
  session read a few files while it ran. It stays in. Without it: -6.4% (6 of 7 rounds, moved) and +5.4% (5 of 7, not moved).
* **The cause:** `seal_cause.sh`, written after the first result. Not part of the rule.

`evaluate.py` learned the second series after the first had run; no measured code changed. While the series ran, this session read files and wrote texts.

## Third series: the cheaper file check

`55f327d9` joins the paths of `check_files` as plain strings and changes nothing else in WS-10. Three trees in turn, `be24e6e3`, `3439658a` (`main` with
434 and 436) and `55f327d9`, the same scripts, rounds and rule. This part and `run3.sh` were committed before it started.

* It is **cheaper** if sealing in batches of 20 moved down from `3439658a` to `55f327d9`. If it did not move, this file and the change's text say so.
* The cost of 434 is **taken back** if that figure has not moved from `be24e6e3` to `55f327d9`. That changes no status: `perf-live` and
  `perf-measured-capacity` stay INSUFFICIENT until a live run, because 434 and 436 are in no live run.
* If a verify or open moved from `be24e6e3` to `55f327d9`, `sealer-verify-time-linux` needs a new recorded run.
* The memory is compared for completeness: `be24e6e3` signs 100,000 leaves at once, the other two 10,000.

Seen before: the series above, and six rounds of four variants in throwaway copies of `c50832da` (batches of 20 only; not kept as raw files), of which this was the
one without a change in what is asked and when: +2.9% against `be24e6e3`, where 434 as it is had +13.7%.

**Same verdicts:** `verdicts.py` prints what WS-10 does for 337 cases: the damage of `test_damaged_log.py` at a start and while it runs, and each of the 13 names replaced
by a directory, a FIFO or a link, noticed by a batch, a tick or the verify. `verdicts_3439658a.txt` and `verdicts_55f327d9.txt` are the same, reasons included.
For `3439658a` the tree had the test file of `55f327d9`.

## Files

| File | What |
|---|---|
| `run.sh` | the runs, in order |
| `seal_small.py` | sealing in batches of 20, written for this comparison. The other scripts are those of the older directories |
| `sealer_cost.txt`, `sealer_memory.txt`, `host.jsonl` | the output, and the machine before, during and after |
| `run2.sh`, `limit_cost.txt`, `limit_memory.txt`, `host2.jsonl` | the same for the second series |
| `run3.sh`, `check_cost.txt`, `check_memory.txt`, `host3.jsonl` | the same for the third series |
| `verdicts.py`, `verdicts_*.txt` | every verdict of two trees |
| `seal_cause.sh`, `seal_cause.txt` | sealing in batches of 20 with the file check of 434 switched off |
| `evaluate.py` | medians, spread, the rule |
