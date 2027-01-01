# Before and after pull requests 429, 430 and 432

Asked: did one Redis user per service (429), the date in the line (430) and the sealer's memory fix (432) move the figures of
the register rows `perf-zero-infra`, `perf-live`, `perf-measured-capacity` and `sealer-verify-time-linux`?

| Tree | What it is |
|---|---|
| `a27545ff` | the code of the live figures (loadtest 11k) |
| `46840886` | the code of the zero-infra figures (loadtest 10b) |
| `c055a3c3` | the sealer before pull requests 407 and 432; its code is that of the verify table's run (`d921f74d`) and of `a27545ff`, tests aside |
| `8cf63c17` | `main` with 429, 430 and 432 |
| `4f155379` | `main` right before the merge of 430, for the cause in WS-2 only |
| `affe4f26` | the branch of the joined claims with that `main` merged in, so what `main` will be. Only WS-2 and rule files differ beyond comments and tests |

## When a cost counts as moved, written before the runs

One value per process: the fastest pass where a process makes several, else its only one. Trees run in turn, the order changes
every round. A cost **moved** when the medians differ by more than 5% **and** at least three quarters of the rounds point the same way.
Not moved: the figure stands. Moved for the worse: the row does not go back to PASS on this comparison; its figure is measured
again, or the row stays INSUFFICIENT with the cause.

## Files

| Script | Output | What |
|---|---|---|
| `run.sh` | `rule_cost.txt`, `redis_cost.txt`, `zero_infra.txt`, `sealer_cost.txt`, `sealer_memory.txt`, `sealer_growth_*.txt` | first series, 05:33 to 06:20 UTC; machine in `host.jsonl` |
| `run2.sh` | `full-*.json` with `.host.jsonl` each, `ws2_cause.txt`, `sealer_memory2.txt` | second series, after the first had shown that WS-2 costs more: the recorded command in full, the cause, large checkpoints |
| `verify.sh` | `verify_affe4f26.txt`, `verify_c055a3c3.txt` | third series: the recorded sealer verify runs again, because one verify cost had moved; machine in `verify.host.jsonl` |
| `evaluate.py` | | medians, spread and the rule above; `--tables` prints the tables of `benchmark/loadtest.md` section 11l |

Nothing else was started on the machine but the session itself, which wrote texts and searched files during the third series. `rule_cost.py`,
`seal_cost.py`, `mem.py` and `record.py` are those of the older directories. The scripts take a directory of trees, each a `git archive` of its commit.

* After it had run, `run.sh` got the new spelling of one argument (`217x13762 13646`, the same log as before), because `sealer_memory.py` had
  learned uneven checkpoints for the second series. `evaluate.py` and two line breaks in `ws2_cause.py` changed afterwards as well, no measured code.
* For `verify_c055a3c3.txt` the tree had the test file of `affe4f26`: only that one can drop the files from the page cache (`--cold`). The sealer's own code was the old one.
* Not measured here: the live stack, the login per service (429), a second copy of the seal.
