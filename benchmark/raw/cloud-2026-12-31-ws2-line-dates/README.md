# WS-2 reads the date of a line more cheaply

Pull request 430 made WS-2 read the date of every text line; an sshd line got about 16 µs dearer (`../cloud-2026-12-30-after-429-430-432/`).
`e7e251eb` reads each date text once and fits its year with integers. Part 1 asks: are the answers the same, and what does it save?
Part 2, the live stack on this code, has its own directory.

| Tree | What it is |
|---|---|
| `4f155379` | `main` right before the merge of 430: WS-2 did not read this date |
| `be24e6e3` | `main` before this change |
| `e7e251eb` | this change |

## The rules, written and committed before the runs

Known when they were written: the cause from the older directory. Before the commit `ws2_dates.py` ran a few times on an earlier form of the change
(`c81483d9`) to try it out; the values jumped between two speeds of the machine, so `ws2_dates.txt` and `rule_cost.txt` got 16 rounds instead of 8.

One value per process, the fastest pass where it makes several. Trees run in turn, the order changes every round. A cost **moved** when the medians
differ by more than 5% **and** at least three quarters of the rounds point the same way. This is the rule of the older directory.

1. **Same answers:** `same_dates.py` finds no difference between `be24e6e3` and `e7e251eb`. One difference is a failure, and the change is not used.
2. **Cheaper:** an sshd line of the harness moved down against `be24e6e3`.
3. **Not dearer for others:** no other kind of line in `ws2_dates.py` moved up against `be24e6e3`, also not where every line has
   another date text, so that remembering them is of no use. If one did, it is named in `docs/guides/sizing.md`.
4. **Is the cost of 430 gone?** Only if WS-2's whole mix did not move against `4f155379`. Otherwise the rest is stated.
5. **`perf-zero-infra`:** WS-2's code changes, so its figures are measured again: two full runs of the recorded command on `e7e251eb`, two on
   `be24e6e3` beside them. The claim gets the range of the full runs and single processes on `e7e251eb`, whichever way they go.

## Files

`run.sh` makes them all, one after the other: `ws2_dates.txt` (by kind of line), `rule_cost.txt` (WS-2 and WS-4, whole mix), `zero_infra.txt` and
`full-*.json` with `.host.jsonl` (the zero-infra harness), `same_dates.txt` (the comparison of the answers).
