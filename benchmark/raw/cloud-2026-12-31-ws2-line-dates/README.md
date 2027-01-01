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

## What came out (written after the runs)

CPU µs per event, median of 16 rounds.

| Line | `4f155379` | `be24e6e3` | `e7e251eb` | against `be24e6e3` |
|---|---|---|---|---|
| sshd, as the harness writes them | 74.0 | 91.5 | 85.7 | -6.4%, lower in 13 of 16: moved |
| sshd, 20 a second | 72.9 | 93.8 | 83.0 | -11.4%, 13 of 16: moved |
| sshd, every line another date | 75.2 | 94.1 | 94.2 | +0.1% |
| sshd, ISO, every line another date | 76.2 | 88.8 | 90.6 | +2.0%, dearer in 11 of 16 |
| sshd without a date | 69.3 | 73.8 | 73.7 | -0.2% |
| CEF, every line another `rt` | 53.9 | 73.8 | 75.6 | +2.5%, dearer in 12 of 16 |
| cisco_asa | 52.1 | 54.0 | 54.3 | +0.6% |
| generic_syslog | 59.0 | 60.1 | 57.5 | -4.4% |
| WS-2, whole mix (`rule_cost.txt`) | 64 | 69 | 66 | -4.3%, 12 of 16 |

1. **Same answers: yes.** No difference in 57.4 million cases, 14.5 million of them random.
2. **Cheaper: yes**, by 6% for an sshd line of the harness and 11% when 20 lines share a second.
3. **Not dearer for others: yes**, by the 5% rule. Where every line has another date, remembering is of no use and may cost up to 2 µs.
4. **Is the cost of 430 gone?** In the whole mix it is below what the rule calls moved: 3.1% are left. For sshd lines it is not: about a third to a
   half of it is gone, 10 to 12 µs a line are left (14 to 16%), and a CEF line that carries a date costs 22 µs more than when WS-2 did not read it. A profile showed no single
   large part in the rest: the date itself, one more field to check, the time of receipt read twice.
5. **`perf-zero-infra`:** measured again; the figures are in `benchmark/loadtest.md` section 10d.
