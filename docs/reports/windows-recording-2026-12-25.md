# The real Windows recording and the causal gate, December 2026

Label: **real recording, own lab, not independent** (Windows half) and **real recording, own cloud lab, not
independent** (network half).

**The gate of ADR-012 passes on two real recordings that the project made itself, with attacks it wrote itself:
FENGARDE drew 82 of 82 planned process links and 36 of 36 planned network links, and none was wrong.**

**Read this first: the grader set the sender identity.** ADR-012 allows the word "causal" only for a sender that is
identified. Here the grader stamped a token on each recording itself. The collector (`ws1`) was not in the path, and no
real deployment with per-sender tokens is shown. Graded without a token, the same 82 process links appear, but all of
them as `asserted`, and ADR-012 does not allow the word "causal" for those.

**In short.** The second Windows attempt was the first complete one, so it counts. Together with the network recording
of 2026-12-24 the gate has enough links, storylines and bases, meets every pass mark and fails no control. The verdict
is `pass`. A third attempt, without exit records, was planned as a second variant and is listed beside it, never
pooled. A second grader, for links that FENGARDE reconstructs from the Security log alone, still says "not enough
data". Nobody outside the project can check the Windows half, because its recording files stay local. A separate AI
session that did not write this report reproduced the numbers of attempts 1 and 2, also with a script of its own; it
reviewed them before attempt 3 was added.

All times are UTC. The plan and the pass marks were fixed before both recordings:
[design note](../design/proposals/2026-12-real-network-capture.md), [ADR-012](../design/adr/012-causal-evidence-keys.md),
recipes [`lab/windows`](../../lab/windows/README.md) and [`lab/network`](../../lab/network/README.md). The full results
are [`storyline-gate-2026-12-25.json`](../../eval/real/storyline-gate-2026-12-25.json) (all recordings),
[`rd1-grade-2026-12-25.json`](../../eval/real/rd1-grade-2026-12-25.json) (attempt 2) and
[`rd1-grade-2026-12-25-noexit.json`](../../eval/real/rd1-grade-2026-12-25-noexit.json) (attempt 3).

## What was recorded

- **Where.** Windows Sandbox on the owner's PC: a throwaway Windows 11 Enterprise (build 26100, German locale) with
  4096 MB and no network. It is discarded when it closes.
- **What ran.** The kit's plan: four made-up attacks (takeover, document host, destruction, persistence), two runs
  each, plus background program starts. Everything is harmless and local.
- **What was written.** Windows Security, System and Sysmon records. Process exits were audited in attempts 1 and 2,
  not in attempt 3. Sysmon 15.22, Fluent Bit 5.1.5.
- **The plan** is [`fblab-plan.json`](../../lab/windows/fblab-plan.json), SHA-256
  `2c432cf2a75744da859bb5d9a71aa74ac2eddafa037a7a8208cd7f9239919239`. It was the same in all three attempts.
- **The network half** is the recording of 2026-12-24, unchanged:
  [its report](network-recording-2026-12.md). Zeek counts, Suricata is shown beside it.

## The three Windows attempts

| | Attempt 1, `run-20261225-071040` | Attempt 2, `run-20261225-073552` | Attempt 3, `run-20261225-075329` |
|---|---|---|---|
| Variant | with exit records | with exit records | without exit records (`-NoExitAudit`) |
| Workload started | 06:13:39 | 06:38:50 | 06:56:15 |
| Checks finished | 06:25:18 | 06:50:20 | 07:08:40 |
| Kit code | `main` at `311db01e` | commit `505863e2` | commit `505863e2` |
| Records | 6047 | 6028 | 4588 |
| Security 4688 / 4689 | 1450 / 1455 | 1446 / 1448 | 1449 / 0 |
| Marker | `INCOMPLETE.txt` | `DONE.txt` | `DONE.txt` |
| Counts for the causal gate | **no** | **yes** | **no**, only the first complete one counts |
| Causal gate on its own | `insufficient_n` | with the network half: `pass` | `insufficient_n` |

**Attempt 1 was incomplete for two reasons.**

1. **A real fault of the run.** One program copy was started again 3186 ms after its last start, by the workload's own
   clock. The plan asks for at least 3200 ms. A pause in the workload script had ended early.
2. **A fault in the kit's own check.** Fluent Bit writes Sysmon's process number without quotes. The check read only
   quoted values, so it reported 0 Security starts for every storyline. Counted again separately, all 120 planned
   storyline starts are in both logs.

**The order of events.** Attempt 1 was graded at 06:31, and its result was already 82 of 82. The kit was corrected at
06:35:24 (commit `505863e2`): the check reads plain numbers, and the pause is repeated until the clock says it is over.
Attempt 2 was started at 06:35:53. So the correction came after the first result was known. The plan, the grader and
the pass marks did not change. The corrected check still calls attempt 1 incomplete, because of the 3186 ms.

**Attempts 1 and 3 graded on their own**, listed and never pooled: each has 82 of 82 `process_tree` links right and 82
of 82 found, and each gives `insufficient_n`, because it is one basis only.

Windows recordings from before 2026-12-23 never count. No line about the Windows attempts was published before they
started, so outsiders cannot rule out an attempt that is not listed. That these were the only three attempts after the
cutoff rests on the project's word.

**The pause between launches holds by the workload's clock.** In Sysmon's own start times the shortest gap between two
starts of one program copy is 2943 ms in attempt 1, 3011 ms in attempt 2 and 2882 ms in attempt 3. The kit's test names
3000 ms as the floor for clear pairing. Pairing of Security and Sysmon starts is still one to one: 1449 of 1450, 1446
of 1446 and 1448 of 1449 starts are paired, and none is ambiguous.

**A second gap in the kit's check, closed after the recordings.** The check looked for a storyline start in the
Security log by process number and program. Windows reuses numbers, so it could accept a recording that lacks a start
when another start had the same two (possible for 2 of the 120 starts in attempts 1 and 2, and for 4 in attempt 3). A
missing start would lower the result, never raise it. The check now compares the start time too. Run again over all
three recordings, it finds all 120 storyline starts and every deep chain level in each, and the markers stay as they
are.

## Pass marks, fixed before the recordings

| Mark | Needed | Result |
|---|---|---|
| Gradable links | at least 40 | 118 |
| Storylines | at least 4 | 5 |
| Bases with at least 15 links | 2 | 2 |
| Largest share of one storyline | at most 40 % | 30.5 % |
| Precision (drawn links that are right), Wilson 95 % lower bound | at least 0.90 | 0.9685 |
| Recall (planned links that were drawn) | at least 0.80 | 118 of 118 |
| Direction | at least 0.95 | 118 of 118 |
| Shuffled keys | at most a quarter of the result | collapsed |
| Order controls | none may fail | none failed |

Each basis also has to hold on its own (recall, direction, its own shuffled keys, precision at least 0.90). Both do.
With 118 links the precision mark allows at most 5 wrong ones.

## Result per basis

| Basis | Precision | Recall | Direction | Wilson 95 % lower bound |
|---|---|---|---|---|
| `process_tree` (Sysmon, Windows) | 82 of 82 | 82 of 82 | 82 of 82 | 0.9552 |
| `network_flow` (Zeek) | 36 of 36 | 36 of 36 | 36 of 36 | 0.9036 |
| **both** | **118 of 118** | **118 of 118** | **118 of 118** | **0.9685** |

All 82 planned process links and all 36 planned network links were gradable. No wrong link was drawn outside the
storylines. One right link outside them was drawn and counted for nothing.

## Result per storyline

| Storyline | Basis | Links planned and gradable | Right | Wrong |
|---|---|---|---|---|
| takeover | `process_tree` | 20 | 20 | 0 |
| document host | `process_tree` | 20 | 20 | 0 |
| destruction | `process_tree` | 22 | 22 | 0 |
| persistence | `process_tree` | 20 | 20 | 0 |
| DNS tunnel | `network_flow` | 36 | 36 | 0 |

The two runs of one attack count as one storyline, and so do the three clients of the DNS tunnel.

**Steps that were not gradable:** 18 alerts that are no process start, 10 that belong to no storyline, and 3 whose
records name several connections (the port scans).

## Keyed coverage, per basis and source

| Basis and source | Alerts with any key | Alerts with a key that can link |
|---|---|---|
| `process_tree`, Windows (Security and Sysmon) | 110 of 222 (49.5 %) | 102 of 222 (45.9 %), process keys |
| `network_flow`, Zeek | 222 of 222 (100 %) | 222 of 222 (100 %) |

The other 8 Windows keys are logon keys from event 4672, and they never link. Security 4688 alerts carry no key: every
process link runs between Sysmon alerts.

## How hard the test was

- **A plain guess does nearly as well.** Take, for each process, the latest alerted process that had the parent's
  process number. On the storylines of attempt 2 this draws 83 links, 82 of them right. So the recording shows that the
  links are right. It hardly shows that Sysmon's id beats a process number.
- **The 82 links are 41 different ones, each run twice.** Only direct parent and child pairs count. The three deep
  chains, alerted at both ends only, get no causal link.
- **Other evidence agrees.** Sysmon's numeric parent process number agrees with the truth for 1397 of 1397 program
  starts with a known parent in attempt 2.
- **Forged copies fail.** With four pairs of shells swapping their ids, 60 of 78 drawn process links are right and the
  verdict is `fail`.
- **Shuffled keys collapse every time.** In 40 shuffles of attempt 2 and the network half, no precision or recall,
  pooled or per basis, stays above a quarter.


## Controls

| Control | What it does | Result |
|---|---|---|
| shuffled keys | mixes up the ids; the result must collapse to a quarter or less | precision 1.0 to 0.1136, recall 1.0 to 0.0847 |
| `mirror` | turns all times round | ok on every storyline; 4 of 82 process links still read as right |
| `swap` | swaps the times of two linked steps | ok on every storyline |
| `shift_1h` | moves all times by one hour | ok on every storyline |

4 of the 82 process pairs have the same time in both records. A tie stays right when the times are turned round.

**Evidence for direction comes from `process_tree` only.** There a key says who is the parent. On `network_flow` the
direction is the order in time, in the truth and in FENGARDE alike, so its three time controls cannot show direction.

ADR-012 also names `key_drop`, `key_collide` and `key_forge`. This grader does not run them on the recordings. They run
in the test gate on made-up data.

## Reconstructed links: still not enough data

FENGARDE can also guess a parent from the Security log alone, without Sysmon's ids. These links are labelled
`reconstructed` and are never causal. Sysmon is used here only as the truth.

| | With exit records (attempt 2) | Without exit records (attempt 3) |
|---|---|---|
| Program starts (4688) | 1446 | 1449 |
| Links drawn | 1396 | 1397 |
| Starts with a known parent (gradable) | 1397 | 1396 |
| Right, of the drawn links | 1396 of 1396 | 1396 of 1397 |
| Found, of the gradable starts | 1396 of 1397 | 1396 of 1396 |
| Wilson 95 % lower bound of precision | 0.9973 | 0.996 |

The one link counted as wrong is for a `wevtutil.exe` start that has a Security record and no Sysmon record. There is
no truth for it, so it counts against FENGARDE.

The verdict for both kinds is **`insufficient_n`** for one reason: one machine, and two are needed. Both kinds have
more than the 300 links needed. The control `pid_compress` also shows as not met, because it needs a graded cell and
none is graded with one machine. The other controls hold in both. `mirror` still draws 2 links in attempt 2 and 18 in
attempt 3, below its limit of 5 %.

Grading attempts 2 and 3 in one run gives the same two cells. That run also merges the two recordings in its causal
side figures, which are never to be pooled, so the two results are committed as two files.

One more figure, reported and not gated: the precision mark holds only up to 1 s of delivery delay. At 10 s of delay
recall falls to 0.028 (attempt 2) and 0.062 (attempt 3).

## What it does not show

- **It is not independent.** The same people wrote the plan, the attacks, the truth readers, the graders and
  FENGARDE.
- **The attacks are made up**, from the project's own plan, and built so that the rules fire. Nothing follows about an
  attack that raises no alert.
- **One PC, one sandbox image, one network lab, one DNS tunnel.** Repeats of a run add links, not evidence. The
  Wilson bounds are fixed pass marks, not a promise about new attacks.
- **High precision is what the ids are for.** Sysmon and Zeek assign them. The result shows that they arrive through
  FENGARDE's parsers, rules and correlation unchanged, and that the rules fire on real records.
- **An attacker who avoids or forges the keys is not covered.**
- **It does not test the running product.** The graders read the files and call the normalizing, detection and
  correlation code. No collector, message bus, store or console took part.
- **The sender identity was set by the grader** (see the top of this page).
- **No Suricata proof.** Suricata is shown beside Zeek and never pooled. Zeek is the counted sensor.
- **Nothing about logon sessions, agent sessions or other sources.**

## How to check it

**Network half: anyone can.** Unpack the published archive and run the commands in
[its report](network-recording-2026-12.md#the-files-and-how-to-check-the-result). Alone it gives `insufficient_n`, as
it did before.

**Windows half: outsiders cannot.** The recording holds the machine's own records and stays on the owner's PC. The
committed results hold the SHA-256 of each file, the counts and no record. A new recording with
[the kit](../../lab/windows/README.md) tests the same code, but it is a new recording and not this one.

With all five folders, on a checkout whose `eval/` and `services/` equal `main` at `0ccc81dd`:

```sh
python eval/real/storyline_gate.py \
  --capture <attempt 1>=machine-1 --capture <attempt 2>=machine-1 --capture <attempt 3>=machine-1 \
  --network <zeek folder> --network <suricata folder> \
  --out <file outside the repo>
python eval/real/rd1_capture_grade.py --capture <attempt 2>=machine-1 --out <file outside the repo>
python eval/real/rd1_capture_grade.py --capture <attempt 3>=machine-1 --out <file outside the repo>
```
