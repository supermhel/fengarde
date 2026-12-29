# The real network recording, December 2026

Label: **real recording, own cloud lab, not independent.**

*Added 2026-12-25: the Windows half has been recorded since. See
[the report of both halves](windows-recording-2026-12-25.md). The text below describes 2026-12-24.*

**In one self-made, quiet DNS-tunnel recording, FENGARDE kept Zeek's connection id intact and joined all 36 planned
same-connection alert pairs, none wrong; this shows neither causality, direction nor generality.**

**In short.** The first attempt was complete, so it is the one that counts. FENGARDE drew all 36 planned network links,
and none was wrong. **The gate of ADR-012 is still not passed:** its verdict is `insufficient_n`, "not enough data". It
needs a Windows recording beside this one, and there is none yet. No claim changes its status with this report.

All times are UTC. The rules, the plan and the pass marks were fixed before the recording:
[plan](../design/proposals/2026-12-real-network-capture.md), [ADR-012](../design/adr/012-causal-evidence-keys.md),
recipe [`lab/network`](../../lab/network/README.md).

## Result per half

The grader ran on commit `a99cbc8d`, after the checksums of all files had been pushed. Zeek is the sensor that counts.

| | Pass mark | Network half | Windows half |
|---|---|---|---|
| Recorded | both halves | yes | **no** |
| Planned links that could be graded | at least 40 in all, 15 per half | 36 of 36 | 0 of 82 |
| Precision (drawn links that are right) | lower bound at least 0.90 | 36 of 36; 95 % interval 0.904 to 1 | none |
| Recall (planned links that were drawn) | at least 0.80 | 36 of 36; 0.904 to 1 | none |
| Direction | at least 0.95 | 36 of 36; 0.904 to 1 | none |
| Wrong links outside the planned attack | count as wrong | 0 | none |

All intervals are Wilson 95 %. The network half meets each mark on its own. For precision that is as close as it can
be: with one wrong link of 36 the lower bound would have been 0.858.

**Why the verdict is "not enough data".** The grader gives four reasons, and all of them were known before the
recording, because the plan holds only 36 network links and one kind of attack:

- 36 gradable links, 40 are needed;
- 1 storyline, 4 are needed (the three clients are variants of one attack and count as one);
- 1 half with at least 15 links, 2 are needed;
- the largest storyline holds all links, at most 40 % is allowed.

## How much 36 of 36 is worth

**It is nearly true by construction.** The truth (address, port and time) and FENGARDE's link (Zeek's `uid`) come from
the same sensor record, the one that triggered the alert. So the figure shows that the rule fired in every burst, that
the `uid` came through FENGARDE unchanged, and that neighbours in time were joined. It could have failed at each of these
steps. It does not show that FENGARDE finds a connection that is hard to find.

**The 36 links are not 36 independent trials.** They sit on 18 connections, two on each, and all belong to one
storyline. The Wilson intervals above treat them as independent, so they look more certain than they are.

**Simple guesses, on the same 54 steps:**

| What joins two alerts that follow each other | Right, of the links drawn | Wilson 95 % lower bound |
|---|---|---|
| Zeek's `uid` (what FENGARDE does) | 36 of 36 | 0.904 |
| Address and port, without looking at the time | 36 of 39 | 0.797 |
| Client address only | 0 of 51 | 0 |
| Time only | 0 of 53 | 0 |

Address and port alone find all 36 links too. They draw 3 wrong ones, because client N3 uses three ports a second time.
A separate AI session, started by the project itself, checked this report and computed the three guesses first. That is
not an independent review. [`baselines.py`](../../lab/network/baselines.py) was written afterwards and gives the same
figures. Its command, once the archive is unpacked (last section):
`python lab/network/baselines.py lab/network/runs/20261224T191917Z-capture/20261224T191917Z-capture-zeek`.

## Controls

| Control | What it does | Network half | Windows half |
|---|---|---|---|
| `key_shuffle` | mixes up the connection ids; the result must collapse to a quarter or less | **collapsed**: recall 0.083 (3 of 36), precision 0.081 (3 of 37) | not testable |
| `mirror` | turns all times round | ok | not testable |
| `swap` | swaps the times of two linked steps | ok | not testable |
| `shift_1h` | moves all times by one hour | ok | not testable |

No control failed. "Not testable" is not a failure, but it is not a pass either.

- **The three time controls say little here.** For network links the direction is the order in time, in the truth file
  and in FENGARDE alike. The grader itself says that an "ok" is then no evidence for direction.
- The grader does not print the `key_shuffle` figures while the verdict is `insufficient_n`; it only names the half as
  holding on its own. The figures above were read out afterwards with the grader's own functions and its fixed seed, on
  the same files. Nothing was changed.

## What FENGARDE saw

- 54 graded steps: each of the 18 planned connections with its 3 bursts. All come from one rule, `common_dns_exfil` (40
  different names in 60 s). Its sibling `common_dns_tunnel_by_domain` stays silent by design when the first has fired.
- 3 more steps are the port scans, one per client, from `common_refused_connection_scan`. One such alert covers 16
  connections, so it belongs to no single one: not gradable, as planned.
- The background client raised no alert.
- **Zeek** gave each of the 18 long connections one `uid`, over 798 to 1519 s, and missed no byte.

**Suricata, reported beside it and never pooled:** the same packet file gives the same result, 36 of 36 with 0 wrong,
the same controls and the same `key_shuffle` figures.

## Every attempt

| Attempt | Result |
|---|---|
| 1, `20261224T191917Z-capture` | **complete**, and therefore the one that counts |

No other attempt was made. The [list of attempts](network-recording-attempts.md) was pushed before the start, the
[checksums](network-recording-attempt-1.sha256) before anybody looked at a sensor or grader result. Before it, one trial
with the new clock watch passed (`20261224T190106Z-trial`); trials never count. On the same day the machine had run two
trials that are [reported separately](network-lab-trial-2026-12-24.md).

**So that others can check this,** two more things are public since that check by a separate AI session of the
project:

- [The lab's own log](network-recording-attempts-log.txt), `runs/attempts.log`, unchanged. `start.py` writes a line at
  each start and each end. It names three captures at 07:39 and 07:42 that nobody started: the test suite wrote those
  lines, and the test was then corrected ([report of the trials](network-lab-trial-2026-12-24.md)).
- [The files of the third trial](network-recording-trial-3.tar.xz) (43,648 bytes,
  [SHA-256](network-recording-trial-3.tar.xz.sha256)), checked like those of the recording: only lab addresses, made-up
  MAC addresses and names of the plan.

**What is still missing:** the files of trials 1 and 2 are not public, only their report and the SHA-256 of their packet
files. **What cannot be proven:** the log is a plain text file on one machine. It would not show an attempt that somebody
had deleted from it, or one on another machine.

**Why it is complete:** all four clients report `DONE`. tcpdump kept 8004 of 8004 packets, 0 dropped. All 67 planned
conversations are there and no other. No planned query or scan was more than 1.4 ms late. Both sensors read the file to
its end.

## Did the machine pause, or its clock jump?

No sign of it. The [limits](../design/proposals/2026-12-real-network-capture.md) (section 9) were fixed before.

| Comparison | Seen | Limit |
|---|---|---|
| Longest time between two of the 2316 readings, on four clocks | 1.002 s | 3 s |
| Wall clock against the monotonic clock | 0.02 ms | 500 ms |
| Boot clock against the monotonic clock | 0.18 ms | 500 ms |
| Wall clock against an outside clock, 79 readings | moves by 0.98 s; one second is how exact that clock is | 2 s |

A pause of up to about 3 s would not be noticed by these comparisons. Six packets carry a time 1 to 3 microseconds
before the packet in front of them; that is the order in which tcpdump wrote them, far below any limit.

## Machine

A cloud session of the project owner: KVM virtual machine, 4 CPUs (Intel Xeon, 2.10 GHz), 15.7 GiB RAM, Ubuntu 24.04.5,
kernel 6.18.44, Docker Engine 29.10.2, Compose 5.8.1. Recipe at commit `fe6738a5`. The four images are those of
`lab/network/images.env`, by digest: Zeek 9.0.1, Suricata 8.0.8, netshoot 0.17, BIND 9.20.

## What it does not show

- **It is not independent.** The same people wrote the plan, the traffic, the reader of the truth, the grader and
  FENGARDE.
- **It is one kind of attack**, a DNS tunnel, made so that the rule fires: each burst holds 43 new names and the rule
  needs 40. It says nothing about a tunnel that stays below that, or about any other attack.
- **The intervals are not a promise about new attacks.** The 36 links come from one plan that repeats itself, on 18
  connections.
- **It is a quiet network.** One background client asked for three names in turn. A real network has far more
  traffic, and more connections that could be mistaken for each other.
- **It does not test the running product.** The grader reads the sensor logs from files and calls the normalizing,
  detection and correlation code directly. No collector, no message bus, no store and no console were involved.
- **Links between alerts of one connection only.** The scan and the tunnel of one client are not joined by such a link.
- **Nothing about process trees**, the other half of the gate, and nothing about Docker Desktop.

## What would earn a full verdict

A complete Windows recording with the kit in `lab/windows`: 82 planned process links in four different attacks. Together
that would be 118 links, and at most 5 of them may be wrong. The network half does not have to be recorded again.

## The files, and how to check the result

The owner decided that the files of this recording are public. All 33 are in one archive,
[`network-recording-attempt-1.tar.xz`](network-recording-attempt-1.tar.xz) (319,508 bytes, 10 MB unpacked), with
[its own SHA-256](network-recording-attempt-1.tar.xz.sha256). The
[checksums of the single files](network-recording-attempt-1.sha256) are the ones published before anybody looked at a
result; they have not changed since.

This unpacks the archive, compares every file with those checksums and runs the grader again. It needs Linux with
Python 3 and PyYAML, no Docker. Run it in the main folder of the repository:

```sh
(cd docs/reports && sha256sum -c network-recording-attempt-1.tar.xz.sha256) &&
mkdir -p lab/network/runs &&
tar -xJf docs/reports/network-recording-attempt-1.tar.xz -C lab/network/runs &&
(cd lab/network/runs/20261224T191917Z-capture &&
 grep '^[0-9a-f]' ../../../../docs/reports/network-recording-attempt-1.sha256 | sha256sum -c --quiet) &&
python eval/real/storyline_gate.py \
  --network lab/network/runs/20261224T191917Z-capture/20261224T191917Z-capture-zeek \
  --network lab/network/runs/20261224T191917Z-capture/20261224T191917Z-capture-suricata \
  --out /tmp/network-recording-grade.json
```

Tried in a clean clone on 2026-12-24: it gives the same figures, and the result file was the same byte for byte as
that of the first run. A later version of FENGARDE may give others.

**What was checked before the files went public.** The only IP addresses are the six of the lab network. The five MAC
addresses are made up by Docker, and all DNS names have the form of the plan. No name, address or id of the machine or
of a person was found. Every byte of the packet file was assigned to a field, and none is left over. Readable strings
of six or more characters lie in three places only: in DNS names (15,564), in packet headers (497), or across the last
two bytes of a DNS answer, the lab address `10.213.53.53`, and the next packet's record header (42).
