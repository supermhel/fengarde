# Network lab: the first trials, 2026-12-24

Label: **real recording, own lab, not independent.** These are trials. A trial is never the capture, gets no truth
file and no checksum folder for the grader, and changes no claim. `start.py capture` was not started. (The files of
both trials carry this label. Since a change of the plan on the same day, recordings are labelled "own **cloud**
lab".)

The recipe is `lab/network` ([README](../../lab/network/README.md)), the plan is
[the accepted design](../design/proposals/2026-12-real-network-capture.md). All times are UTC.

## Result

| Question | Trial 1 | Trial 2 |
|---|---|---|
| Does Zeek give the long connection one `uid`? | **yes**, `CATOT41rOpfQsYDRjg` | **yes**, `CGaIDi1jUdr963GGRj` |
| Result of `check.py` | passed | passed |

**What "a 12 minute pause" means here.** The two bursts start 12 minutes apart. Between the last name of the first burst
and the first name of the second lie 673.8 s, and in them the plan sends six fixed names, one every 2 minutes. So no
silence on the wire was longer than 120 s. The trials show that Zeek keeps one `uid` over 798 s **with** these fixed
names.

**How many of them it needs.** I left fixed names out of copies of trial 1's packet file and read each copy with the
same Zeek image. These are edited files, not recordings.

| Left out, of the six between the bursts | Longest silence | `uid`s |
|---|---|---|
| any single one (six copies) | 149 to 240 s | 1 |
| every second one (two copies) | 240 s | 1 |
| the first two; the last two | 269 s; 285 s | 1 |
| the two in the middle | 360 s | **2** |
| all six | 674 s | **2** |

This fits Zeek's own limit of 5 minutes for a silent TCP connection. So not every single name is needed, but no
silence may reach 5 minutes. The plan's longest silence is 2 minutes.

## Every attempt

The owner's task for this session allowed at most five trials; that limit stands in no file of the repository. Two were
run, both to the end, none failed.

| Attempt | Commit | Clean start | Result |
|---|---|---|---|
| `20261224T074236Z-trial` | `4a0274cc` | yes, first run on this machine | passed |
| `20261224T080115Z-trial` | `d295f868` | yes, after `remove.py` | passed |

Trial 2 was run because the recipe had changed after trial 1 (fix 2 below). During trial 1 a small test web server from
the network check was still running on the host; nothing on the lab network used it. It was stopped before trial 2.

`runs/attempts.log` on this machine also names three captures: `20261224T073900Z-capture`, `20261224T074221Z-capture`
and `20261224T074223Z-capture`. **Nobody started them.** They come from the test suite, which wrote its made-up capture
into the real log (fix 2). They have no run folder. The lines were left as they are.

## What was fixed

| Fix | Found | Commit |
|---|---|---|
| 1. The recorder leaves out IGMP. When the lab bridge comes up, the host's own kernel reports its multicast group (`10.213.53.1 > 224.0.0.22`, group `224.0.0.106`). tcpdump kept that packet, and the strict packet reader refuses a file with any packet that is neither TCP nor UDP. A whole recording could have been lost. The reader stays as strict as before. | before trial 1, with the network up and no plan traffic | `4a0274cc` |
| 2. The test suite no longer writes into the real `runs/attempts.log`. Each run of the tests had added a capture that never took place. | after trial 1 | `d295f868` |

Each fix has a test without Docker that fails without it. `traffic/plan.py` is unchanged.

**Limits of fix 1.** Its test only compares the text of `compose.yml`. That the filter works was seen by hand: of the
7 packets of the file with the report, `ip and not igmp` leaves 6. It leaves out IGMP only. If the host sends other
multicast into the lab, such as mDNS, the recorder keeps it and the strict reader refuses the file. That loses a run,
it does not pass a wrong one. This machine sent none.

After the trials the recipe's label and two of its messages were changed to fit the new plan. No trial has run since;
nothing that records, reads or checks packets changed.

Fix 2 matters outside this machine too: wherever `test_network_lab.py` ran before, `lab/network/runs/attempts.log` may
name captures without a run folder.

## What the trials checked

| Check | Trial 1 | Trial 2 |
|---|---|---|
| Packet file | 428 packets, 51,045 bytes, read whole by the strict reader; 20 conversations, 20 planned | the same numbers |
| tcpdump | 428 captured, 428 received by the filter, **0 dropped by the kernel**; it printed no line about the interface | the same |
| Zeek's own count of missed bytes on the long connection | 0 | 0 |
| Long connection (port 40000) | 798.0 s; 93 queries, all under the one `uid`: 86 different burst names, 7 fixed names | the same |
| 16 closed ports | all 16 refused; 16 `REJ` rows in Zeek, 16 flows in Suricata | the same |
| Second server (`.54`) | both queries answered | the same |
| Source port 40001 used twice | closed for 357 s, then opened again: 2 `uid`s in Zeek, 2 flows in Suricata | the same |
| Background client (UDP) | 45 of 45 queries answered | the same |
| Suricata | long connection: 1 flow; file read to the end | the same |
| Clients | both report `DONE`; largest delay against the plan 4 ms | both report `DONE`; 0.5 ms |

Zeek gives **each** UDP query of the background client its own `uid` (45 of them), Suricata makes one flow of all. The
design leaves UDP out of the storylines for this kind of reason; it had guessed that Zeek waits about a minute.

## Is there a way to the internet?

None was found. One possible way through the host was not tried (below).

Checked on the running lab during both trials, with reads that put no packet on the lab network, and once before
trial 1 on a scratch copy with probes.

| Check | Result |
|---|---|
| Docker's view of the network | `internal=true`, no IPv6, no published port on any container |
| Route to an outside address, from both clients and the recorder | none ("Network unreachable") |
| Name resolution of an outside name | none |
| Probe to a container on another Docker network, from a lab client | "Network unreachable"; the same probe from the normal Docker network connects |
| Worst case: a container gives itself a default route (needs `NET_ADMIN`; the clients have no capability at all) | both probes time out: to the other container, and to `192.0.2.1`, the next hop of this machine's own network card. The host's drop rule for this network counted the 3 packets to `192.0.2.1` |

**The lab can reach the host itself** at `10.213.53.1`, so any service of the host that listens on all addresses. This
is how Docker builds an internal network. It is a way to the internet only if such a service passes traffic on. On
this machine the proxy for outgoing traffic listens on the loopback address only; one other service of the cloud
environment listens on all addresses and **was not tried**, so this way is not ruled out. Docker's option
`com.docker.network.bridge.gateway_mode_ipv4: isolated` closed it in a scratch copy (host: timeout; both name servers:
still reachable). The recipe was not changed, because nothing in the plan needs it.

No probe was sent to a host on the internet; `192.0.2.1` is the cloud machine's gateway. The machine has its own rules
for outgoing traffic, so a failed probe to the internet would not have shown whose rule stopped it.

## Machine and versions

| | |
|---|---|
| Machine | cloud container in a KVM virtual machine, 4 CPUs (Intel Xeon, 2.1 GHz), 15.7 GiB RAM, no swap |
| System | Ubuntu 24.04.5, kernel 6.18.44 |
| Docker | Engine 29.10.2, Compose 5.8.1, containerd 2.4.3; the engine was not running and was started by hand |
| Not covered | Docker Desktop on Windows, for which the recipe was written |

| Image | Digest (as in `images.env`) | Version it reports |
|---|---|---|
| `zeek/zeek:9.0.1` | `sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0` | 9.0.1 |
| `jasonish/suricata:8.0.8` | `sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3` | 8.0.8 |
| `nicolaka/netshoot:v0.17` | `sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a` | Python 3.14.10, tcpdump 4.99.6, libpcap 1.10.7 |
| `internetsystemsconsortium/bind9:9.20` | `sha256:1b79cac9c1f83c459a0171dd62130f2b195807afa192e9b4287cb67f07b84aed` | 9.20.32 |

Nothing else was pulled. The four pulls took 18 s together: 506 MB to download, 2.1 GB on disk.

## Load, steal time and memory

Read every 5 s from before the start until after the check.

| | Trial 1 | Trial 2 |
|---|---|---|
| Readings | 212 over 1055 s | 202 over 1001 s |
| Load (1 minute): mean, highest | 0.04, 0.35 | 0.08, 1.02 |
| CPU busy: whole run, worst 5 s | 1.1 %, 15.6 % | 0.7 %, 18.6 % |
| Steal time: whole run, worst 5 s | 0.10 %, 0.80 % | 0.03 %, 0.35 % |
| Available memory, lowest | 15,316 MB | 15,327 MB |

Load and "CPU busy" are weak numbers here. This kernel counts busy time by looking 250 times a second
(`CONFIG_HZ=250`, `CONFIG_TICK_CPU_ACCOUNTING=y`), and work in short timed bursts, as in this plan, can fall between two
looks. The better sign that the machine kept up is the traffic itself: no planned packet was more than 4 ms late.

## Did the clock jump?

No. Three comparisons:

1. **In the packet file.** tcpdump stamps each packet with the wall clock. The TCP timestamp inside the packet comes
   from the sender's monotonic clock, which a clock step does not move. A jump would show as a step between the two.
2. **On the machine.** Wall clock against the monotonic clock, every 5 s.
3. **Outside.** Once a minute the `Date` header of a public web server, which is exact to one second only.

| | Trial 1 | Trial 2 |
|---|---|---|
| 1. Packet time against TCP timestamp, long connection, 286 packets over 798 s | stays within 1.3 ms | stays within 1.5 ms |
| Packets that go back in time | 0 of 428 | 0 of 428 |
| 2. Wall clock against monotonic clock | stays within 0.004 ms | stays within 0.044 ms |
| 3. Difference to the outside clock | between -0.05 s and 0.54 s in all 18 readings | between -0.05 s and 0.23 s in all 17 readings |

The first comparison covers the long connection from its first packet to its last, the other two the whole run. The
machine runs no time service.

**What this says about a pause of the whole machine.** If only the wall clock counts it, comparison 2 shows it; if
neither clock counts it, comparison 3 does, from about a second on. **If both clocks count it, all three comparisons
pass.** Then only a late event gives it away: no reading came more than 2 ms after its 5 s mark, and no planned packet
more than 4 ms late. So a pause longer than about 5 s is ruled out for both trials. A shorter one that ended before
the next reading or packet was due would not have been noticed.

## Not proven

- **Anything about FENGARDE.** No event went through the pipeline and nothing was graded.
- **The full plan.** Clients N2 and N3, six connections that take turns, and 37 minutes of traffic have not run. The
  trial covers a short form of the second server and of the reused port.
- **A silence longer than 120 s.** BIND answered every TCP query with a keep-alive time of 360 s, but the plan never
  needs more than 120 s, so this was not put to the test.
- **`start.py sensors`** and the ways a run can fail, with real containers. They are tested with made-up runs only.
- **Another machine.** Both trials ran on one cloud machine on one day.
- **A pause in the middle of a recording.** Neither trial had one.
- **An independent view.** The same people wrote the plan, the reader and FENGARDE.

## What the real recording still needs on a machine like this one

Speed, memory and disk are no concern: no packet was more than 4 ms late, 15 GB of memory stayed free, and the
estimate for the capture's packet file is 1 MB (from the 365 bytes per query of the trial).

1. **The plan itself was not ready.** It assumed Docker Desktop on the owner's PC. The owner had decided on 2026-12-24
   to use a cloud machine; that is now section 9 of the [plan](../design/proposals/2026-12-real-network-capture.md), a
   dated change made after the trials and before any recording. No pass mark changed. Still to follow: ADR-012 and the
   grader name the label without "cloud".
2. **The control checks in `eval/real/` merged first**, and the recording made from that `main`. The first complete
   recording counts, whatever it shows.
3. **The engine started and the four images pulled again.** A new cloud machine has neither.
4. **About 45 minutes in which the machine is not paused.** An idle cloud session is paused, so something has to stay
   active in it for the whole run. Seen here after the trials: the session stood still from 08:18 to 11:12, and the
   machine came back freshly booted, with its files but with the Docker engine and every other program gone. A
   recording under way would have been cut off, and it would still have to be reported as an attempt.
5. **Clocks read beside the run**, the machine's own every few seconds and one outside. The recipe itself does not
   notice every pause (see above).
6. **A list of attempts that outlives the machine.** `runs/attempts.log`, and the rule that no run becomes complete
   after a later capture, see only the checkout they run in. If a machine disappears in the middle of a run, the next
   one does not know about that attempt. So commit and push one line, "capture started" with time and commit,
   **before** each start.

## How its files can be kept when the machine goes away

`runs/` is ignored by git, and the machine is thrown away with everything on it. Proposed order, before anybody looks at
what the sensors found:

1. **Fix the content.** Commit and push the two checksum lists that `start.py` writes (`RAW-SHA256SUMS.txt` and
   `sensors/1/SHA256SUMS.txt`). They hold hashes and file names, no packets. From then on, a changed file can be
   noticed by anybody, and the push time is recorded outside the machine.
2. **Move the files.** Pack the whole run folder, failed attempts too, and hand it to the owner in the same session.
   Keep two copies in two places.
3. **Check the copy.** Unpack it and run `check.py` on it. Tried with trial 1: 39 KB packed, the unpacked copy was
   identical and passed; after one byte was added to one file, the check named that file.

**Open for the owner:** where the second copy lives. The packet file holds only traffic between the lab's own
containers, so it could also be published, and then an outside reviewer could read it again with both sensors. Today's
rule is that captures stay local.

The files of these trials are not in the repository. The SHA-256 of their packet files, to recognise a copy:

| Trial | `raw/capture.pcap` |
|---|---|
| 1 | `f45b99b3dc700c4859a83dadb099af34246a7e2ef51fd73675055dfba662bc36` |
| 2 | `9ef5894093ba61f496e8bc79b39397492f7d219e1b611819f50a1045a55922bd` |
