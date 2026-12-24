# Proposal: a real network capture for the causal-link gate

**Status, corrected on 2026-12-24: decided by the owner on 2026-12-23, except the downloads (section 2) and the time of
the capture.** The owner approved the four pinned images on 2026-12-24, and they were pulled that day on the cloud
machine of the [trials](../../reports/network-lab-trial-2026-12-24.md); when this note was written, nothing had been
downloaded. Still open: the time of the capture, which waits for the control checks (section 9), and where the second
copy of its files is kept (the report of the trials). No capture exists, and no claim changes with this note.

**Recorded on 2026-12-24, after all of this was fixed:** the first attempt was complete
([report](../../reports/network-recording-2026-12.md)). The owner decided that its files are public; they are kept in the
repository, beside that report.

**Changed on 2026-12-24, before any recording: it runs on a cloud machine, not on the owner's PC. See section 9.**
Where an earlier section says Docker Desktop, the PC or "own lab", section 9 applies. No pass mark changed.

**What it is for.** Four claims (`why-evidence`, `cap-causal-graph`, `causal-key-linked`, `causal-real-capture`) need
real captures that pass the ADR-012 gate: at least 40 gradable links, 4 storylines, 2 bases with 15 links each, no
storyline above 40 %, `key_shuffle` collapsing, and since 2026-12-23 the quality floors in section 6. The Windows kit
(`lab/windows`) covers the basis `process_tree`. This note plans the second basis, `network_flow`.

**How to read it.** Code facts were read at `b501cd70`. Link counts come from **simulated** logs run through the real
ws2, ws4 and ws8. **[UNVERIFIED]** marks what I know but did not check.

## 1. What counts as a real network capture

| Data | Verdict |
|---|---|
| Suricata or Zeek, unmodified, reads packets that real programs (a DNS client and server) exchanged | counts |
| The same, but our own scripts started the programs in our own lab | counts as **"real capture, own lab, not independent"**, and every report must say so |
| The same sensors on a public packet file | real, but not our lab; today's fixtures are this kind and were never graded for links |
| Packets built by a generator (scapy or similar), or log lines written by hand or by a script | does not count: this is the twin or the tests |

The public data sets stay out: OpTC was dropped (#241) and ATLASv2 has no stated licence
(`docs/design/ungraded-data-licences.md`).

## 2. Three ways to get it, all inside the owner's own lab

| | A: live sensors in containers | **B: record packets, read them later** | C: Linux VM with sensors |
|---|---|---|---|
| How | Zeek and Suricata listen on the server container's interface | `tcpdump` writes one packet file; afterwards each sensor reads that file, one at a time | the same as A or B in a Hyper-V VM |
| Network | Docker network created with `--internal` | same | private virtual switch |
| Extra RAM **[UNVERIFIED]** | 1.5 to 3 GB on top of Docker Desktop | under 1 GB on top of Docker Desktop | 2 to 4 GB |
| Disk **[UNVERIFIED]** | 1 to 2 GB images | same, plus a packet file under 50 MB | 10 to 20 GB |
| Truth from the same packets | only if packets are recorded too | yes, always | as A or B |
| Repeatable | no | yes: same file, same result | as A or B |
| Effort | medium: sensors and recording must run together | smallest: one step at a time | largest: a VM first, then A or B |
| Main risk | packets lost under load, different ones per sensor | offline reading is not live operation | most to install and to keep patched |

**Chosen: B.** The sensors, the truth reader and any later reviewer read the same bytes, and only one heavy
program runs at a time. Reading a packet file is a normal mode of both sensors, and the repo's fixtures were made that
way. The Hyper-V Windows lab VM is planned without a network adapter (the repo does not describe that yet). Setup B
leaves that VM alone.

**Downloads the owner would have to approve.** The table was written from memory. The licences were looked up on
2026-12-24, see below it:

| Name | Source | Licence | Size |
|---|---|---|---|
| `zeek/zeek@sha256:524cb0ce…249dd0` (9.0.1, digest in `zeek_json_real.json`) | Docker Hub, Zeek project | BSD | about 0.5 GB |
| `jasonish/suricata@sha256:d5a3a178…0bda2c3` (8.0.8, digest in `suricata_eve_real.json`) | Docker Hub, kept by a Suricata developer | GPL-2.0 | about 0.5 GB |
| `nicolaka/netshoot` (`dig`, `nmap`, `tcpdump`) | Docker Hub, one maintainer | mixed, check first | about 0.5 GB |
| a DNS server image (Unbound or BIND 9; image not chosen) | the project's own image if there is one | BSD or MPL-2.0 | under 0.2 GB |

**Licences, read on 2026-12-24 in the projects' own repositories.** All four images were pulled together: 506 MB.

| Program | Licence | Read in |
|---|---|---|
| Zeek 9.0.1 | BSD, three clauses | [`COPYING`](https://github.com/zeek/zeek/blob/v9.0.1/COPYING) |
| Suricata 8.0.8 | GPL-2.0 | [`LICENSE`](https://github.com/OISF/suricata/blob/suricata-8.0.8/LICENSE) |
| build files of the Suricata image | MIT | [`LICENSE.txt`](https://github.com/jasonish/docker-suricata/blob/master/LICENSE.txt) |
| BIND 9.20.32 | MPL-2.0, some parts under other notices | [`COPYRIGHT`](https://github.com/isc-projects/bind9/blob/v9.20.32/COPYRIGHT) |
| build files of netshoot 0.17 | Apache-2.0 | [`LICENSE`](https://github.com/nicolaka/netshoot/blob/v0.17/LICENSE) |
| tcpdump 4.99.6, in netshoot | BSD | [`LICENSE`](https://github.com/the-tcpdump-group/tcpdump/blob/tcpdump-4.99.6/LICENSE) |

An image also holds a Linux system and many other programs under their own licences; netshoot alone has dozens. Those were
not looked up one by one, and no licence file was found for the build files of the BIND image. The lab only runs the
images. FENGARDE does not ship them or any part of them.

The two sensor images may still be on the machine from 2026-11-05. I ran no Docker command, so I did not look.

## 3. Where the truth comes from

A small separate reader goes through the packet file and writes `network-truth.json`: one entry per conversation, with
addresses, ports, protocol, first and last packet time, and the storyline. It never sees a sensor log, and the grader
refuses a truth file that carries `flow_id`, `uid` or any other unknown field. A TCP conversation starts at a SYN and
ends at FIN or RST. The storyline comes from the client address, which the plan fixes before the capture (one client
container per storyline). The format is documented in `eval/real/network_truth.py`. The reader is not written yet.

**The truth can still share an error with the sensor:**

- Both read one file. A packet that `tcpdump` lost is missing for both. Record its drop counter; above 0, repeat.
- Both use the same clock and the same idea of a conversation (address, port, protocol, time). If that idea is wrong,
  for example after a very long pause, both are wrong together.
- The same people write the plan, the reader and FENGARDE. Someone else should read the reader's code.

## 4. Storylines and expected links

**What FENGARDE's rules allow.** ws8 opens an incident, and so draws links, only when one source shows two MITRE
tactics. On this traffic the default rules give two:

| Rule | Id | Fires on | Tactic |
|---|---|---|---|
| `common_refused_connection_scan` | `7b3e9d51-4c2a-4f86-a1d0-5e8c2b6f9a14` | 15 refused ports in 60 s, **Zeek only** | TA0007 |
| `common_dns_exfil` (`common_dns_tunnel_by_domain`, `5f3c9d18-…`, covers the same burst) | `a1b2c3d4-5e6f-4708-9a1b-2c3d4e5f6071` | 40 different names in 60 s | TA0011 |
| `common_ids_high_severity_alert` | `0331c311-7985-47c8-b554-682781ef1069` | a Suricata signature of severity 1 | none |

So **Suricata logs alone give no link at all** (0 of 64 in the first simulation): its signature rule has no tactic. A
Suricata run needs Zeek's `conn.log` for the scan. A scan alert covers many connections, so it is never gradable; it only
opens the incident.

**The plan.** Three variants of one attack, a DNS tunnel. Each variant is one client: a scan of 16 closed ports, then the
tunnel over 6 TCP connections that take turns, 3 bursts each. A burst is 41 to 45 new names. Links join the bursts of
one connection: 6 x (3 - 1) = 12. Suricata runs without signatures, so both sensors should give the same links.

| Marker | What differs | Links, Zeek | Links, Suricata + Zeek `conn.log` |
|---|---|---|---|
| FBLAB-N1 | another client sends normal DNS traffic at the same time | 12 | 12 |
| FBLAB-N2 | two DNS servers, three connections each | 12 | 12 |
| FBLAB-N3 | three source ports, closed and opened again halfway | 12 | 12 |
| **Counted as ONE storyline** | | **36** | **36** |

**The Windows half** (`lab/windows/fblab-plan.json`): four attacks, two runs each.

| Attack | Links per run | Parents | Links, 2 runs | Survivors of a shuffle, 2 runs: expected | simulated |
|---|---|---|---|---|---|
| takeover | 10 | 5 | 20 | 1.14 | 1.07 |
| document | 10 | 4 | 20 | 1.66 | 1.60 |
| destruction | 11 | 4 | 22 | 1.16 | 1.18 |
| persistence | 10 | 4 | 20 | 1.20 | 1.25 |

With the network that is 118 links and 5 storylines:

| Share of the largest storyline | takeover | document | destruction | persistence | network | links |
|---|---|---|---|---|---|---|
| all present | 16.9 % | 16.9 % | 18.6 % | 16.9 % | **30.5 %** | 118 |
| without takeover, document or persistence (20 links) | | | | | **36.7 %** | 98 |
| without destruction (22 links) | | | | | **37.5 %** | 96 |

All stay under 40 %, and 4 storylines remain. A lost network storyline cannot be survived: it is the only `network_flow`
basis. The basis needs 15 gradable links, and its recall must stay >= 0.80, so at most 7 of the 36 may be missed. A link
whose alert FENGARDE does not raise is not gradable: it shrinks the count and does not lower recall, so the result shows
planned links beside gradable ones.

**Recording time:** 18 bursts for each client, one every 2 minutes, plus the lead-in: about 37 minutes, with the three
clients running at the same time. A connection now waits 12 minutes between its own bursts (8 before), so the keep-alive
rule below matters more.

**Why the shuffle collapses.** `key_shuffle` permutes the key hashes inside one marker. Each alert has two key
slots (its own and its parent's), N slots in all, and the hash of a parent sits in m slots (its own, plus one per
alerted child). A link survives only if the permutation puts the same hash into the parent's own slot and the child's
parent slot again, which has a chance of about m(m-1) / (N(N-1)) summed over the hashes. "Expected" above is that sum
(corrected for the rule that the earliest holder anchors the link), "simulated" the mean over 200 seeds of the real code.
Many children under one parent make m large: an earlier draft of these trees, one of them a single parent with five
children, had expected shares up to 23 % per tree, close to the limit of 25 %. The trees above are at 5 to 8 %.

**The trees were redrawn after the simulated shuffle collapsed at only 154 of 200 seeds. This lowers the chance of a
false fail; it is not evidence for FENGARDE.** The same holds for the network part, enlarged from 4 to 6 connections per
client because its 24 links collapsed at only 190 of 200 seeds, which matters since each basis must collapse on its own.

The counts are simulated. Seeds of 200 at which `key_shuffle` collapsed, the same for Zeek and for Suricata with
`conn.log`:

| Links shuffled | all present | without destruction | without document | without persistence | without takeover |
|---|---|---|---|---|---|
| network alone (36) | 200 | | | | |
| Windows alone (82) | 199 | 197 | 198 | 199 | 199 |
| both (118) | 200 | 200 | 200 | 200 | 200 |

Each basis must collapse on its own, so a correct capture can fail by chance on the Windows half (about 1 in 200 in this
simulation). The gate uses the fixed seed 7, and real key values differ from simulated ones. To repeat:
`python eval/real/test_storyline_gate.py --seeds 200` (about 8 minutes).

**Timing rules, each found in the simulation or in the rule:**

- One burst every 2 minutes per client, started on a full minute. The rule counts names per client over 60 s and makes
  one alert per clock minute. A burst that crosses a minute gives two alerts: in the simulation recall fell from 1.0 to
  about 0.4 while the shuffle still collapsed. Such a run can no longer pass: it misses the recall floor, or the
  doubled alerts push the network share above 40 %.
- No DNS query on another connection until 65 s after a burst starts. In the simulation (first plan,
  48 links), one such query per burst left 0 gradable links and 48 wrong ones.
- TCP keep-alive does not reset a DNS server's idle limit. Send one fixed name on every open connection in each
  2-minute slot, after second 65. Server idle limit: at least 300 s. Before recording, try one connection with two
  bursts 12 minutes apart; Zeek must keep one `uid`. List it as a trial. Zeek ends an idle UDP flow after
  about 1 minute **[UNVERIFIED]**, so UDP is left out.

## 5. Controls

| Control | How | Must show |
|---|---|---|
| `key_shuffle` | keys permuted inside each storyline, fixed seed 7 | precision and recall at or below 0.25 of the baseline |
| mirror, swap, shift_1h | `eval/twin/link_order_controls.py` per storyline, in the result's `order_controls`; a `failed` one fails the recording (owner decision 2026-12-24) | `process_tree`: direction follows time and keys. `network_flow`: direction is the time order by construction, so an `ok` is weak and is never counted as evidence for direction |
| port reuse | FBLAB-N3 | no link across the closed connection |
| two sensors | Zeek run (counted) and Suricata run (reported) on the same packet file, never pooled | the same links; keys never join across sensors |

**The order controls on captures** (built before any recording; simulated data only so far). Each storyline reads `ok`,
`failed` or `not testable`, and every planned storyline has a row, also one without a single alert.

**The rule, link by link, with no exception allowed.** In every run (as recorded, mirrored, swapped, shifted by 1 h), each
truth pair ws8 draws must read what the times of its own key-carrying alerts say: right when the cause is earlier, wrong
when it is later. A `process_tree` link never turns child to parent. A pair that vanishes after the times were changed
fails too. A record that contradicts the truth (a child logged before its parent) is already part of what is expected,
so honest data needs no allowance, and an allowance would only hide a linker. Times are compared as ws8 compares them
(whole milliseconds of the alert), never through ws8's own `order` label.

A basis is named as evidence for direction only if a key carries the direction there and `mirror` and `swap` both read
`ok` on every planned storyline. The runs of one attack are one storyline: any failed run fails it, and one testable run
is enough for `ok`. Limits on real data:

- A tie cannot be mirrored. A linked pair at the same time says nothing about direction, and a storyline with only such
  pairs is `not testable`. `gradable_pairs.same_time` counts them.
- The process truth comes from record order, the controls from alert times. A pair whose times run against the record
  order is expected to read wrong until the times are mirrored. `gradable_pairs.against_truth_order` counts them.
- `swap` exchanges one truth link per storyline, so it says nothing about the other links. It moves only the alerts that
  carry the key: ws8 compares those, not every record of a process.
- On `network_flow` two bursts with exactly the same time can be chained either way. After a mirror one of them can be
  missing, and `mirror` then reads `failed`.

**What the controls cannot see** (found in review). A source that takes direction from the order of arrival fails when it
always says `forward`. When its `order` labels follow the clock it passes `mirror` and `swap` on both bases, because
arrival order is time order in the recording and the runs change only the times. Such a source ignores the keys too;
`key_shuffle` is the control for that.

**A failed control fails the recording** (owner decision 2026-12-24, fixed before the first recording;
`FAILED_ORDER_CONTROL_FAILS_GATE`). The verdict is `fail`, also on too little data, and the failed basis leaves
`claimable_bases`. `not testable` is not a failed control: it changes no verdict, and it is listed openly next to the
outcome (`gate.order_controls_not_testable`, and on the line under the verdict). The synthetic gate is unchanged.

Both sensors in **one** run spoil each other: they share the rule's 60 s window, so one alert names both sensors and is
not gradable. The two runs are also **one** piece of evidence. The grader never pools them.

## 6. What the result would mean

**It fails honestly when** the shuffle does not collapse, when a sensor splits or joins a connection differently from
the packets (wrong or missing links), when bursts do not reach 40 names, or when packets were lost.

**Floors** (owner decisions of 2026-12-23, ADR-012 amendment). On all links together: Wilson 95 % lower bound of
precision >= 0.90, recall >= 0.80, direction accuracy >= 0.95. On each basis on its own: precision >= 0.90 as a plain
rate, recall >= 0.80, direction accuracy >= 0.95, and its own shuffle. Enough data below a floor is `fail`.

**Order controls** (owner decision of 2026-12-24, fixed before the first recording). No `failed` result of `mirror`,
`swap` or `shift_1h` (section 5); one is `fail`. `not testable` is reported next to the outcome and is not a failure.

Links in one tree, and repeated runs of one tree, are not independent. The Wilson bound is a fixed pass mark (at most 5
wrong of 118), not 95 % confidence about new attacks. Repeats add links, not evidence.

**Which capture counts** (owner decision of 2026-12-23). The first complete Windows capture and the first complete
network capture, by the start time in their own metadata. All others, failed or incomplete attempts included, are
reported next to them and never pooled. The grader trusts these times. Captures made before
2026-12-23 do not count (owner decision of that day). Zeek is the sensor that counts; Suricata is reported separately. A capture that
was made and not handed to the grader cannot be noticed by it: the operator lists every attempt. The plan must not
change after recording: the grader refuses a counted Windows capture recorded with another `fblab-plan.json`.

**Direction** on `network_flow` is right by construction (truth and ws8 both order by time), so it is no evidence there.

**A pass would show:** on real packets read by a real sensor FENGARDE joins the alerts of one connection, and on real
Windows records it joins parent and child, each half at the floors above. The label is always **"real recording, own
lab, not independent"**.

**It would not prove:** anything about other networks, live operation, encrypted traffic, or attacks we did not write. The
network half has one attack and one link shape (DNS burst to DNS burst). It also would not show that the first alert *caused*
the second; the link says they share a connection.

## 7. What is built, and what is left

Built on this branch, tested on simulated data only: `eval/real/storyline_gate.py` (split by storyline, `network_flow`
truth, variants counted as one storyline, the gate with `key_shuffle`) and `eval/real/network_truth.py` (the truth
file), and the order controls of section 5 (`eval/real/test_storyline_order_controls.py`). Left: the capture itself (the recipe in `lab/network` has not run).

## 8. Decided, and still open

Decided on 2026-12-23: setup B; the three floors, also on each basis alone; the first complete capture of each basis
counts, with Zeek as the sensor; variants of one attack are one storyline; "own lab" is enough for the
four claims with the label above. The five
identical Windows storylines do not count as five: the kit now runs four different attacks, and runs of one attack are
one storyline.

Decided on 2026-12-24, before the first recording: a `failed` order control makes the recording fail; `not testable` is
reported and is not a failure.

Only the owner can decide or do:

1. The downloads in section 2. *Approved by the owner before the trials, for the four images of `lab/network/images.env`.*
2. *Replaced on 2026-12-24 by section 9:* When: start Docker Desktop and run the capture (about 37 minutes of traffic)
   while the other projects are closed. The PC had about 2.5 GB free when this was written, which is too little.
3. The Windows captures from the kit.

## 9. Change of 2026-12-24, before the first recording: a cloud machine

The owner decided on 2026-12-24 that the network recording moves from the PC to a cloud machine: first a trial, then
the recording, once its control checks in `eval/real/` are merged. **No recording existed when this was decided, and
none exists now that it is written down.** Two trials ran in between
([report](../../reports/network-lab-trial-2026-12-24.md)). A trial never counts, and nothing was graded.

| | Before | Now |
|---|---|---|
| Machine | the owner's PC with Docker Desktop | a cloud session of the owner (Claude Code): a virtual machine with Linux and Docker Engine, a new one for each session. The trials had 4 CPUs, 15.7 GiB RAM, Ubuntu 24.04 and kernel 6.18. The report of the recording names its own machine |
| When | when the PC is free | when the control checks are merged |
| Downloads | to be approved | the four images of `lab/network/images.env`, approved; pulled by digest on every new machine |
| Label of the recording | "real recording, own lab, not independent" | **"real recording, own cloud lab, not independent"** |
| A pause of the machine | the PC must not sleep | **a pause during a run ends the attempt.** It is listed as incomplete, never continued and never repaired |
| List of attempts | `runs/attempts.log` | the same, and each start is also noted outside the machine before it begins: a machine that goes away takes its log with it |
| The files | stay on the PC | leave the machine in the same session. Their checksum lists are pushed first, before anybody looks at what the sensors found |

**What does not change.** Setup B, the isolated Docker network, the images and their digests, `traffic/plan.py`, the
planned links, every number of the ADR-012 gate, the floors of section 6, `key_shuffle`, Zeek as the sensor that
counts, and the rule that the first complete capture counts whatever it shows. **No pass mark is loosened.**

**How a pause is noticed.** A client that does a step more than 2 s late reports `FAILED`, and the run is incomplete.
That covers only a pause that the machine's own clocks count, and only if a step was due in it. So the machine's
clocks are read every few seconds beside the run, together with an outside clock, and both are compared before anybody
looks at the sensor results. *Added later on 2026-12-24, still before the first recording:* the recipe now does this
itself (`lab/network/clockwatch.py`), and `check.py` calls a run incomplete if

- two readings, taken every second, lie more than 3 s apart on any clock of the machine,
- the wall clock or the boot clock moves more than 0.5 s against the monotonic clock,
- the wall clock moves more than 2 s against the `Date` header of a public web server, read every 30 s, or
- there is no usable outside reading before the first packet or after the last.

These limits were fixed before any recording and make a run harder to complete, never easier. A pause of up to about
3 s can still slip through; a client step more than 2 s late does not.

**What it means for the evidence.** It is still our own lab: the same people wrote the plan, the reader and FENGARDE,
and a rented machine makes it no more independent. The machine below it belongs to a provider, so nobody here can see
why it pauses. And such a recording says nothing about Docker Desktop.

**To follow before the recording.** ADR-012 (amendment of 2026-12-23, "Own lab") says that a capture from the owner's
lab is enough for the four claims, and gives the label without "cloud". It has to say that this includes the cloud
lab. The grader prints its own label (`REAL_LABEL` in `eval/real/storyline_gate.py`) and has to follow too. Neither is
changed here. *Done on 2026-12-24, before the first recording (pull request 390):* ADR-012 names the cloud lab, and the
grader takes the label from the recording and refuses any other value.
