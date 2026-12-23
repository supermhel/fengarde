# Proposal: a real network capture for the causal-link gate

**Status: decided by the owner on 2026-12-23, except the downloads (section 2) and the time of the capture.** No other
question is open (section 8). No capture exists, nothing was downloaded, and no claim changes with this note.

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

**Downloads the owner would have to approve** (sizes, licences and maintainers from memory, **[UNVERIFIED]**; pin
each image by digest before use):

| Name | Source | Licence | Size |
|---|---|---|---|
| `zeek/zeek@sha256:524cb0ce…249dd0` (9.0.1, digest in `zeek_json_real.json`) | Docker Hub, Zeek project | BSD | about 0.5 GB |
| `jasonish/suricata@sha256:d5a3a178…0bda2c3` (8.0.8, digest in `suricata_eve_real.json`) | Docker Hub, kept by a Suricata developer | GPL-2.0 | about 0.5 GB |
| `nicolaka/netshoot` (`dig`, `nmap`, `tcpdump`) | Docker Hub, one maintainer | mixed, check first | about 0.5 GB |
| a DNS server image (Unbound or BIND 9; image not chosen) | the project's own image if there is one | BSD or MPL-2.0 | under 0.2 GB |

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
tunnel over 4 TCP connections that take turns, 3 bursts each. A burst is 41 to 45 new names. Links join the bursts of
one connection: 4 x (3 - 1) = 8. Suricata runs without signatures, so both sensors should give the same links.

| Marker | What differs | Links, Zeek | Links, Suricata + Zeek `conn.log` |
|---|---|---|---|
| FBLAB-N1 | another client sends normal DNS traffic at the same time | 8 | 8 |
| FBLAB-N2 | two DNS servers, two connections each | 8 | 8 |
| FBLAB-N3 | two source ports, closed and opened again halfway | 8 | 8 |
| **Counted as ONE storyline** | | **24** | **24** |

**The Windows half** (`lab/windows/fblab-plan.json`): four attacks, two runs each.

| Attack | Links per run | Parents | Links, 2 runs | Survivors of a shuffle, 2 runs: expected | simulated |
|---|---|---|---|---|---|
| takeover | 10 | 5 | 20 | 1.14 | 1.07 |
| document | 10 | 4 | 20 | 1.66 | 1.60 |
| destruction | 11 | 4 | 22 | 1.16 | 1.18 |
| persistence | 10 | 4 | 20 | 1.20 | 1.25 |

With the network that is 106 links and 5 storylines; the network has the largest share, 22.6 %. With takeover, document
or persistence missing it is 27.9 %, with destruction missing 28.6 %, and 4 storylines remain. A lost network storyline
cannot be survived: it is the only `network_flow` basis. The basis needs 15 links, so up to 9 network links may be lost.

**Why the shuffle collapses.** `key_shuffle` permutes the key hashes inside one marker. Each alerted process has two key
slots (its own and its parent's), N slots in all, and the hash of a parent sits in m slots (its own, plus one per
alerted child). A link survives only if the permutation puts the same hash into the parent's own slot and the child's
parent slot again, which has a chance of about m(m-1) / (N(N-1)) summed over the hashes. "Expected" above is that sum
(corrected for the rule that the earliest holder anchors the link), "simulated" the mean over 200 seeds of the real code.
Many children under one parent make m large: an earlier draft of these trees, one of them a single parent with five
children, had expected shares up to 23 % per tree, close to the limit of 25 %. The trees above are at 5 to 8 %.

The counts are simulated. `key_shuffle` collapsed for **200 of 200 seeds** on both bases together, which is what the gate
reads, for either sensor. With one Windows attack missing: 200 (destruction), 199 (document), 198 (persistence) and 197
(takeover) of 200. On the network links alone it is 190 of 200, so the network half is the weaker one. The gate uses the
fixed seed 7, and real key values differ from simulated ones, so these rates say how likely a correct capture is to fail
on the shuffle by chance. An earlier run showed why each variant needs 4 connections: with 2 the collapse fails most of
the time. To repeat: `python eval/real/test_storyline_gate.py --seeds 200` (many minutes).

**Timing rules, each found in the simulation or in the rule:**

- One burst every 2 minutes per client, started on a full minute. The rule counts names per client over 60 s and makes
  one alert per clock minute. A burst that crosses a minute gives two alerts: in the simulation recall fell from 1.0 to
  about 0.4 while the shuffle still collapsed. Such a run can no longer pass: it misses the recall floor, or the
  doubled alerts push the network share above 40 %.
- No DNS query on another connection until 65 s after a burst starts. In the simulation (first plan,
  48 links), one such query per burst left 0 gradable links and 48 wrong ones.
- Keep idle connections open with TCP keep-alive or one fixed name in the quiet part. The DNS server must allow 120 s
  idle time, and the sensors must not end a flow earlier (Zeek: TCP 5 min, UDP 1 min **[UNVERIFIED]**). UDP is
  therefore left out.

## 5. Controls

| Control | How | Must show |
|---|---|---|
| `key_shuffle` | keys permuted inside each storyline, fixed seed 7 | precision and recall at or below 0.25 of the baseline |
| mirror, swap | `eval/twin/link_order_controls.py`; not wired for real captures yet | direction follows time. On `network_flow` this holds by construction, so it is weak evidence |
| port reuse | FBLAB-N3 | no link across the closed connection |
| two sensors | Zeek run and Suricata run on the same packet file, graded separately | the same links; keys never join across sensors |

Both sensors in **one** run spoil each other: they share the rule's 60 s window, so one alert names both sensors and is
not gradable. The two runs are also **one** piece of evidence. The grader refuses to pool them.

## 6. What the result would mean

**It fails honestly when** the shuffle does not collapse, when a sensor splits or joins a connection differently from
the packets (wrong or missing links), when bursts do not reach 40 names, or when packets were lost.

**Quality floors** (owner decision, ADR-012 amendment of 2026-12-23), on all links together: Wilson 95 % lower bound of
precision >= 0.90, recall >= 0.80, direction accuracy >= 0.95. With 74 links at most 2 may be wrong. Enough data below a
floor is `fail`. The floors do not look at one basis alone, so a report must also show precision and recall per basis.

**A pass would prove:** on real packets read by a real sensor, FENGARDE joins the alerts of one connection and does not
join others, on both bases. The label is always **"real recording, own lab, not independent"**.

**It would not prove:** anything about other networks, live operation, encrypted traffic, or attacks we did not write. The
network half has one attack and one link shape (DNS burst to DNS burst). It also would not show that the first alert *caused*
the second; the link says they share a connection.

## 7. What is built, and what is left

Built on this branch, tested on simulated data only: `eval/real/storyline_gate.py` (split by storyline, `network_flow`
truth, variants counted as one storyline, the gate with `key_shuffle`) and `eval/real/network_truth.py` (the truth
file). Left: the capture recipe with a plan file, the packet reader, mirror and swap for real captures, and the capture.

## 8. Decided, and still open

Decided on 2026-12-23: setup B; the three floors; variants of one attack are one storyline; "own lab" is enough for the
four claims with the label above. The five
identical Windows storylines do not count as five: the kit now runs four different attacks, and runs of one attack are
one storyline.

Only the owner can decide or do:

1. The downloads in section 2.
2. When: start Docker Desktop and run the capture (about 30 minutes) while the other projects are closed. The PC had
   about 2.5 GB free when this was written, which is too little.
3. The Windows captures from the kit.
