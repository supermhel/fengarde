# Proposal: a real network capture for the causal-link gate

**Status: proposed, 2026-12-23.** No capture exists, nothing was downloaded, and no claim changes with this note.

**What it is for.** Four claims (`why-evidence`, `cap-causal-graph`, `causal-key-linked`, `causal-real-capture`) need
real captures that pass the ADR-012 gate: at least 40 gradable links, 4 storylines, 2 bases with 15 links each, no
storyline above 40 %, and `key_shuffle` must collapse. The Windows kit (`lab/windows`) covers the basis `process_tree`.
This note plans the second basis, `network_flow`.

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

**Recommendation: B.** The sensors, the truth reader and any later reviewer read the same bytes, and only one heavy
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

So **Suricata logs alone give no link at all** (0 of 64 in the simulation): its signature rule has no tactic. A Suricata
run needs Zeek's `conn.log` for the scan. A scan alert covers many connections, so it is never gradable; it only opens
the incident.

**The plan.** Each storyline is one client: a scan of 16 closed ports, then a DNS tunnel over 4 TCP connections that take
turns, 4 bursts each. A burst is 41 to 45 new names. Links join the bursts of one connection: 4 x (4 - 1) = 12.

| Storyline | What differs | Links, Zeek | Links, Suricata + Zeek `conn.log` |
|---|---|---|---|
| FBLAB-N1 | one DNS server | 12 | 16 |
| FBLAB-N2 | two DNS servers, two connections each | 12 | 16 |
| FBLAB-N3 | two source ports, closed and opened again halfway | 12 | 16 |
| FBLAB-N4 | a second client sends normal DNS traffic at the same time | 12 | 16 |
| Sum (largest share) | | 48 (25 %) | 64 (25 %) |

These are simulated counts: all 48 (Zeek) and all 64 (Suricata) links were found, none wrong. The simulation used UDP for
N2 and left out N4's second client. `key_shuffle` collapsed for 198 of 200 seeds with 4 connections per storyline on Zeek
(200 of 200 on Suricata), but only for 169 with 3 connections and 57 with 2. So 4 connections is the minimum. With the 50
process links the Windows plan expects, no storyline would hold more than 12 % of 98.

**Timing rules, each found in the simulation or in the rule:**

- One burst every 2 minutes per client, started on a full minute. The rule counts names per client over 60 s and makes
  one alert per clock minute. A burst that crosses a minute gives two alerts: in the simulation recall fell from 1.0 to
  0.43, **and the shuffle still collapsed**.
- No DNS query on another connection until 65 s after a burst starts. In the simulation, one such query per burst left 0
  gradable links and 48 wrong ones.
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

**The gate has no minimum for precision or recall.** It checks counts, shares and the shuffle. The minute mistake in
section 4 could therefore still end in `pass`, so every report must show precision and recall next to the verdict. The
owner may want a floor; that is a change to the gate and must be decided **before** the capture.

**A pass would prove:** on real packets read by a real sensor, FENGARDE joins the alerts of one connection and does not
join others, on both bases, in our own lab.

**It would not prove:** anything about other networks, live operation, encrypted traffic, or attacks we did not write. All
four storylines use one link shape on Zeek (DNS burst to DNS burst). It also would not show that the first alert *caused*
the second; the link says they share a connection.

## 7. What is built, and what is left

Built on this branch, tested on simulated data only: `eval/real/storyline_gate.py` (split by storyline, `network_flow`
truth, unchanged gate, `key_shuffle`) and `eval/real/network_truth.py` (the truth file). Left, after the owner's choice:
the capture recipe with a plan file, the packet reader, mirror and swap for real captures, and the capture itself.

## 8. What only the owner can decide or do

1. Setup A, B or C, and the downloads in section 2.
2. Start Docker Desktop and run the capture (about 35 minutes) while the other projects are closed. The PC had about
   2.5 GB free when this was written, which is too little.
3. Whether "own lab, not independent" is enough for the four claims, and with which wording.
4. Whether four variants of one DNS tunnel count as four storylines.
5. Whether to set a floor for precision and recall before the capture.
6. The Windows captures from the kit, which are still needed for `process_tree`.
