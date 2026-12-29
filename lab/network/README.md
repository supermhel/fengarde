# Network capture lab (basis `network_flow`)

Records the plan of
[the accepted design](../../docs/design/proposals/2026-12-real-network-capture.md) on an isolated Docker network, then
reads the one packet file with Zeek and Suricata. Label of every result: **"real recording, own cloud lab, not
independent"**. Since 2026-12-24 the recording is planned for a cloud machine (section 9 of the design).

**Status, 2026-12-24: recorded.** The first attempt was complete and counts: 36 of 36 planned links, none wrong
([report](../../docs/reports/network-recording-2026-12.md)). Alone it gives "not enough data"; with the Windows
recording of 2026-12-25 the gate of ADR-012 passes
([report](../../docs/reports/windows-recording-2026-12-25.md)). Three trials passed before it
([report of the first two](../../docs/reports/network-lab-trial-2026-12-24.md)). Docker Desktop on Windows has not run. CI
still checks only made-up packet files and reads `compose.yml` as text.

## Prerequisites

1. Docker Desktop, or Docker Engine with Compose on Linux, started by you, with the other projects closed (about 2.5 GB
   free RAM was too little).
2. Python 3 on the host.
3. The four images of `images.env` on the machine. The recipe pulls nothing; pull them yourself (about 530 MB to
   download):

   ```sh
   docker pull zeek/zeek:9.0.1@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0
   docker pull jasonish/suricata:8.0.8@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3
   docker pull nicolaka/netshoot:v0.17@sha256:7c6d613e96cbd29bc74f2d1d35035eeb2ec5e7b1cfbbc3277bd697bc3db7b40a
   docker pull internetsystemsconsortium/bind9:9.20@sha256:1b79cac9c1f83c459a0171dd62130f2b195807afa192e9b4287cb67f07b84aed
   ```

4. No other Docker network on `10.213.53.0/24`. The machine must not sleep or be paused during a run: a pause ends the
   attempt. A cloud machine takes `runs/` with it when it goes away: read "How its files can be kept" in the
   [report](../../docs/reports/network-lab-trial-2026-12-24.md) first.
5. No program on the host that sends multicast into the lab, such as an mDNS service. The recorder leaves out only IGMP;
   the strict reader refuses a file with any other packet the plan does not name, and the run is lost.

## Steps

```sh
python lab/network/start.py trial      # about 17 minutes
python lab/network/remove.py
python lab/network/start.py capture    # about 40 minutes
python lab/network/remove.py
```

`start.py` runs `check.py` itself; `python lab/network/check.py lab/network/runs/<run>` repeats it. A check compares
the checksums written when the files were produced, never rewrites them, and keeps every earlier reason.
`python lab/network/start.py sensors <run>` reads the same recording again into `sensors/<n>/`: the earlier output
stays, a sensor with a sound reading is not run again, and the images must be those of the recording. A reading is sound
only if it also reaches the last packet (within 5 s). Suricata may be read again after a later capture too, because it
never decides which run counts.

A run whose recording has a problem gets an `INCOMPLETE.txt` and never becomes complete, even if the reader is fixed
later; if only the Zeek reading failed, there is no `INCOMPLETE.txt`, and `start.py sensors <run>` may complete the run
only until the next capture is started; after that, `check.py` does not complete it either. Nobody may choose with the
results in view. Keep every run, report it with its reason (and the fixing commit, if the reader was wrong), and record
again. Record every capture from one checkout: a run in another one is not seen. These checks catch mistakes, not
somebody who edits, moves or deletes the files by hand.

**The trial comes first.** One connection, two bursts 12 minutes apart: Zeek must give it one `uid` (`TRIAL.txt`).
Beside it, in short form: the 16 closed ports, the second server, one source port used twice, the background client. A
trial gets no truth file and no `SHA256SUMS.txt` and is never the capture.

## The plan

Three clients (`FBLAB-N1` to `N3`), each: 16 closed ports, then 6 TCP connections to port 53 that take turns, 3 bursts
of 43 new names each, one burst per client every 2 minutes on a full minute, one fixed name per open connection and
slot. N1 runs beside a fourth, background client; N2 uses two DNS server processes (`.53`, `.54`); N3 reuses three
source ports. The numbers are in `traffic/plan.py`. Do not change them after recording.

The idle rule: BIND's `tcp-idle-timeout` stops at 120 s, so the clients send the EDNS TCP keep-alive option and the
servers use `tcp-keepalive-timeout` (360 s), above the plan's 300 s. Zeek needs the fixed names too, because it ends a
TCP connection after 5 silent minutes: in edited copies of a trial's file one missing name did no harm, but two in a
row in the middle (360 s of silence) gave the connection two `uid`s.

## What counts

A run is **complete** when every client reports `DONE`, tcpdump dropped 0 packets (kernel and interface), the packet
file is read whole, its conversations and queries are the plan's (within 2 s), the clocks show no pause and no jump
(`clockwatch.py`, limits in section 9 of the design; it asks a public web server for the time every 30 s, from the
host and not from the lab), and Zeek ended with code 0 and left whole logs. What a sensor found is not looked at. A
failed Suricata reading is reported and does not make the Zeek capture incomplete. Of all complete captures the
**first** counts (start time in its own truth file), with Zeek as the sensor; Suricata is reported, never pooled.
Captures made before 2026-12-23 do not count.

**List every attempt**, failed and stopped ones too, and hand every one to the grader. It cannot notice one you leave
out. `runs/attempts.log` names each one. Never delete a run folder. The grader folder of an incomplete run is empty;
its packet file and sensor output stay beside it.

```sh
python eval/real/storyline_gate.py --capture <windows folder>=machine-1 \
    --network lab/network/runs/<run>/<run>-zeek --network lab/network/runs/<run>/<run>-suricata \
    --out <file outside the repo>
```

`runs/` is ignored by git: captures stay local. Three things of 2026-12-24 are public after a check of what is in them:
the recording, the third trial and the attempt log
([archives and command](../../docs/reports/network-recording-2026-12.md)).
