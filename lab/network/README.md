# Network capture lab (basis `network_flow`)

Records the plan of
[the accepted design](../../docs/design/proposals/2026-12-real-network-capture.md) on an isolated Docker network, then
reads the one packet file with Zeek and Suricata. Label of every result: **"real recording, own lab, not independent"**.

**Status: this recipe has not run yet.** No container was started and nothing was downloaded. CI checks the packet
reader and the plan on made-up packet files, and reads `compose.yml` as text. Image behaviour (BIND's options, `python3`
in netshoot, the sensor command lines) is unverified until the first trial.

## Prerequisites

1. Docker Desktop, started by you, with the other projects closed (about 2.5 GB free RAM was too little).
2. Python 3 on the host.
3. The four images on the machine; the recipe pulls nothing. Put version and digest of netshoot and BIND 9 into
   `images.env` (it refuses while `FILL_IN` is there), then `docker pull` each of the four lines yourself.
   About 2 GB of images; a run folder stays well under 100 MB (both estimates).
4. No other Docker network on `10.213.53.0/24`. The PC must not sleep during a run.

## Steps

```sh
python lab/network/start.py trial      # about 17 minutes
python lab/network/remove.py
python lab/network/start.py capture    # about 40 minutes
python lab/network/remove.py
```

`start.py` runs `check.py` itself; `python lab/network/check.py lab/network/runs/<run>` repeats it.

**The trial comes first.** One connection, two bursts 12 minutes apart: Zeek must give it one `uid` (`TRIAL.txt`). A
trial gets no truth file and no `SHA256SUMS.txt` and is never the capture.

## The plan

Three clients (`FBLAB-N1` to `N3`), each: 16 closed ports, then 6 TCP connections to port 53 that take turns, 3 bursts
of 43 new names each, one burst per client every 2 minutes on a full minute, one fixed name per open connection and slot.
N1 runs beside a fourth, background client; N2 uses two DNS server processes (`.53`, `.54`); N3 reuses three source
ports. The numbers are in `traffic/plan.py`. Do not change them after recording.

The idle rule: BIND's `tcp-idle-timeout` stops at 120 s, so the clients send the EDNS TCP keep-alive option and the
servers use `tcp-keepalive-timeout` (360 s), above the plan's 300 s.

## What counts

A run is **complete** when every client reports `DONE`, tcpdump dropped 0 packets, the packet file is read whole, its
conversations and queries are the plan's (within 2 s), and the sensor logs exist. What a sensor found is not looked at.
Of all complete captures the **first** counts (start time in its own truth file), with Zeek as the sensor; Suricata is
reported, never pooled. Captures made before 2026-12-23 do not count.

**List every attempt**, failed and stopped ones too, and hand every one to the grader. It cannot notice one you leave
out. Never delete a run folder.

```sh
python eval/real/storyline_gate.py --capture <windows folder>=machine-1 \
    --network lab/network/runs/<run>/<run>-zeek --network lab/network/runs/<run>/<run>-suricata \
    --out <file outside the repo>
```

`runs/` is ignored by git: captures stay local.
