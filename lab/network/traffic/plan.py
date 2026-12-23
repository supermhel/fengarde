"""The fixed traffic plan of the network capture (docs/design/proposals/2026-12-real-network-capture.md, section 4).

One source for the client containers, the completeness check and the tests. Standard library only: this file runs inside
the client containers. Every time is in milliseconds after ``T0``, a full minute. The plan must not change after
recording.
"""
from __future__ import annotations

SUBNET = "10.213.53.0/24"
SERVER_1, SERVER_2 = "10.213.53.53", "10.213.53.54"
#: One client address per storyline, fixed before the capture. The background client belongs to none.
CLIENTS = {"n1": "10.213.53.11", "n2": "10.213.53.12", "n3": "10.213.53.13", "background": "10.213.53.99"}
MARKERS = {"n1": "FBLAB-N1", "n2": "FBLAB-N2", "n3": "FBLAB-N3", "background": None}

CONNS, ROUNDS = 6, 3
SCAN_PORTS = tuple(range(8001, 8017))
SCAN_SOURCE, CONN_SOURCE, BACKGROUND_SOURCE = 39_000, 40_000, 50_000
NAMES_PER_BURST, NAME_GAP_MS = 43, 1_100
SLOT_MS = 120_000
BURST_AT_MS = 4_000            # after the full minute
KEEP_AT_MS = 79_000            # one fixed name per open connection and slot, after second 65
BACKGROUND_GAP_MS = 20_000
TRIAL_SLOTS = (0, 6)           # two bursts 12 minutes apart
MODES = ("capture", "trial")


def slot_ms(k: int) -> int:
    """Start of 2-minute slot ``k``; minute 0 is the lead-in (the scan)."""
    return 60_000 + k * SLOT_MS


def end_ms(mode: str) -> int:
    return slot_ms(ROUNDS * CONNS) if mode == "capture" else slot_ms(TRIAL_SLOTS[-1] + 1)


def _tunnel(role: str, c: int, sport: int, server: str, burst_slots: tuple) -> dict:
    events = [(slot_ms(k) + BURST_AT_MS + i * NAME_GAP_MS, "burst", k)
              for k in burst_slots for i in range(NAMES_PER_BURST)]
    events += [(slot_ms(k) + KEEP_AT_MS + c * 200, "keep", k) for k in range(burst_slots[0], burst_slots[-1] + 1)]
    return {"role": role, "proto": "tcp", "sport": sport, "server": server, "dport": 53, "events": sorted(events)}


def _scan(role: str) -> list:
    return [{"role": role, "proto": "tcp", "sport": SCAN_SOURCE + i, "server": SERVER_1, "dport": port,
             "events": [], "at": 5_000 + i * 500} for i, port in enumerate(SCAN_PORTS)]


def conversations(mode: str = "capture") -> list:
    """Every conversation of one run: ``role, proto, sport, server, dport, events`` (``(ms, kind, slot)``), ``at``."""
    if mode not in MODES:
        raise ValueError("mode must be capture or trial")
    background = {"role": "background", "proto": "udp", "sport": BACKGROUND_SOURCE, "server": SERVER_1, "dport": 53,
                  "events": [(t, "background", 0) for t in range(0, end_ms(mode), BACKGROUND_GAP_MS)]}
    if mode == "trial":
        # the two bursts 12 minutes apart, and in short form: closed ports, the second server, one source port twice
        short = [{"role": "n1", "proto": "tcp", "sport": CONN_SOURCE + 1, "server": SERVER_2, "dport": 53,
                  "events": [(slot_ms(k) + KEEP_AT_MS + 200, "keep", k)]} for k in (1, 4)]
        return [*_scan("n1"), _tunnel("n1", 0, CONN_SOURCE, SERVER_1, TRIAL_SLOTS), *short, background]
    out = []
    for s, role in enumerate(("n1", "n2", "n3"), 1):
        out += _scan(role)
        turn = CONNS // 2 if s == 3 else CONNS   # N3: three source ports, closed and opened again halfway
        for c in range(CONNS):
            slots = tuple((c // turn) * turn * ROUNDS + r * turn + c % turn for r in range(ROUNDS))
            server = SERVER_2 if s == 2 and c % 2 else SERVER_1   # N2: two DNS servers, three connections each
            out.append(_tunnel(role, c, CONN_SOURCE + c % turn, server, slots))
    return [*out, background]


def query_name(role: str, kind: str, n: int, token: str) -> str:
    """``token`` must be fresh for every burst query: a burst is made of new names."""
    if kind == "background":
        return f"{('www', 'mail', 'time')[n % 3]}.background.example"
    return f"{'keepalive' if kind == 'keep' else token}.fblab-{role}.example"
