"""Hardening tests for the TCP syslog listener (review findings on PR 146).

  1. a TCP spool is replayed into the bus once the bus recovers (only UDP used to drain its spool)
  2. an octet-counted message whose optional trailing LF arrives in a LATER segment does not kill the connection
  3. a final newline-framed message with no terminator is dispatched at EOF
  4. one peer cannot hold every connection slot (per-peer cap)
  5. stop() returns promptly with idle connections open and leaves no live listener threads
  6. transport counters stay exact under concurrent connections
  7. a failed bind does not leak the socket

Zero-infra (loopback, ephemeral port). Run: python services/ws1-collectors/test_syslog_tcp_hardening.py
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
os.environ["BUS_BACKEND"] = "memory"

from shared.bus import Bus  # noqa: E402
from collectors.spool import BoundedSpool  # noqa: E402
from collectors.syslog_tcp_server import SyslogTCPServer, FRAMING_OCTET  # noqa: E402

FAILS: list[str] = []


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


def wait_for(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def conn(port):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.settimeout(5)
    return s


LISTEN_BACKLOG = 128   # SyslogTCPServer.start(): self._sock.listen(128)
MAX_UNACCEPTED = LISTEN_BACKLOG // 2   # the bound 6b checks, kept apart from the knob below
BURST_IN_FLIGHT = 64   # at most MAX_UNACCEPTED


def bounded_burst(srv, threads=8, per_thread=20):
    """8 x 20 connect/send/close, never more than BURST_IN_FLIGHT connections waiting for accept(). Returns
    (connect errors, peak): the errors list is empty when every connect succeeded, and peak is the largest number
    of connections started and not yet taken by accept() that the burst ever had at once."""
    lock = threading.Lock()
    sent = [0]
    peak = [0]
    errors: list[str] = []

    def room():
        with lock:
            taken = srv.events_conn_accepted + srv.events_conn_refused + srv.events_conn_refused_peer
            if sent[0] - taken < BURST_IN_FLIGHT:
                sent[0] += 1
                peak[0] = max(peak[0], sent[0] - taken)
                return True
            return False

    def burst():
        for _ in range(per_thread):
            if not wait_for(room, 30):
                errors.append("accept() made no progress for 30 s")
                return
            try:
                s = conn(srv.port)
                s.sendall(b"x\n")
                s.close()
            except OSError as exc:
                errors.append(repr(exc))

    ts = [threading.Thread(target=burst) for _ in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return errors, peak[0]


class FlakyBus:
    """Fails produce() until .up is set; records what finally arrives."""

    def __init__(self):
        self.up = False
        self.got = []

    def produce(self, topic, key, payload):
        if not self.up:
            raise ConnectionError("bus down (test)")
        self.got.append(payload)


def defaults() -> None:
    """The values docs/guides/syslog-tcp.md states, as main.py really builds the listener with nothing set: alone (the
    UDP port cannot bind) and beside UDP, where the UDP listener's rate and dispatcher count."""
    code = """
import os, sys
import main, collectors.syslog_tcp_server as t, collectors.syslog_udp_server as u
class Tcp(t.SyslogTCPServer):
    def __init__(self, bus, **kw):
        d = kw["dispatcher"]
        print("SEEN", kw["max_frame_bytes"], kw["max_connections"], kw["max_connections_per_peer"], kw["idle_timeout_s"],
              kw["max_events_per_sec"], kw["framing"], kw["host"], kw["port"], kw["spool"], d is None, flush=True)
        super().__init__(bus, **{**kw, "host": "127.0.0.1", "port": 0})
        used = self.dispatcher
        print("USED", used._buckets._rate, used._spool and used._spool.path.name, flush=True)
        os._exit(0)
t.SyslogTCPServer = main.SyslogTCPServer = Tcp
class Udp(u.SyslogUDPServer):
    def __init__(self, bus, **kw):
        print("UDP", kw["max_events_per_sec"], flush=True)
        if ALONE: raise OSError("no UDP (test)")
        super().__init__(bus, **{**kw, "host": "127.0.0.1", "port": 0})
u.SyslogUDPServer = Udp
main.main()
"""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SYSLOG_", "INGEST_", "FENGARDE_"))}
    env.update(BUS_BACKEND="memory", PYTHONPATH=os.pathsep.join([str(HERE), str(HERE.parent)]))
    for alone in (True, False):
        out = subprocess.run([sys.executable, "-c", code.replace("ALONE", str(alone))], env=env, cwd=HERE, timeout=60,
                             capture_output=True, text=True).stdout.splitlines()
        seen = [x for x in out if x.startswith(("SEEN", "UDP"))]
        want = ["UDP 2000", f"SEEN 65536 64 16 30 2000 newline 127.0.0.1 5515 None {alone}"]
        check([re.sub(r"\b(30|2000)\.0\b", r"\1", x) for x in seen] == want,
              f"defaults of the TCP listener (alone: {alone}): {seen}, want {want}")
        # which of the two rate and spool variables count, with all four set
        with tempfile.TemporaryDirectory() as td:
            both = {"SYSLOG_MAX_EVENTS_PER_SEC": "111", "SYSLOG_TCP_MAX_EVENTS_PER_SEC": "222",
                    "SYSLOG_SPOOL_PATH": str(Path(td) / "udp"), "SYSLOG_TCP_SPOOL_PATH": str(Path(td) / "tcp")}
            out = subprocess.run([sys.executable, "-c", code.replace("ALONE", str(alone))], env={**env, **both}, cwd=HERE,
                                 timeout=60, capture_output=True, text=True).stdout.splitlines()
        used = [x for x in out if x.startswith("USED")]
        check(used == ["USED 222.0 tcp" if alone else "USED 111.0 udp"], f"rate and spool in use (alone: {alone}): {used}")
    guide = " ".join((HERE.parents[1] / "docs" / "guides" / "syslog-tcp.md").read_text(encoding="utf-8").split())
    for text in ("one spool (`SYSLOG_SPOOL_PATH`, drained by the UDP loop); `SYSLOG_TCP_SPOOL_PATH` and "
                 "`SYSLOG_TCP_MAX_EVENTS_PER_SEC` apply only when TCP runs alone.",
                 "`SYSLOG_MAX_EVENTS_PER_SEC`, or `SYSLOG_TCP_MAX_EVENTS_PER_SEC` when TCP runs alone)",
                 "(`SYSLOG_SPOOL_PATH`, or `SYSLOG_TCP_SPOOL_PATH` when TCP runs alone); without one, or when it is full, dropped",
                 "`SYSLOG_TCP_MAX_FRAME_BYTES` (65536)", "`SYSLOG_TCP_MAX_CONN_PER_PEER` (16)",
                 "default 2000/s for the tenant as a whole",
                 "| `SYSLOG_TCP_MAX_CONNECTIONS` | `64` |", "| `SYSLOG_TCP_IDLE_TIMEOUT_S` | `30` |"):
        check(text in guide, f"docs/guides/syslog-tcp.md no longer says {text!r}")


def main() -> int:
    # 1. TCP spool replay
    with tempfile.TemporaryDirectory() as td:
        bus = FlakyBus()
        spool = BoundedSpool(Path(td) / "tcp-spool.jsonl", max_bytes=1 << 20)
        srv = SyslogTCPServer(bus, host="127.0.0.1", port=0, spool=spool, spool_drain_interval_s=0.2)
        srv.start()
        try:
            s = conn(srv.port)
            s.sendall(b"one\ntwo\nthree\n")
            s.close()
            check(wait_for(lambda: srv.events_spooled >= 3), "events must be spooled while the bus is down")
            bus.up = True
            check(wait_for(lambda: len(bus.got) >= 3, 8),
                  f"spooled TCP events must be replayed once the bus recovers, got {len(bus.got)}")
            check(spool.pending_count() == 0, f"spool must be empty after replay, pending={spool.pending_count()}")
        finally:
            srv.stop()

    # 2. octet-counting: LF in a later segment
    bus = Bus()
    srv = SyslogTCPServer(bus, host="127.0.0.1", port=0, framing=FRAMING_OCTET)
    srv.start()
    try:
        s = conn(srv.port)
        s.sendall(b"5 hello")
        time.sleep(0.2)
        s.sendall(b"\n")
        time.sleep(0.2)
        s.sendall(b"5 world\n")
        check(wait_for(lambda: srv.events_produced >= 2),
              f"both octet frames must be produced when the trailing LF arrives late, got {srv.events_produced}")
        check(srv.events_frame_oversize == 0, "a late LF must not be counted as a framing violation")
        s.sendall(b"3 abc")
        check(wait_for(lambda: srv.events_produced >= 3), "the connection must still be usable after the late LF")
        s.close()
    finally:
        srv.stop()

    # 3. EOF without terminator
    bus = Bus()
    srv = SyslogTCPServer(bus, host="127.0.0.1", port=0)
    srv.start()
    try:
        s = conn(srv.port)
        s.sendall(b"complete\nlast-without-newline")
        s.shutdown(socket.SHUT_WR)
        s.close()
        check(wait_for(lambda: srv.events_produced >= 2),
              f"an unterminated final line must be dispatched at EOF, got {srv.events_produced}")
    finally:
        srv.stop()

    # 4. per-peer cap
    srv = SyslogTCPServer(Bus(), host="127.0.0.1", port=0, max_connections_per_peer=2, idle_timeout_s=30)
    srv.start()
    held = []
    try:
        for _ in range(2):
            held.append(conn(srv.port))
        time.sleep(0.3)
        extra = conn(srv.port)
        check(wait_for(lambda: srv.events_conn_refused_peer >= 1),
              "a third connection from one address must be refused by the per-peer cap")
        extra.close()
    finally:
        for h in held:
            h.close()
        srv.stop()

    # 5. stop() with idle connections
    srv = SyslogTCPServer(Bus(), host="127.0.0.1", port=0, idle_timeout_s=60)
    srv.start()
    idle = [conn(srv.port) for _ in range(3)]
    time.sleep(0.3)
    t0 = time.monotonic()
    srv.stop()
    elapsed = time.monotonic() - t0
    check(elapsed < 4.0, f"stop() must return promptly with idle connections open, took {elapsed:.1f}s")
    still = [t for t in threading.enumerate() if t.name.startswith("syslog-tcp") and t.is_alive()]
    check(wait_for(lambda: not [t for t in threading.enumerate() if t.name.startswith("syslog-tcp-conn")
                                and t.is_alive()], 5),
          f"connection threads must end after stop(), still alive: {[t.name for t in still]}")
    for s in idle:
        s.close()

    # 6. exact counters under concurrency
    srv = SyslogTCPServer(Bus(), host="127.0.0.1", port=0, max_connections=128, max_connections_per_peer=128)
    srv.start()
    try:
        errors, peak = bounded_burst(srv)
        check(not errors, f"the burst's connects must all succeed, got {len(errors)} errors: {errors[:2]}")
        check(peak <= BURST_IN_FLIGHT, f"the burst must keep at most {BURST_IN_FLIGHT} unaccepted, peak {peak}")
        check(wait_for(lambda: srv.events_conn_closed >= 160, 15),
              f"160 clean closes must be counted exactly, got {srv.events_conn_closed}")
        time.sleep(0.3)
        check(srv.events_conn_closed == 160, f"closes must not exceed or lose counts, got {srv.events_conn_closed}")
    finally:
        srv.stop()

    # 6b. the same burst with the accept thread starved (2026-12-16 flake). A connection the client has closed
    # still holds a listen-backlog slot until accept() takes it. On a loaded machine the accept thread fell
    # behind, more than 128 such connections queued, and Windows refuses past the backlog
    # (ConnectionRefusedError 10061) where Linux drops the SYN and retries. The burst now keeps fewer than
    # BURST_IN_FLIGHT connections unaccepted, so a slow accept thread slows the test instead of failing it.
    # Here the accept thread starts 1.5 s late. Refusals alone are a weak control: the unbounded burst was refused
    # in only 1 of 13 runs on idle Windows, and Linux never refuses. So the test checks the bound itself: the most
    # connections ever unaccepted at once must stay within MAX_UNACCEPTED (half the backlog). With the accept
    # thread 1.5 s late, an unbounded burst fills the backlog first (peak 129-133 on Windows) and fails every run.
    check(BURST_IN_FLIGHT <= MAX_UNACCEPTED,
          f"BURST_IN_FLIGHT {BURST_IN_FLIGHT} must be at most half the listen backlog ({MAX_UNACCEPTED})")
    srv = SyslogTCPServer(Bus(), host="127.0.0.1", port=0, max_connections=128, max_connections_per_peer=128)
    late = threading.Timer(1.5, srv.start)
    late.start()
    try:
        errors, peak = bounded_burst(srv)
        check(not errors, f"a starved accept thread must not make connects fail, got {len(errors)}: {errors[:2]}")
        check(peak <= min(BURST_IN_FLIGHT, MAX_UNACCEPTED),
              f"with the accept thread starved, at most {MAX_UNACCEPTED} connections may wait for accept(), "
              f"peak {peak} (listen backlog {LISTEN_BACKLOG})")
        check(wait_for(lambda: srv.events_conn_closed >= 160, 15),
              f"160 closes must be counted with a late accept thread, got {srv.events_conn_closed}")
    finally:
        late.join()
        srv.stop()

    # 8. shared dispatcher: ONE rate cap, one counter set across UDP and TCP
    from collectors.syslog_udp_server import SyslogUDPServer
    ubus = Bus()
    udp = SyslogUDPServer(ubus, host="127.0.0.1", port=0, max_events_per_sec=2)
    tcp = SyslogTCPServer(ubus, host="127.0.0.1", port=0, dispatcher=udp.dispatcher)
    tcp.start()
    try:
        udp.dispatcher.handle_line("from-udp-1", "10.0.0.9")
        udp.dispatcher.handle_line("from-udp-2", "10.0.0.9")     # the 2/s cap is now used up
        s = conn(tcp.port)
        s.sendall(b"from-tcp-1\n")
        s.close()
        check(wait_for(lambda: udp.events_shed >= 1),
              f"the TCP line must be shed by the cap the UDP lines already consumed, shed={udp.events_shed}")
        check(udp.events_produced == 2, f"shared counters must show UDP's 2 produced, got {udp.events_produced}")
        check("tcp_events_produced" not in tcp.metrics(),
              "a TCP listener sharing the dispatcher must not re-export the event counters under tcp_")
    finally:
        tcp.stop()

    # 9. secure default bind
    from collectors import syslog_tcp_server as mod
    check(mod.DEFAULT_HOST == "127.0.0.1", f"the TCP listener must default to loopback, got {mod.DEFAULT_HOST}")

    # 10. throughput of the framing path (no per-frame re-copy): 20000 small frames in one buffer
    srv = SyslogTCPServer(Bus(), host="127.0.0.1", port=0)
    buf = bytearray(b"x" * 90 + b"\n") * 20000
    t0 = time.perf_counter()
    ok = srv._drain_newline("10.0.0.1", buf)
    dt = time.perf_counter() - t0
    check(ok and len(buf) == 0 and srv.events_produced == 20000, f"20000 frames must all be dispatched, got {srv.events_produced}")
    check(dt < 5.0, f"framing 20000 frames took {dt:.2f}s; the remainder is being re-copied per frame")
    srv.stop()

    # 8. an unfinished octet-counted frame at EOF is counted and not dispatched (row syslog-tcp-limits)
    bus = FlakyBus()
    bus.up = True
    srv = SyslogTCPServer(bus, host="127.0.0.1", port=0, framing=FRAMING_OCTET)
    srv.start()
    try:
        for data in (b"5 whole", b"20 cut short"):   # a complete frame plus a rest, then only a part
            s = conn(srv.port)
            s.sendall(data)
            s.close()
        check(wait_for(lambda: srv.events_conn_closed == 2), "both connections must reach EOF")
        time.sleep(0.1)
        check(srv.metrics().get("tcp_syslog_truncated_frames") == 1 and len(bus.got) == 1,
              f"one of the two is unfinished: counted {srv.events_truncated_frames}, dispatched {len(bus.got)}")
    finally:
        srv.stop()

    # 9. bus down and no spool: the line is dropped and counted, the connection stays up
    bus = FlakyBus()
    srv = SyslogTCPServer(bus, host="127.0.0.1", port=0)
    srv.start()
    try:
        s = conn(srv.port)
        s.sendall(b"lost one\nlost two\n")
        check(wait_for(lambda: srv.events_dropped == 2) and srv.events_spooled == 0,
              f"without a spool both lines are dropped and counted, got {srv.events_dropped} / {srv.events_spooled}")
        bus.up = True
        s.sendall(b"after\n")
        check(wait_for(lambda: len(bus.got) == 1) and srv.events_dropped == 2, "the same connection goes on when the bus is back")
        s.close()
    finally:
        srv.stop()

    defaults()

    # 7. failed bind closes the socket
    a = SyslogTCPServer(Bus(), host="127.0.0.1", port=0)
    try:
        before = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None
        raised = False
        try:
            SyslogTCPServer(Bus(), host="127.0.0.1", port=a.port)
        except OSError:
            raised = True
        check(raised or sys.platform == "win32", "binding an occupied port must raise OSError")
        if before is not None:
            check(len(os.listdir("/proc/self/fd")) <= before, "a failed bind must not leak a descriptor")
    finally:
        a.stop()

    if FAILS:
        print(f"[FAIL] ws1 TCP syslog hardening: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("   -", f)
        return 1
    print("[OK] ws1 TCP syslog hardening: spool replay, late trailing LF, EOF tail, per-peer cap, prompt stop, "
          "exact counters, no socket leak on bind failure")
    return 0


if __name__ == "__main__":
    sys.exit(main())
