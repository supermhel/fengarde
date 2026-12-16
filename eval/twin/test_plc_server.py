"""The PLC twin's Modbus/TCP server, over a real loopback socket on an OS-assigned port.

Standalone (NOT pytest): ``[OK]``/``[FAIL]`` lines, exit 0 only when every check passes. Run:

    python eval/twin/test_plc_server.py

Until 2026-12-15 no gate test bound ``ModbusServer``; its only port was the fixed CLI default 15020. The server now
takes ``port=0`` and announces the port the OS picked (``serve(on_bound=...)``, ``self.port``), so two gate runs on one
machine never collide. Checked here:

  (a) port 0 is announced as a real, non-zero port, and ``self.port`` matches it
  (b) FC 3 reads the sim's holding registers; FC 6 writes one and FC 3 reads the new value back
  (c) FC 1 reads the pump-enable coil; FC 5 writes it
  (d) an out-of-range read answers Modbus exception 0x02, not a dropped connection
  (e) the production default is still 15020 (constructor and CLI), and a non-loopback bind is still refused

Two copies of this file running at once is the concurrency proof itself: ``tools/test_gate_concurrency.py`` does that.

Wire format pinned AS IT IS: a successful response carries the data after the function code but not the function-code
byte itself (``_handle`` sends ``_dispatch``'s result as is); exception responses do carry ``fc | 0x80``. Real Modbus
puts the function code first in both. That deviation predates this test and is tracked as a follow-up; a fix must
update the success-response checks below.
"""
from __future__ import annotations

import queue
import socket
import struct
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from plc_sim import (  # noqa: E402
    COIL_PUMP_ENABLE, REG_LEVEL, REG_SETPOINT, ModbusServer, PLCSim, main as plc_main,
)

FAILS: list[str] = []


def check(cond: bool, msg: str) -> None:
    print(("[OK]   " if cond else "[FAIL] ") + msg)
    if not cond:
        FAILS.append(msg)


def start(sim: PLCSim) -> tuple[ModbusServer, int]:
    """Serve on an OS-assigned port; the port is 0 if the server did not come up within 5 s (a bind error, say)."""
    srv = ModbusServer(sim, port=0)
    bound: queue.Queue = queue.Queue()
    threading.Thread(target=srv.serve, kwargs={"on_bound": bound.put}, daemon=True).start()
    try:
        return srv, bound.get(timeout=5)
    except queue.Empty:
        return srv, 0


def request(conn: socket.socket, tx: int, pdu: bytes) -> bytes:
    conn.sendall(struct.pack(">HHHB", tx, 0, len(pdu) + 1, 1) + pdu)
    header = b""
    while len(header) < 7:
        chunk = conn.recv(7 - len(header))
        if not chunk:
            raise ConnectionError("server closed the connection")
        header += chunk
    _tx, _proto, length, _unit = struct.unpack(">HHHB", header)
    body = b""
    while len(body) < length - 1:
        chunk = conn.recv(length - 1 - len(body))
        if not chunk:
            raise ConnectionError("server closed the connection")
        body += chunk
    return body


def main() -> int:
    sim = PLCSim(seed=1)
    sim.step(10)
    srv, port = start(sim)
    check(port != 0 and srv.port == port, f"(a) port 0 is announced as the real bound port ({port})")
    if port == 0:
        print("[FAIL] PLC twin Modbus server: the server did not start, nothing else can be checked")
        return 1

    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        resp = request(conn, 1, struct.pack(">BHH", 3, REG_SETPOINT, 2))
        count, sp, level = struct.unpack(">B2H", resp)
        check(count == 4 and sp == sim.read_holding(REG_SETPOINT) and level == sim.read_holding(REG_LEVEL),
              f"(b) FC 3 reads setpoint and level from the sim ({sp}, {level})")
        new_sp = (sim.read_holding(REG_SETPOINT) + 7) % 0x10000
        resp = request(conn, 2, struct.pack(">BHH", 6, REG_SETPOINT, new_sp))
        check(resp == struct.pack(">HH", REG_SETPOINT, new_sp), "(b) FC 6 echoes the written register")
        resp = request(conn, 3, struct.pack(">BHH", 3, REG_SETPOINT, 1))
        check(struct.unpack(">BH", resp)[1] == new_sp == sim.read_holding(REG_SETPOINT),
              f"(b) FC 3 reads the written setpoint back ({new_sp})")

        resp = request(conn, 4, struct.pack(">BHH", 5, COIL_PUMP_ENABLE, 0x0000))
        check(resp == struct.pack(">HH", COIL_PUMP_ENABLE, 0x0000) and not sim.read_coil(COIL_PUMP_ENABLE),
              "(c) FC 5 writes the pump-enable coil off")
        resp = request(conn, 5, struct.pack(">BHH", 1, COIL_PUMP_ENABLE, 1))
        check(resp == struct.pack(">BB", 1, 0), "(c) FC 1 reads the coil back as off")

        resp = request(conn, 6, struct.pack(">BHH", 3, 100, 1))
        check(resp == struct.pack(">BB", 3 | 0x80, 0x02), "(d) an out-of-range read answers exception 0x02")

    check(ModbusServer(PLCSim(seed=1)).port == 15020, "(e) the constructor default port is still 15020")
    seen: dict = {}
    orig_serve = ModbusServer.serve
    try:
        ModbusServer.serve = lambda self, on_bound=None: seen.setdefault("port", self.port)  # type: ignore[method-assign]
        plc_main(["--serve"])
    finally:
        ModbusServer.serve = orig_serve  # type: ignore[method-assign]
    check(seen.get("port") == 15020, "(e) the CLI default port is still 15020")
    try:
        ModbusServer._bind_host("0.0.0.0")
        refused = False
    except ValueError:
        refused = True
    check(refused, "(e) a non-loopback bind is still refused")

    print()
    if FAILS:
        print(f"[FAIL] PLC twin Modbus server: {len(FAILS)} check(s) failed")
        return 1
    print("[OK] PLC twin Modbus server: all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
