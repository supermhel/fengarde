"""One client container: plays its part of ``plan.py`` on the lab network. Standard library only.

Environment: ``ROLE`` (n1, n2, n3, background), ``MODE`` (capture, trial), ``T0`` (epoch seconds, a full minute).
It prints ``DONE <role>`` only when every step ran on time; anything else is a failed attempt.
"""
from __future__ import annotations

import os
import secrets
import socket
import struct
import sys
import time

import plan

LATE_S = 2.0
# EDNS with the TCP keep-alive option (RFC 7828): BIND then applies tcp-keepalive-timeout; tcp-idle-timeout stops at 120 s.
OPT_KEEPALIVE = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 4) + struct.pack("!HH", 11, 0)


def message(ident: int, name: str, tcp: bool) -> bytes:
    qname = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.split(".")) + b"\x00"
    body = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 1 if tcp else 0) + qname
    body += struct.pack("!HH", 16 if tcp else 1, 1) + (OPT_KEEPALIVE if tcp else b"")
    return struct.pack("!H", len(body)) + body if tcp else body


def exactly(sock: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        part = sock.recv(n - len(out))
        if not part:
            raise OSError("the server closed the connection")
        out += part
    return out


def actions(role: str, mode: str) -> list:
    """``(ms, order, verb, conversation index, kind)``, in time order."""
    out = []
    for i, c in enumerate(plan.conversations(mode)):
        if c["role"] != role:
            continue
        if "at" in c:
            out.append((c["at"], 1, "scan", i, ""))
            continue
        out.append((max(0, c["events"][0][0] - 2_000), 0, "open", i, ""))
        out += [(ms, 1, "query", i, kind) for ms, kind, _slot in c["events"]]
        out.append((c["events"][-1][0] + 1_000, 2, "close", i, ""))
    return sorted(out)


def main() -> int:
    role, mode, t0 = os.environ["ROLE"], os.environ["MODE"], float(os.environ["T0"])
    todo, convs, socks, sent = actions(role, mode), plan.conversations(mode), {}, 0
    if not todo or time.time() > t0:
        print(f"FAILED {role}: nothing to do, or started after T0", flush=True)
        return 1
    for ms, _order, verb, i, kind in todo:
        due, c = t0 + ms / 1000, convs[i]
        time.sleep(max(0.0, due - time.time()))
        if time.time() - due > LATE_S:
            print(f"FAILED {role}: {verb} more than {LATE_S} s late", flush=True)
            return 1
        tcp = c["proto"] == "tcp"
        if verb in ("open", "scan"):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
            s.settimeout(10)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((plan.CLIENTS[role], c["sport"]))
            if verb == "scan":
                try:
                    s.connect((c["server"], c["dport"]))
                except ConnectionRefusedError:
                    s.close()
                    continue
                print(f"FAILED {role}: a scanned port is open", flush=True)
                return 1
            s.connect((c["server"], c["dport"]))
            socks[i] = s
        elif verb == "query":
            sent += 1
            ident = sent & 0xFFFF
            data = message(ident, plan.query_name(role, kind, sent, secrets.token_hex(6)), tcp)
            socks[i].sendall(data)
            reply = exactly(socks[i], struct.unpack("!H", exactly(socks[i], 2))[0]) if tcp else socks[i].recv(2048)
            if len(reply) < 12 or struct.unpack("!H", reply[:2])[0] != ident or reply[3] & 0x0F:
                print(f"FAILED {role}: unexpected DNS reply", flush=True)
                return 1
        else:
            socks.pop(i).close()
    print(f"DONE {role}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
