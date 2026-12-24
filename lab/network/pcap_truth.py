#!/usr/bin/env python3
"""pcap_truth -- the recorded packet file of the network lab -> the truth file ``eval/real/network_truth.py`` reads.

The truth comes from the packets only: this module reads no Zeek or Suricata output and no id of theirs. Standard
library only. Input is the classic pcap the recipe's tcpdump writes (Ethernet, IPv4, TCP or UDP); pcapng and every
other link type are refused, because the recipe never produces them.

STRICT: the file is read whole or refused whole (``PcapError``). Refused: a cut or snapped record, a bad IPv4 header
checksum, a fragment, a packet between addresses or ports the plan does not name, a conversation opened by the server, a
TCP packet without a SYN and SYN-ACK before it or numbered before the connection's start, a sequence gap, a TCP
connection never closed by FIN or RST. TCP and UDP checksums are not checked: on a virtual interface the sender leaves
them to hardware that is not there.

    python lab/network/pcap_truth.py capture.pcap network-truth.json
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "traffic"))

import plan  # noqa: E402

READER = "lab/network/pcap_truth.py 1"
SCHEMA = "fengarde.network-flow-truth/1"
UDP_IDLE_US = 60_000_000
_MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1), b"\xa1\xb2\xc3\xd4": (">", 1),
          b"\x4d\x3c\xb2\xa1": ("<", 1000), b"\xa1\xb2\x3c\x4d": (">", 1000)}
_ROLE = {ip: role for role, ip in plan.CLIENTS.items()}
_SERVERS = (plan.SERVER_1, plan.SERVER_2)


class PcapError(ValueError):
    """The packet file cannot be used."""


def packets(data: bytes):
    """``(time in µs, frame)`` of every record."""
    if len(data) < 24 or data[:4] not in _MAGIC:
        raise PcapError("not a classic pcap file")
    order, per_us = _MAGIC[data[:4]]
    major, _minor, _zone, _sig, snaplen, link = struct.unpack_from(order + "HHiIII", data, 4)
    if major != 2 or link != 1:
        raise PcapError("only pcap 2.x with Ethernet frames is read")
    at, last = 24, 0
    while at < len(data):
        if at + 16 > len(data):
            raise PcapError("cut inside a record header")
        sec, frac, caplen, length = struct.unpack_from(order + "IIII", data, at)
        at += 16
        if caplen != length or not 0 < caplen <= min(snaplen, 262_144) or frac >= 1_000_000 * per_us:
            raise PcapError("a snapped or damaged record")
        if at + caplen > len(data):
            raise PcapError("cut inside a packet")
        t = sec * 1_000_000 + frac // per_us
        if t < last - 1_000_000:
            raise PcapError("time runs backwards")
        last = max(last, t)
        yield t, data[at:at + caplen]
        at += caplen


def _ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def decode(frame: bytes) -> tuple:
    """``(proto, src, sport, dst, dport, flags, seq, payload)``."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        raise PcapError("a frame that is not IPv4")
    ip = frame[14:]
    ihl = (ip[0] & 0x0F) * 4
    total = struct.unpack_from("!H", ip, 2)[0]
    if ip[0] >> 4 != 4 or ihl < 20 or not ihl <= total <= len(ip):
        raise PcapError("a damaged IPv4 header")
    check = sum(struct.unpack_from(f"!{ihl // 2}H", ip))
    while check > 0xFFFF:
        check = (check & 0xFFFF) + (check >> 16)
    if check != 0xFFFF:
        raise PcapError("bad IPv4 header checksum")
    if struct.unpack_from("!H", ip, 6)[0] & 0x3FFF:
        raise PcapError("a fragmented packet")
    src, dst, body = _ip(ip[12:16]), _ip(ip[16:20]), ip[ihl:total]
    if ip[9] == 6 and len(body) >= 20:
        sport, dport, seq = struct.unpack_from("!HHI", body)
        off = (body[12] >> 4) * 4
        if not 20 <= off <= len(body):
            raise PcapError("a damaged TCP header")
        return "tcp", src, sport, dst, dport, body[13], seq, body[off:]
    if ip[9] == 17 and len(body) >= 8:
        sport, dport, length = struct.unpack_from("!HHH", body)
        if length != len(body):
            raise PcapError("a damaged UDP header")
        return "udp", src, sport, dst, dport, 0, 0, body[8:]
    raise PcapError("a packet that is neither TCP nor UDP")


def _direction(proto: str, src: str, sport: int, dst: str, dport: int) -> tuple:
    """``(conversation key, from the client)``; traffic the plan does not hold is refused."""
    for from_client, (cip, cport, sip, port) in ((True, (src, sport, dst, dport)), (False, (dst, dport, src, sport))):
        if cip not in _ROLE or sip not in _SERVERS:
            continue
        role = _ROLE[cip]
        if role == "background":
            ok = proto == "udp" and port == 53 and cport == plan.BACKGROUND_SOURCE
        else:
            ok = proto == "tcp" and (
                (port == 53 and plan.CONN_SOURCE <= cport < plan.CONN_SOURCE + plan.CONNS)
                or (port in plan.SCAN_PORTS and plan.SCAN_SOURCE <= cport < plan.SCAN_SOURCE + len(plan.SCAN_PORTS)))
        if ok:
            return (proto, cip, cport, sip, port), from_client
    raise PcapError("foreign traffic: an address or port that the plan does not name")


def _name(msg: bytes) -> str:
    """The queried name of a DNS query message."""
    if len(msg) < 17 or msg[2] & 0x80 or struct.unpack_from("!H", msg, 4)[0] != 1:
        raise PcapError("a client message that is not one DNS query")
    at, labels = 12, []
    while at < len(msg) and msg[at]:
        n = msg[at]
        if n > 63 or at + 1 + n > len(msg):
            raise PcapError("a damaged DNS name")
        labels.append(msg[at + 1:at + 1 + n].decode("ascii", "replace"))
        at += 1 + n
    if at >= len(msg):
        raise PcapError("a damaged DNS name")
    return ".".join(labels)


def _query_data(conv: dict, t: int, payload: bytes) -> None:
    if conv["key"][0] == "udp":
        conv["queries"].append((t // 1000, _name(payload)))
        return
    buf = conv["buf"]
    buf += payload
    while len(buf) >= 2 and len(buf) >= 2 + (n := struct.unpack_from("!H", buf)[0]):
        conv["queries"].append((t // 1000, _name(bytes(buf[2:2 + n]))))
        del buf[:2 + n]


def conversations(data: bytes) -> list:
    """Every conversation of the file, by first packet: ``key, first_us, last_us, queries [(ms, name)]``."""
    done: list = []
    live: dict = {}
    for t, frame in packets(data):
        proto, src, sport, dst, dport, flags, seq, payload = decode(frame)
        key, from_client = _direction(proto, src, sport, dst, dport)
        conv: dict | None = live.get(key)
        syn = proto == "tcp" and flags & 0x12 == 0x02
        if proto == "tcp" and flags & 0x02 and from_client != syn:
            raise PcapError("swapped direction: the server opens a connection")
        new = conv is None or (syn and conv["closed"] and seq != conv["isn"]) or (
            proto == "udp" and t - conv["last_us"] > UDP_IDLE_US)
        if new:
            if (proto == "tcp" and not syn) or not from_client:
                raise PcapError("a conversation without its start (no SYN, or the server speaks first)")
            conv = live[key] = {"key": key, "first_us": t, "last_us": t, "queries": [], "buf": bytearray(),
                                "isn": seq, "closed": False, "next": {}, "first": {}, "data": False}
            done.append(conv)
        elif conv is not None and syn and (seq != conv["isn"] or conv["closed"] or conv["data"]):
            raise PcapError("a second SYN: an old initial number after data, or a connection that lost its start")
        assert conv is not None   # a new one was opened above
        conv["last_us"] = max(conv["last_us"], t)
        if proto == "udp":
            if from_client:
                _query_data(conv, t, payload)
            continue
        if flags & 0x02:
            if conv["first"].setdefault(from_client, seq) != seq:
                raise PcapError("another initial number: the SYN of a reopened port is missing")
        elif not flags & 0x04:   # a reset alone answers a closed port
            if False not in conv["first"]:
                raise PcapError("a packet on a connection without a SYN-ACK")
            if (seq - conv["first"][from_client]) & 0xFFFFFFFF >= 0x80000000:
                raise PcapError("a packet from before the connection's own first number")
        conv["data"] = conv["data"] or bool(payload)
        length = len(payload) + bool(flags & 0x02) + bool(flags & 0x01)
        expected = conv["next"].get(from_client)
        if expected is not None and not flags & 0x04:
            ahead = (seq - expected) & 0xFFFFFFFF
            if 0 < ahead < 0x80000000:
                raise PcapError("a TCP sequence gap: a packet is missing")
        end = (seq + length) & 0xFFFFFFFF
        if expected is None or (end - expected) & 0xFFFFFFFF < 0x80000000:
            if from_client and payload and dport == 53:
                skip = 0 if expected is None else (expected - seq) & 0xFFFFFFFF   # overlap of a retransmission
                _query_data(conv, t, payload[skip:])
            conv["next"][from_client] = end
        if flags & 0x05:
            conv["closed"] = True
    for conv in done:
        if conv["key"][0] == "tcp" and not conv["closed"]:
            raise PcapError("a TCP connection without FIN or RST: the recording stopped too early")
        if conv["buf"]:
            raise PcapError("a DNS message that never ends")
    if not done:
        raise PcapError("no packets")
    return done


def truth_document(data: bytes, convs: list, simulated: bool = False) -> dict:
    rows = [{"id": f"c{i}", "storyline": plan.MARKERS[_ROLE[c["key"][1]]], "proto": c["key"][0],
             "a": [c["key"][1], c["key"][2]], "b": [c["key"][3], c["key"][4]],
             "first_ms": c["first_us"] // 1000, "last_ms": c["last_us"] // 1000} for i, c in enumerate(convs, 1)]
    return {"schema": SCHEMA, "simulated": simulated,
            "source": {"sha256": hashlib.sha256(data).hexdigest(), "reader": READER},
            "storylines": sorted({r["storyline"] for r in rows if r["storyline"]}), "conversations": rows}


def main(argv: list) -> int:
    if len(argv) != 2:
        print("usage: pcap_truth.py <capture.pcap> <network-truth.json>", file=sys.stderr)
        return 2
    data = Path(argv[0]).read_bytes()
    try:
        doc = truth_document(data, conversations(data))
    except PcapError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    Path(argv[1]).write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
