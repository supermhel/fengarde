"""network_truth -- the truth file for the ``network_flow`` basis: which records belong to one conversation.

The truth must not come from the key under test (Suricata ``flow_id``, Zeek ``uid``). It comes from a SEPARATE file that
separate code wrote from the packets themselves: one entry per conversation, named by address, port, protocol and time.
This module reads that file and says which conversation one sensor record belongs to. It imports nothing from FENGARDE
and never reads ``flow_id``, ``uid`` or ``community_id``. The code that turns packets into this file is NOT here: it
depends on the capture setup (docs/design/proposals/2026-12-real-network-capture.md).

FILE FORMAT (``network-truth.json``, UTF-8 JSON, no other field is allowed anywhere)

    {"schema": "fengarde.network-flow-truth/1",
     "simulated": false,                         true for made-up data; the result then carries it
     "source": {"sha256": "<64 hex>",            the packet file the entries were read from
                "reader": "<name and version of the code that read it>"},
     "label": "real recording, ...",             how the recording describes itself; storyline_gate checks the value
     "storylines": ["FBLAB-N1", ...],            the markers fixed BEFORE the capture ran
     "conversations": [
       {"id": "c1", "storyline": "FBLAB-N1",     null for background traffic
        "proto": "tcp",                          tcp or udp
        "a": ["192.0.2.10", 40001], "b": ["192.0.2.53", 53],
        "first_ms": 1768471200000, "last_ms": 1768471380000}]}     first and last packet, epoch ms

``label`` is the one optional field. storyline_gate refuses a real recording without it.

FAIL CLOSED. A file with an unknown field (a sensor id such as ``flow_id`` is one), a missing field, a wrong type, a
repeated id or JSON key is refused as a whole (``TruthError``). A record is labelled only when exactly ONE conversation
has its two endpoints, its protocol and its time (``TIME_SLACK_MS`` on either side). No match or two matches (a port
reused within the slack) means "not gradable", never a guess.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

SCHEMA = "fengarde.network-flow-truth/1"
#: Network markers only, so a truth file cannot put network links into a Windows storyline (FBLAB-S1).
MARKER = re.compile(r"FBLAB-N[0-9]{1,3}")
#: How far a record's time may lie outside the conversation's first..last packet. A wider slack makes more port reuse
#: ambiguous (not gradable); it cannot turn a wrong match into a right one.
TIME_SLACK_MS = 1_000
_SHA = re.compile(r"[0-9a-f]{64}")


class TruthError(ValueError):
    """The truth file cannot be used. The message names a field, never a value from the capture."""


@dataclass(frozen=True)
class Seen:
    """What one sensor record says about its packets, without the sensor's own flow id."""
    proto: str
    ends: frozenset
    t_ms: int


@dataclass(frozen=True)
class Conversation:
    id: str
    storyline: Optional[str]
    proto: str
    ends: frozenset
    first_ms: int
    last_ms: int


@dataclass(frozen=True)
class FlowTruth:
    source_sha256: str
    reader: str
    simulated: bool
    storylines: frozenset
    conversations: tuple
    recording_label: Any = None   # as the file says it, unchecked: storyline_gate refuses the run on a wrong one

    def label(self, seen: Optional[Seen]) -> tuple:
        """``(conversation, "")`` or ``(None, reason)``."""
        if seen is None:
            return None, "record_without_address_or_time"
        hits = [c for c in self.conversations if c.ends == seen.ends and c.proto == seen.proto
                and c.first_ms - TIME_SLACK_MS <= seen.t_ms <= c.last_ms + TIME_SLACK_MS]
        if len(hits) != 1:
            return None, "ambiguous_conversation" if hits else "no_conversation"
        return hits[0], ""


# ---------------------------------------------------------------------------
# Reading the file
# ---------------------------------------------------------------------------
def _fields(obj: Any, names: tuple, where: str) -> list:
    if not isinstance(obj, dict) or set(obj) != set(names):
        raise TruthError(f"{where}: the fields must be exactly {', '.join(names)}")
    return [obj[n] for n in names]


def _end(v: Any, where: str) -> tuple:
    if not (isinstance(v, list) and len(v) == 2 and isinstance(v[0], str) and type(v[1]) is int and 0 < v[1] < 65536):
        raise TruthError(f"{where}: an endpoint is [address, port]")
    try:
        return str(ipaddress.ip_address(v[0])), v[1]
    except ValueError:
        raise TruthError(f"{where}: not an IP address") from None


def _no_repeats(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise TruthError("a JSON key is repeated")
    return out


def _conversation(obj: Any, where: str) -> Conversation:
    cid, story, proto, a, b, first, last = _fields(
        obj, ("id", "storyline", "proto", "a", "b", "first_ms", "last_ms"), where)
    if not isinstance(cid, str) or not cid:
        raise TruthError(f"{where}: id must be a non-empty string")
    if story is not None and not isinstance(story, str):
        raise TruthError(f"{where}: storyline must be a marker or null")
    if proto not in ("tcp", "udp"):
        raise TruthError(f"{where}: proto must be tcp or udp")
    ends = frozenset((_end(a, where), _end(b, where)))
    if len(ends) != 2:
        raise TruthError(f"{where}: both endpoints are the same")
    if type(first) is not int or type(last) is not int or not 0 < first <= last:
        raise TruthError(f"{where}: first_ms and last_ms must be epoch milliseconds in order")
    return Conversation(cid, story, proto, ends, first, last)


def parse_truth(text: str) -> FlowTruth:
    try:
        obj = json.loads(text, object_pairs_hook=_no_repeats)
    except TruthError:
        raise
    except (ValueError, RecursionError):
        raise TruthError("not valid JSON") from None
    said = obj.pop("label", None) if isinstance(obj, dict) else None
    schema, simulated, source, stories, convs = _fields(
        obj, ("schema", "simulated", "source", "storylines", "conversations"), "file")
    if schema != SCHEMA:
        raise TruthError(f"schema must be {SCHEMA}")
    if not isinstance(simulated, bool):
        raise TruthError("simulated must be true or false")
    sha, reader = _fields(source, ("sha256", "reader"), "source")
    if not isinstance(sha, str) or not _SHA.fullmatch(sha) or not isinstance(reader, str) or not reader.strip():
        raise TruthError("source: sha256 must be 64 lowercase hex digits and reader must name the code")
    if not (isinstance(stories, list) and all(isinstance(s, str) and MARKER.fullmatch(s) for s in stories)
            and len(set(stories)) == len(stories)):
        raise TruthError("storylines must be distinct markers such as FBLAB-N1")
    if not isinstance(convs, list):
        raise TruthError("conversations must be a list")
    out = tuple(_conversation(c, f"conversations[{i}]") for i, c in enumerate(convs))
    if len({c.id for c in out}) != len(out):
        raise TruthError("a conversation id is repeated")
    return FlowTruth(sha, reader, simulated, frozenset(stories), out, said)


def read_truth(path: Path) -> tuple:
    """``(truth, "")`` or ``(None, why)``: a missing or refused file is reported, and nothing is graded with it."""
    if not path.is_file():
        return None, "missing"
    try:
        return parse_truth(path.read_text(encoding="utf-8")), ""
    except UnicodeDecodeError:
        return None, "refused: not UTF-8"
    except TruthError as exc:
        return None, f"refused: {exc}"


# ---------------------------------------------------------------------------
# Reading a sensor record (address, port, protocol, time; never the sensor's flow id)
# ---------------------------------------------------------------------------
def _iso_ms(v: Any) -> Optional[int]:
    try:
        return int(datetime.strptime(str(v), "%Y-%m-%dT%H:%M:%S.%f%z").timestamp() * 1000)
    except ValueError:
        return None


def _num(v: Any) -> Optional[float]:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and abs(v) < 1e12 else None


def record_ms(source_type: str, rec: dict) -> Optional[int]:
    """The packet time a record stands for: a closing record (Suricata ``flow``, Zeek ``conn.log``) is its LAST packet."""
    if source_type == "suricata_eve":
        flow = rec.get("flow")
        if rec.get("event_type") == "flow" and isinstance(flow, dict):
            return _iso_ms(flow.get("end"))
        return _iso_ms(rec.get("timestamp"))
    ts = _num(rec.get("ts"))
    if ts is None or ts <= 0:
        return None
    return int((ts + ((_num(rec.get("duration")) or 0.0) if "conn_state" in rec else 0.0)) * 1000)


def seen(source_type: str, rec: dict) -> Optional[Seen]:
    names = (("src_ip", "src_port", "dest_ip", "dest_port") if source_type == "suricata_eve"
             else ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"))
    ip1, port1, ip2, port2 = (rec.get(n) for n in names)
    proto, t = rec.get("proto"), record_ms(source_type, rec)
    if t is None or not isinstance(proto, str):
        return None
    try:
        ends = frozenset((_end([ip1, port1], "record"), _end([ip2, port2], "record")))
    except TruthError:
        return None
    return Seen(proto.lower(), ends, t)
