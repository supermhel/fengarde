"""WS-8 correlation engine: per-entity alert tracks -> promoted incidents.

Design: `docs/design/adr/007-cross-alert-correlation-separate-service.md`
(this repo) and `fengarde-sec`'s `docs/2026-08-11-cross-alert-correlation-
design.md` (private repo, full rationale). This module implements the
`Correlator` class only -- bus wiring lives in `main.py`.

Core rules (see INTERFACE.md for the full account):
  - Every alert updates an `actor:{name}` track, an `ip:{addr}` track, and
    (2026-08-19, pivot-correlation) a `device:{mac-or-hostname}` track,
    each independently. The three NEVER merge -- no compound key, no
    transitive join across shared entities. `device:` closes the
    documented "actor pivots to a new IP" gap for the case that's actually
    evidenced without inference: a DHCP lease renewal or NAT re-mapping
    changes an attacker's `src_endpoint.ip` mid-attack, but
    `src_endpoint.mac` (falling back to `.hostname`) identifies the same
    physical/virtual host across that IP churn, straight off the same
    parser-populated OCSF field, never guessed. An authenticated actor
    pivoting IP was ALREADY correlated before this change -- `actor:{name}`
    is keyed on identity alone with no IP component, so two alerts naming
    the same actor from two different IPs already land on one track. The
    `device:` track's real job is the harder, previously-unclosed case:
    activity with NO captured actor identity (pre-auth recon, unauth
    probing) that moves IP on the same host. Two alerts with no
    `mac`/`hostname` at all, or an attacker who genuinely switches to a
    different physical host under a brand-new identity, remain the honest,
    accepted-limitation residual -- no real signal is left to link them
    without fabricating one.
  - A track is promoted to an incident once its live members carry >=2
    DISTINCT `mitre.tactic` values. Score-sum is the incident's `severity`
    (ranking), never the trigger.
  - Tenant is part of the track key, never a filter -- a tenant-agnostic
    key would silently correlate across customers.
  - An allowlisted `src_endpoint.ip` (contracts/allowlists/
    shared_infrastructure.yml) never opens an `ip:` track at all; since
    2026-08-26 the same suppression applies to a `device:` track keyed on
    an allowlisted (spoofable, unauthenticated) hostname/mac.
  - `incident_id` is deterministic (T7-style fixed-epoch bucket), so a
    growing incident re-emits under the SAME id and WS-3's existing OCC/CAS
    path updates one document instead of accumulating duplicates.
  - Every incident promotion/update ALSO emits the ADR-009 `incident.graph`
    payload (2026-08-28, WP-2-C) -- purely ADDITIVE, the incident dict
    above is untouched. Nodes are the incident's member entities
    (actor/user, ip, device -- the SAME track identity the incident already
    captures, as `{entity_type}:{entity_value}`); edges are ONLY the
    relationships a SINGLE alert's own fields provide (actor+src_ip,
    src_ip+device mac/hostname, actor+device), each carrying `event_id` +
    `ts_ms` provenance from the alert that evidenced it. NO transitive
    inference: two alerts that merely share an entity never yield an edge
    between their other entities. The payload is rebuilt from the track's
    LIVE members on every promotion (deterministic + idempotent under
    redelivery) and is bounded by them; see `_build_incident_graph` and
    `incident_graph()`.

  - WP-3-A (2026-09-02): the incident.graph topic now emits VERSION 2 --
    a typed causal DAG that SUPERSEDES the v1 payload (the `version` field
    distinguishes the shape; the `incidents` topic payload is byte-for-byte
    untouched). Nodes become objects carrying the ADR-009 canonical
    `entity_id` (sha256 of the pipe-joined tenant/entity_type/canonical
    value, mirrored exactly from ws9-resolver/entity_id.py -- WS-8 does NOT
    import ws9; see `canonical_entity_id`), the incident's own track
    spelling (`entity_value`), and the v1-style `label` (`type:value`).
    Edges reference nodes by `entity_id` and carry exactly ONE `kind`: the
    v1 field-pair kinds (used_ip/used_device/seen_at_ip) for the same
    pairs, REPLACED by the typed kinds (caused_by/invoked/authenticated_as/
    wrote_to/changed) when the evidencing alert's OWN fields carry the
    documented semantic signal (a pure function of the alert dict, captured
    on the member entry at STORE time -- `_typed_kind_signal` + `_typed_kind`;
    single-alert-only, redelivery-stable, NEVER a transitive inference, and
    NEVER a fabricated causal label when no signal exists). The v1 builder
    `_build_incident_graph` remains in this file byte-for-byte (pinned by a
    source-hash test) so v1 consumers and the byte-compat test keep passing;
    the accessor `incident_graph()` and the cached payload are v2. See
    INTERFACE.md for the full typed-kind derivation table.
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))

from shared.allowlist import Allowlist, load_allowlist, invalidate_dir  # noqa: E402
from shared.identity_aliases import alias_of as _alias_of  # noqa: E402
from shared.entity_helpers import (  # noqa: E402
    MAX_CLOCK_SKEW_MS,
    InvalidTenant,  # noqa: F401 -- re-exported: test_contract.py imports it from here
    bounded_entity_value as _bounded_entity_value_fn,
    canonical_entity_value as _canonical_entity_value,
    compute_entity_id as _compute_entity_id,
    deterministic_member_id,
    to_str as _to_str,
    valid_window_time as _valid_window_time,
    validated_tenant as _validated_tenant,
)
from shared.ip_utils import valid_ip as _canonical_ip_or_none  # noqa: E402
from shared.log import get_logger  # noqa: E402
from shared.window import DequeWindowCounter  # noqa: E402
from track_state import MemoryTrackState  # noqa: E402

_log = get_logger("ws8-correlation")

DEFAULT_TENANT = "default"
DEFAULT_HORIZON_S = 86400  # 24h -- a starting default, not a measured one (see INTERFACE.md)
DEFAULT_MEMBER_CAP = 200

_DAY_MS = 86_400_000
#: OpenSearch takes document ids up to 512 bytes; WS-3 stores a report under "{incident_id}:incident-report".
INCIDENT_ID_MAX_BYTES = 512 - len(":incident-report")
#: The number at the end of an incident id: from here on a creation time (this one is in 1973), below it a time
#: bucket (a horizon has at least a second, so a bucket number is a count of seconds at most: the year 5138).
_CREATED_FROM = 100_000_000_000

_ALLOWLIST_NAME = "shared_infrastructure"

# How often (in _update_track calls) Correlator sweeps _sides/_last_incident
# for tracks whose window membership has gone fully empty. Same amortized-
# full-scan pattern and same period as shared/window.py's own _SWEEP_EVERY
# (a group that stops producing alerts is never revisited on its own -- we
# only touch a track's _sides entry on a hit for THAT exact key), and the
# same reason: an internet-facing correlator grouping by actor/ip/device is
# otherwise an unbounded-growth OOM vector for an attacker who sprays many
# distinct identities once and never repeats one (see `_sweep_dead_tracks`'s
# own docstring and the 2026-08-19 independent-review finding this closes).
_SIDES_SWEEP_EVERY = 256


def _contracts_dir() -> Path:
    """contracts/ lives at repo/contracts on a host checkout or /app/contracts
    inside the container (the Dockerfile's `COPY contracts /app/contracts`)
    -- SERVICES (/app or repo/services) is a different ancestor depth in
    each case. Same dual-probe helper `ws4-detection/main.py::_contracts_dir`
    already uses, for the exact same reason. Found crash-looping live
    (2026-08-18, first `docker compose up`): a single hardcoded
    `SERVICES.parent / "contracts"` resolved to the host path correctly but
    to `/contracts` (one level too high) inside the container, so the
    shared-infrastructure allowlist silently failed to load -- failing
    open on failed-to-load is safe here (see shared/allowlist.py's own
    fail-closed-on-load docstring: it never suppresses when unloadable), but
    it's still a bug, not a feature, and would confuse an operator who
    populated the file expecting it to take effect."""
    for base in (SERVICES, SERVICES.parent):
        if (base / "contracts" / "allowlists").exists():
            return base / "contracts"
    return SERVICES.parent / "contracts"


def _file_mtime_ns(path: Path) -> "int | None":
    """st_mtime_ns of ``path``, or None if the file is absent/stat fails."""
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


# ADR-009 `incident.graph` edge kinds (version 1, flat field-pair
# semantics; Phase 3 upgrades to the typed causal DAG -- caused_by /
# invoked / authenticated_as / wrote_to / changed -- via version: 2).
# Each kind names the relationship a SINGLE alert's own fields evidence:
#   used_ip       actor  -> src_endpoint.ip            (actor.user.name + ip)
#   used_device   actor  -> src_endpoint.mac|hostname  (actor.user.name + device)
#   seen_at_ip    device -> src_endpoint.ip            (mac|hostname + ip)
# Direction is fixed by the pair semantics (never by which track promoted),
# so the same co-occurring pair renders the same directed edge in every
# incident. There is no same-type kind: one alert carries at most one value
# per entity type, so an alert can never evidence an actor-actor (or ip-ip)
# edge -- inventing one would be transitive inference, which is prohibited.
_EDGE_KINDS = {
    ("actor", "ip"): ("used_ip", "actor", "ip"),
    ("actor", "device"): ("used_device", "actor", "device"),
    ("device", "ip"): ("seen_at_ip", "device", "ip"),
}
_ENTITY_TYPE_ORDER = ("actor", "device", "ip")  # canonical unordered-pair keying


def _edge_spec(type_a: str, type_b: str) -> "tuple[str, str, str] | None":
    """Canonical ``(kind, from_type, to_type)`` for a co-occurring entity
    type pair (see _EDGE_KINDS), or None for a same-type pair (unreachable
    from one alert, and prohibited -- same-type linkage would be
    cross-alert inference). The unordered pair maps to exactly ONE directed
    edge; a pair is never reversed into a second edge and never dropped for
    ordering reasons."""
    if type_a == type_b:
        return None
    pair: "tuple[str, str]" = tuple(sorted((type_a, type_b), key=_ENTITY_TYPE_ORDER.index))  # type: ignore[assignment]
    return _EDGE_KINDS[pair]


# ---------------------------------------------------------------------------
# ADR-012 WP 6: causal evidence keys -> ``links[]`` on incident.graph v2.
# Keys are captured at STORE time (``entry["causal_keys"]``, same additive
# pattern as ``cooccur``/``typed_signal``); links are a pure function of the
# live member side table (+ the cross-incident suppression set), so they are
# redelivery-stable. Keys never move an alert into an incident and never merge
# incidents or tracks (ADR-010 "tracks never merge" is untouched).
# ---------------------------------------------------------------------------
LINKS_CAP = 1000
_KEY_MAX = 6
_KEY_NS = {"proc", "logon", "flow", "agent"}
_KEY_TRUST_RANK = {"asserted": 0, "declared": 1, "observed": 2}
# ns -> link basis. "logon" is deliberately absent: LogonId needs a boot epoch
# no event carries, so logon keys are stored but emit NO links (ADR-012 s.1).
_KEY_BASIS = {"proc": "process_tree", "flow": "network_flow", "agent": "agent_session"}
# ADR-012 amendment 2026-12-25: two alerts holding one process key as ``self`` come from the same program. Not a key
# basis (never in ``_KEY_BASIS``): it says nothing about cause, has no direction and no path through it is causal.
SAME_PROCESS_BASIS = "same_process"


def _causal_keys_signal(alert: dict) -> list:
    """Bounded, validated copy of ``alert["causal_keys"]`` as
    ``[ns, role, h, trust]`` lists (JSON-safe for the shared store). Malformed
    entries are dropped (never guessed); at most ``_KEY_MAX`` are kept."""
    raw = alert.get("causal_keys")
    if not isinstance(raw, (list, tuple)):
        return []
    out: list = []
    for k in raw:
        if not isinstance(k, dict):
            continue
        ns, role, h = k.get("ns"), k.get("role"), k.get("h")
        if ns not in _KEY_NS or not isinstance(role, str) or not role:
            continue
        if not isinstance(h, str) or not (1 <= len(h) <= 64):
            continue
        trust = k.get("scope_trust")
        if trust not in _KEY_TRUST_RANK:
            trust = "asserted"  # unknown trust never upgrades a link
        item = [ns, role[:16], h, trust]
        if item not in out:
            out.append(item)
        if len(out) >= _KEY_MAX:
            break
    return out


def _entry_keys(entry: dict):
    """Yield validated (ns, role, h, trust) tuples off a member entry."""
    for k in entry.get("causal_keys") or ():
        try:
            ns, role, h, trust = k
        except (TypeError, ValueError):
            continue
        if ns in _KEY_NS and isinstance(h, str) and isinstance(role, str):
            yield ns, role, h, (trust if trust in _KEY_TRUST_RANK else "asserted")


def _member_time(entry: dict) -> "int | None":
    """Sanitized event time of a member, None when it was the fallback."""
    t = entry.get("time")
    if entry.get("time_fallback") or isinstance(t, bool) or not isinstance(t, int):
        return None
    return t


def _link_order(from_ts, to_ts) -> str:
    """ADR-011 strict rule on single-point intervals: forward iff from < to,
    concurrent on a tie, conflict when reversed, unordered if a time is
    missing."""
    if from_ts is None or to_ts is None:
        return "unordered"
    if from_ts < to_ts:
        return "forward"
    if from_ts == to_ts:
        return "concurrent"
    return "conflict"


def _weaker_trust(a: str, b: str) -> str:
    return a if _KEY_TRUST_RANK[a] <= _KEY_TRUST_RANK[b] else b


def _causal_link_candidates(side: dict, foreign=frozenset()) -> "tuple[list, int]":
    """All candidate links for one incident's live members (uncapped,
    unsorted): returns ``(candidates, suppressed_groups)``. Groups members by
    ``(ns, h)``; a directed (process) group links the earliest ``self`` holder
    to every ``parent``-role holder (n-1 bound), and chains the ``self`` holders
    among themselves in time order as ``same_process`` (at most n-1 links); a
    symmetric group (flow/agent) is a time-ordered chain of at most n-1 links. A group whose key is also
    held by an alert of ANOTHER incident (``foreign``) emits nothing and is
    counted."""
    groups: dict = {}
    for mid, entry in side.items():
        for ns, role, h, trust in _entry_keys(entry):
            if ns not in _KEY_BASIS:
                continue  # logon: stored, never linked
            roles = groups.setdefault((ns, h), {}).setdefault(mid, {})
            prev = roles.get(role)
            roles[role] = trust if prev is None else _weaker_trust(prev, trust)

    def skey(mid):
        e = side[mid]
        t = _member_time(e)
        return (t is None, t if t is not None else 0, str(e.get("event_id") or ""), str(mid))

    def link(basis, f, t, trust):
        fe = str(side[f].get("event_id") or f)
        te = str(side[t].get("event_id") or t)
        if fe == te:
            return None  # two alerts of one event: no self-link
        fts, tts = _member_time(side[f]), _member_time(side[t])
        return {"from_event_id": fe, "to_event_id": te, "basis": basis,
                "order": _link_order(fts, tts), "from_ts_ms": fts, "to_ts_ms": tts,
                "trust": trust}

    def member_trust(roles: dict, want) -> str:
        vals = [v for r, v in roles.items() if r in want]
        out = vals[0]
        for v in vals[1:]:
            out = _weaker_trust(out, v)
        return out

    out: list = []
    suppressed = 0
    for (ns, h), members in sorted(groups.items()):
        if (ns, h) in foreign:
            suppressed += 1
            continue
        basis = _KEY_BASIS[ns]
        if ns == "proc":
            selves = sorted((m for m, r in members.items() if "self" in r), key=skey)
            kids = sorted((m for m, r in members.items() if "parent" in r), key=skey)
            if not selves:
                continue
            for a, b in zip(selves, selves[1:]):
                lk = link(SAME_PROCESS_BASIS, a, b, _weaker_trust(member_trust(members[a], ("self",)),
                                                                  member_trust(members[b], ("self",))))
                if lk:
                    out.append(lk)
            anchor = selves[0]
            for kid in kids:
                if kid == anchor:
                    continue
                tr = _weaker_trust(member_trust(members[anchor], ("self",)),
                                   member_trust(members[kid], ("parent",)))
                lk = link(basis, anchor, kid, tr)
                if lk:
                    out.append(lk)
        else:
            want = ("self", "member")
            chain = sorted((m for m, r in members.items() if any(x in r for x in want)),
                           key=skey)
            for a, b in zip(chain, chain[1:]):
                lk = link(basis, a, b, _weaker_trust(member_trust(members[a], want),
                                                     member_trust(members[b], want)))
                if lk:
                    out.append(lk)
    return out, suppressed


# ---------------------------------------------------------------------------
# ADR-012 S13: RECONSTRUCTED process links (basis ``process_reconstructed``).
# WS-4's lineage tracker rebuilds a verified parent chain for a 4688-triggered
# alert from (host, pid, start time) and ships it as the alert's separate
# ``lineage`` field ({self, ancestors[{h, hops, grade}], trust}); it is never a
# causal key. ws8 links a member to its NEAREST ALERTED ancestor among the live
# members of the SAME incident. The basis is a terminal tier: it is never in
# ``_KEY_BASIS``, never causal, and any path through it is at most
# ``reconstructed`` (``causal_path_label``).
# ---------------------------------------------------------------------------
RECONSTRUCTED_BASIS = "process_reconstructed"
_LINEAGE_GRADES = ("lifetime_tracked", "lifetime_untracked")
_LINEAGE_MAX = 8
_LINEAGE_TRUST = ("observed", "asserted")


def _is_hex16(h) -> bool:
    return isinstance(h, str) and len(h) == 16 and all(c in "0123456789abcdef" for c in h)


def _lineage_signal(alert: dict):
    """Bounded, validated copy of ``alert["lineage"]`` as ``[self, [[h, hops, grade], ...], trust]`` (JSON-safe
    for the shared store), or None. A malformed ancestor ends the chain there (a chain is never repaired or
    re-ordered); hops must run 1, 2, 3, ... (never skipping), at most ``_LINEAGE_MAX``; an unknown grade reads
    ``lifetime_untracked`` and an unknown trust ``asserted`` (never upgraded)."""
    raw = alert.get("lineage")
    if not isinstance(raw, dict) or not _is_hex16(raw.get("self")):
        return None
    anc: list = []
    raw_anc = raw.get("ancestors")
    ancestors: list = raw_anc if isinstance(raw_anc, list) else []
    for i, a in enumerate(ancestors):
        if i >= _LINEAGE_MAX or not isinstance(a, dict) or not _is_hex16(a.get("h")) \
                or isinstance(a.get("hops"), bool) or a.get("hops") != i + 1:
            break
        grade = a.get("grade") if a.get("grade") in _LINEAGE_GRADES else "lifetime_untracked"
        if anc and anc[-1][2] == "lifetime_untracked":
            grade = "lifetime_untracked"  # the weakest hop names every longer link
        anc.append([a["h"], i + 1, grade])
    trust = raw.get("trust") if raw.get("trust") in _LINEAGE_TRUST else "asserted"
    return [raw["self"], anc, trust]


def _entry_lineage(entry: dict):
    """``(self, ancestors, trust)`` off a member entry, or None."""
    lin = entry.get("lineage")
    if not isinstance(lin, (list, tuple)) or len(lin) != 3:
        return None
    me, anc, trust = lin
    if not _is_hex16(me) or not isinstance(anc, (list, tuple)):
        return None
    return me, anc, (trust if trust in _LINEAGE_TRUST else "asserted")


def _reconstructed_link_candidates(side: dict, foreign=frozenset()) -> "tuple[list, int]":
    """``(links, suppressed)``: for each member with lineage ancestors, ONE link from its nearest alerted ancestor
    (the smallest ``hops`` whose hash is another live member's ``self`` in THIS incident) to it. If the nearest
    hash held by an alert anywhere belongs to ANOTHER incident (``("rproc", h)`` in ``foreign``) the member gets no
    link and the hit is counted: linking past an alerted ancestor would misstate "via N unalerted processes"."""
    selves: dict = {}
    for mid, entry in side.items():
        lin = _entry_lineage(entry)
        if lin is not None:
            selves.setdefault(lin[0], []).append(mid)

    def skey(mid):
        e = side[mid]
        t = _member_time(e)
        return (t is None, t if t is not None else 0, str(e.get("event_id") or ""), str(mid))

    out: list = []
    suppressed = 0
    for mid in sorted(side, key=skey):
        lin = _entry_lineage(side[mid])
        if lin is None:
            continue
        _me, anc, my_trust = lin
        for item in anc:
            try:
                h, hops, grade = item
            except (TypeError, ValueError):
                break
            holders = [m for m in selves.get(h, ()) if m != mid]
            if holders:
                anchor = sorted(holders, key=skey)[0]
                fe = str(side[anchor].get("event_id") or anchor)
                te = str(side[mid].get("event_id") or mid)
                if fe != te:
                    fts, tts = _member_time(side[anchor]), _member_time(side[mid])
                    out.append({"from_event_id": fe, "to_event_id": te, "basis": RECONSTRUCTED_BASIS,
                                "order": _link_order(fts, tts), "from_ts_ms": fts, "to_ts_ms": tts,
                                "trust": _weaker_trust(_entry_lineage(side[anchor])[2], my_trust),
                                "hops": hops, "grade": grade if grade in _LINEAGE_GRADES else "lifetime_untracked"})
                break
            if ("rproc", h) in foreign:
                suppressed += 1
                break
    return out, suppressed


def _sort_links(cands: list) -> list:
    # ``same_process`` sorts last, so the cap drops it first and never displaces a link that says more
    return sorted(cands, key=lambda lk: (
        lk["basis"] == SAME_PROCESS_BASIS, lk["basis"], lk["from_event_id"], lk["to_event_id"], lk["order"], lk["trust"],
        -1 if lk["from_ts_ms"] is None else lk["from_ts_ms"],
        -1 if lk["to_ts_ms"] is None else lk["to_ts_ms"]))


# ---------------------------------------------------------------------------
# ADR-012 s.1 condition 3 (the HOP condition): a path of member events is
# causal only if EVERY hop is an emitted key link satisfying the key and the
# order conditions; no hop may be an entity edge or a tactic label; at most
# CAUSAL_PATH_MAX_HOPS hops. ws8 itself emits single-hop ``links[]`` only (it
# composes no path), so this is the ONE function that turns a path over an
# incident graph into the ADR-012 vocabulary. Pure, read-only, never called
# on the hot path: nothing in the emitted payload changes.
# ---------------------------------------------------------------------------
#: ADR-012 "Maximum path length 8 (a design parameter; the ADR does not claim 8 is tuned)".
CAUSAL_PATH_MAX_HOPS = 8
_SYMMETRIC_BASES = frozenset({"network_flow", "agent_session", SAME_PROCESS_BASIS})
_REVERSED_ORDER = {"forward": "conflict", "conflict": "forward"}
#: Allow lists, not deny lists: a new link type is neither causal nor a key hop until it is added here.
_CAUSAL_BASES = frozenset({"process_tree", "network_flow"})
_KNOWN_BASES = _CAUSAL_BASES | {"agent_session", RECONSTRUCTED_BASIS, SAME_PROCESS_BASIS}


def _hop_order_ok(basis, order) -> bool:
    """ADR-012 condition 2 for ONE hop, in path direction. ``forward`` always;
    ``concurrent`` (a tie) only on the DIRECTED basis ``process_tree``, where
    process creation and its first event can share a millisecond; on a symmetric
    basis a tie carries no order, so it is at most ``key-linked`` (the ADR
    vocabulary line, and the same rule as the console's ``evidence.ts``).
    ``conflict`` and ``unordered`` never."""
    return order == "forward" or (order == "concurrent" and basis == "process_tree")


def _hop_trust_ok(basis, trust) -> bool:
    """ADR-012 s.1 scope trust for ONE hop: only ``observed``, and never on
    ``agent_session``. An agent session id is self-declared by the monitored
    software, so an ``agent_session`` link is at most ``key-linked``, always
    labelled "declared by the agent" (owner-ratified amendment 2026-12-01).
    ``asserted``, and ``declared`` on any basis, are never causal. A
    ``process_reconstructed`` hop is never causal at ANY trust (S13: terminal
    tier), nor is a ``same_process`` hop (it says no cause)."""
    return trust == "observed" and basis in _CAUSAL_BASES


def _hop_link(links, a: str, b: str):
    """The emitted key link that carries the hop ``a -> b`` (with the hop's order
    as seen in path direction), or ``(None, None)``. A ``process_tree`` link is
    directed (parent -> child), so only a link FROM ``a`` TO ``b`` carries the
    hop; a symmetric link carries either direction, and walked backwards its
    order is mirrored (a ``forward`` link walked b -> a goes back in time).
    Entity edges and tactic labels are never consulted: they are not links.
    When several links carry the hop (``links[]`` does not de-duplicate links
    from different keys), the STRONGEST is taken: order-eligible, then
    trust-eligible, then higher trust, then the payload's own sort order, so the
    label never depends on which parallel link happens to sort first."""
    best, best_rank = (None, None), None
    for i, lk in enumerate(links):
        f, t = str(lk.get("from_event_id")), str(lk.get("to_event_id"))
        basis, order = lk.get("basis"), lk.get("order")
        if basis not in _KNOWN_BASES:
            continue  # a link type this code does not know carries no hop (the path is then entity-linked)
        if f == a and t == b:
            o = order
        elif f == b and t == a and basis in _SYMMETRIC_BASES:
            o = _REVERSED_ORDER.get(order, order)
        else:
            continue
        trust = lk.get("trust") if lk.get("trust") in _KEY_TRUST_RANK else "asserted"
        # a producer-key link always beats a reconstructed one on the same hop (key-linked > reconstructed)
        # ... and ``same_process`` carries a hop only when no other key link does
        rank = (basis == RECONSTRUCTED_BASIS, basis == SAME_PROCESS_BASIS,
                not _hop_order_ok(basis, o), not _hop_trust_ok(basis, trust), -_KEY_TRUST_RANK[trust], i)
        if best_rank is None or rank < best_rank:
            best, best_rank = (lk, o), rank
    return best


def _path_hops_keyed(carried: list) -> bool:
    """THE every-hop-keyed rule: each hop must be carried by an emitted key link
    (``None`` = the hop is an entity edge, a tactic label or nothing at all)."""
    return all(lk is not None for lk in carried)


def causal_path_label(graph: dict, path) -> dict:
    """ADR-012 s.1 label of a path of member events (event ids, in claimed causal
    order) through ONE incident graph's ``links[]``.

    Returns ``{"label", "trust", "hops", "reason"}`` with ``label`` one of
      ``causal``        every hop a key link; every hop's order ``forward`` in path
                        direction, or ``concurrent`` on ``process_tree``; every hop
                        ``observed`` and none on ``agent_session``; and <= 8 hops
      ``key-linked``    every hop a key link, but some hop is ``same_process`` (the
                        same program, never a cause), or fails the order rule
                        (``conflict``, ``unordered``, a tie on a symmetric basis) or
                        the trust rule (``asserted``, ``declared``, or any
                        ``agent_session`` hop: then ``trust`` is ``declared`` and the
                        UI must say "declared by the agent"), or the path is longer
                        than ``CAUSAL_PATH_MAX_HOPS``
      ``reconstructed`` every hop is a link and at least one is a
                        ``process_reconstructed`` link (S13 path rule: the weakest
                        hop names the path, whatever the other hops are)
      ``entity-linked`` some hop is NOT a key link (an entity edge, a shared
                        actor/ip/device, a tactic label, or no relation at all)
      ``None``          fewer than two events: not a path.
    Never upgrades: a path is at most as strong as its weakest hop."""
    links = (graph or {}).get("links") or []
    ids = [str(x) for x in path or ()]
    hops = len(ids) - 1
    if hops < 1:
        return {"label": None, "trust": None, "hops": max(hops, 0), "reason": "a path needs two or more events"}
    carried, orders = [], []
    for a, b in zip(ids, ids[1:]):
        lk, order = _hop_link(links, a, b)
        carried.append(lk)
        orders.append(order)
    if not _path_hops_keyed(carried):
        bad = next((i for i, lk in enumerate(carried) if lk is None), None)
        why = (f"hop {bad} ({ids[bad]} -> {ids[bad + 1]}) is not a key link" if bad is not None
               else "a hop is not a key link")
        return {"label": "entity-linked", "trust": None, "hops": hops, "reason": why}
    # From here on only the hops that ARE links are read: with the rule above in
    # force that is every hop (a mutation test removes the rule and must see a
    # mixed path come out ``causal``, test_causal_hops.py).
    keyed = [(i, lk, o) for i, (lk, o) in enumerate(zip(carried, orders)) if lk is not None]
    trusts = {i: (lk.get("trust") if lk.get("trust") in _KEY_TRUST_RANK else "asserted") for i, lk, _ in keyed}
    trust = "observed"
    for t in trusts.values():
        trust = _weaker_trust(trust, t)
    rec = next((i for i, lk, _ in keyed if lk.get("basis") == RECONSTRUCTED_BASIS), None)
    if rec is not None:
        return {"label": "reconstructed", "trust": trust, "hops": hops,
                "reason": f"hop {rec} is a reconstructed process link (rebuilt by FENGARDE from host, process id and "
                          "start time; never causal)"}
    same = next((i for i, lk, _ in keyed if lk.get("basis") == SAME_PROCESS_BASIS), None)
    if same is not None:
        return {"label": "key-linked", "trust": trust, "hops": hops,
                "reason": f"hop {same} is same_process: the same program raised both alerts, which says no cause"}
    if hops > CAUSAL_PATH_MAX_HOPS:
        return {"label": "key-linked", "trust": trust, "hops": hops,
                "reason": f"{hops} hops > CAUSAL_PATH_MAX_HOPS {CAUSAL_PATH_MAX_HOPS}"}
    for i, lk, o in keyed:
        if not _hop_order_ok(lk.get("basis"), o):
            return {"label": "key-linked", "trust": trust, "hops": hops,
                    "reason": f"hop {i} order is {o!r} on {lk.get('basis')}"}
    for i, lk, _ in keyed:
        if not _hop_trust_ok(lk.get("basis"), trusts[i]):
            return {"label": "key-linked", "trust": trust, "hops": hops,
                    "reason": (f"hop {i} is agent_session: self-declared by the agent, at most key-linked"
                               if lk.get("basis") == "agent_session" else
                               f"hop {i} trust is {trusts[i]!r} on {lk.get('basis')} (causal needs observed)")}
    return {"label": "causal", "trust": trust, "hops": hops, "reason": "every hop is an ordered key link"}


def _provenance_event_id(alert: dict, member_id: str) -> str:
    """The ``event_id`` provenance recorded on a graph edge.

    The alert's own underlying event handle: the first ``event_ids``
    element when present (WS-4's make_alert carries the event(s) that
    fired the rule), else the alert-level member id (``alert_id``, or the
    deterministic synthetic id for id-less alerts). Deterministic under
    redelivery -- a re-delivered alert re-derives the same provenance on
    every edge it evidences."""
    event_ids = alert.get("event_ids")
    if event_ids:
        ev = event_ids if isinstance(event_ids, (list, tuple)) else [event_ids]
        if ev and _to_str(ev[0]):
            return _to_str(ev[0])
    return member_id


def _canonical_ip(value) -> str:
    """Canonical spelling of an IP for track identity (IPv6 identity gap,
    2026-08-29 review): IPv6 is case- AND compression-insensitive --
    ``2001:DB8::1``, ``2001:db8:0:0:0:0:0:1`` and
    ``2001:0db8:0000:0000:0000:0000:0000:0001`` are ONE address. Keying
    ``ip:`` tracks on the raw parser spelling would split one address into
    several tracks (identity-evasion: a two-tactic spray across spellings
    never promotes). Delegates to ``shared.ip_utils.valid_ip`` -- the SAME
    canonicalization WS-9's entity plane uses -- instead of a second
    hand-rolled copy (2026-09-02 review: the old copy here predated
    ip_utils.py, which now carries the dependency-free canonicalization out
    of shared/ocsf.py specifically so ws8 doesn't need to duplicate it).
    Non-IP values pass through unchanged.
    """
    canonical = _canonical_ip_or_none(str(value))
    return canonical if canonical is not None else str(value)


# --- WP-3-A (2026-09-02): incident.graph version 2 -- typed causal DAG ------
# v2 SUPERSEDES v1 on the incident.graph topic; the `version` field (integer
# 2) distinguishes the shape. v1's `_build_incident_graph` stays in this file
# byte-for-byte (the source text is pinned by a hash check in
# test_incident_graph_v2.py) so a v1 consumer/byte-compat test keeps passing;
# the accessor `incident_graph()` and the cached payload are v2. The v1
# field-pair kinds (used_ip/used_device/seen_at_ip) are retained for the same
# pairs; the typed kinds below REPLACE them when the evidencing alert's OWN
# fields carry the documented semantic signal -- a pure function of the alert
# dict, captured on the member entry at STORE time (same additive pattern as
# `cooccur`/`event_id`), so the derivation is redelivery-stable and
# single-alert-only: an edge exists iff ONE member alert carries both
# endpoints in its own fields, and its kind is that alert's signal -- never a
# transitive inference, never a fabricated causal label when no signal exists.


def _fold_actor_alias(tenant: str, alert: dict) -> dict:
    """F2: when the tenant's explicit alias map folds this alert's actor (``CORP-prefixed jdoe`` ->
    ``jdoe@corp``), return a shallow copy carrying the folded name so every track, co-occurrence, incident
    id and graph node sees ONE identity. No map / no match -> the SAME alert object, byte-identical."""
    actor = alert.get("actor")
    user = actor.get("user") if isinstance(actor, dict) else None
    name = user.get("name") if isinstance(user, dict) else None
    if not isinstance(name, str) or not isinstance(actor, dict) or not isinstance(user, dict):
        return alert
    folded = _alias_of(tenant, name)
    if folded is None:
        return alert
    return {**alert, "actor": {**actor, "user": {**user, "name": folded}}}


def canonical_entity_id(tenant: str, entity_type: str, entity_value) -> "str | None":
    """ADR-009 canonical entity identity: ``sha256("{tenant}|{entity_type}|
    {canonical_value}")``, where ``canonical_value`` is ``entity_value``
    normalized per :func:`shared.entity_helpers.canonical_entity_value` (ip ->
    ``shared.ip_utils.valid_ip`` + lowercased; actor -> ``strip().casefold()``;
    device -> ``strip().lower()``).

    An un-normalizable value (non-string, or an ip ``valid_ip`` rejects)
    returns None and the caller SKIPS that node -- degrade, never fabricate.
    WS-9's ``entity_id.py`` computes the identical id via the same shared
    helper (2026-09-03: WS-8 and WS-9 used to each hand-copy this scheme,
    kept in sync only by test_incident_graph_v2.py's identifier-agreement
    test, which still pins the two call sites' agreement). Unknown
    entity_types raise ValueError, exactly like
    ``shared.entity_helpers.canonical_entity_value``.
    """
    canonical = _canonical_entity_value(entity_type, entity_value, tenant)
    if canonical is None:
        return None
    return _compute_entity_id(tenant, entity_type, canonical)


def _typed_kind_signal(alert: dict) -> tuple:
    """The minimal, BOUNDED semantic signal the typed-kind derivation reads
    off the evidencing alert's OWN fields: ``(mitre.tactic, mitre.technique,
    unmapped.ot.anomaly_type)``. Redelivery-stable (a re-delivered alert
    re-derives the same tuple from the same payload fields) and captured on
    the member entry at STORE time (``entry["typed_signal"]`` -- the same
    additive pattern as ``cooccur``/``event_id``), so the graph build never
    re-reads a live alert and the derivation is a pure function of the alert
    dict. The ``unmapped`` component is pre-reduced to ONE documented scalar
    at store time so an attacker-controlled ``unmapped`` block can never grow
    the side table. Honest evidence note: no SHIPPED rule's alert carries
    ``unmapped`` today (WS-4's ``make_alert`` forwards a fixed field list --
    the modbus rules read the field off the raw EVENT, not the alert), so
    ``caused_by`` is not evidenced by any shipped alert; the signal ships so
    the wire-in is a one-line make_alert passthrough, and the fixture in
    test_incident_graph_v2.py proves derivation when it IS present.
    """
    tactic = technique = anomaly = None
    mitre = alert.get("mitre")
    if isinstance(mitre, dict):
        if mitre.get("tactic"):
            tactic = str(mitre["tactic"])
        if mitre.get("technique"):
            technique = str(mitre["technique"])
    unmapped = alert.get("unmapped")
    if isinstance(unmapped, dict):
        ot = unmapped.get("ot")
        if isinstance(ot, dict) and ot.get("anomaly_type"):
            anomaly = str(ot["anomaly_type"])
    return (tactic, technique, anomaly)


#: Documented precedence among typed kinds (story order); used only to break
#: ties when several members evidence ONE pair with different kinds.
_TYPED_KIND_ORDER = ("caused_by", "invoked", "authenticated_as", "wrote_to", "changed")


def _typed_kind(from_type: str, to_type: str, signal: tuple) -> "str | None":
    """The typed edge kind for one co-occurring pair, or None to keep the v1
    field-pair kind (used_ip/used_device/seen_at_ip -- never fabricate a
    causal label the alert doesn't evidence). PURE function of the
    evidencing alert's own ``mitre``/``unmapped`` signal -- deterministic,
    single-alert-only.

    Derivation table (also in INTERFACE.md; predicates checked top-down,
    first match wins; an alert yields at most one typed kind per pair):

      pair          typed kind       derived when the alert's OWN fields carry
      ------------  ---------------  ----------------------------------------
      actor->ip     authenticated_as mitre.tactic == TA0001 (Initial Access)
                                     OR mitre.technique startswith T1078
                                     (Valid Accounts): the actor acted under
                                     an authenticated identity at/from this ip
      actor->ip     invoked          mitre.tactic == TA0011 (Command &
                                     Control) OR mitre.technique startswith
                                     T1071 (Application Layer Protocol): the
                                     actor initiated/commanded the exchange
      actor->device caused_by        unmapped.ot.anomaly_type ==
                                     "unauthorized_write" AND technique
                                     startswith T0855: the device-side
                                     unauthorized state this alert evidences
                                     was CAUSED by the actor's command message
      actor->device wrote_to         mitre.tactic == TA0106 AND technique ==
                                     T0836: the actor wrote a value/parameter
                                     to the device
      actor->device changed          mitre.tactic == TA0003 (Persistence):
                                     the actor changed account/identity state
      device->ip    changed          mitre.tactic == TA0108 (attack-ics
                                     Initial Access): the device's presence at
                                     this ip changed (new/transient device)
    """
    tactic, technique, anomaly = signal
    if from_type == "actor" and to_type == "ip":
        if tactic == "TA0001" or (technique or "").startswith("T1078"):
            return "authenticated_as"
        if tactic == "TA0011" or (technique or "").startswith("T1071"):
            return "invoked"
        return None
    if from_type == "actor" and to_type == "device":
        if anomaly == "unauthorized_write" and (technique or "").startswith("T0855"):
            return "caused_by"
        if tactic == "TA0106" and technique == "T0836":
            return "wrote_to"
        if tactic == "TA0003":
            return "changed"
        return None
    if from_type == "device" and to_type == "ip":
        if tactic == "TA0108":
            return "changed"
        return None
    return None


#: Kind precedence when several members evidence ONE pair with different
#: kinds (deterministic under redelivery): typed kinds outrank the field-pair
#: fallback (semantic > structural), the documented `_TYPED_KIND_ORDER`
#: breaks ties among typed kinds, and the EARLIEST (ts_ms, event_id)
#: provenance wins -- the same earliest-wins dedup semantics as v1.
_KIND_RANK = {kind: i for i, kind in enumerate(_TYPED_KIND_ORDER)}
_KIND_RANK["used_ip"] = 100
_KIND_RANK["used_device"] = 101
_KIND_RANK["seen_at_ip"] = 102


class Correlator:
    """Tracks per-(tenant, entity_type, entity_value) alert activity and
    promotes a track to an incident on multi-tactic evidence.

    ``window_counter`` is a DequeWindowCounter (default, in-process, tests)
    or RedisWindowCounter (multi-replica, real deployments) -- the exact
    primitive WS-4's stateful rules already use, reused rather than
    reinvented (see module docstring).
    """

    def __init__(self, window_counter=None, *, horizon_s: int = DEFAULT_HORIZON_S,
                 member_cap: int = DEFAULT_MEMBER_CAP,
                 allowlists_dir: Path | str | None = None,
                 allowlist: Allowlist | None = None,
                 now_fn=time.time,
                 track_state=None):
        self.window_counter = window_counter or DequeWindowCounter()
        # Where per-track tactics/scores/member entries live: in-process
        # (default) or Redis, shared across replicas and restarts -- see
        # track_state.py. `_sides`/`_side_meta` alias the memory dicts so the
        # in-process behaviour (and tests that inspect them) is unchanged.
        self.state = track_state if track_state is not None else MemoryTrackState()
        self._sides: dict[str, dict] = getattr(self.state, "sides", {})
        self._side_meta: dict[str, dict] = getattr(self.state, "metas", {})
        self.horizon_s = horizon_s
        self.horizon_ms = horizon_s * 1000
        self.member_cap = member_cap
        self._now_fn = now_fn
        if allowlist is not None:
            self._allowlist = allowlist
            # No on-disk reload source: a caller-injected allowlist (tests)
            # has no directory to watch, so the reload hook is a no-op.
            self._allowlists_dir: "Path | None" = None
            self._allowlist_path: "Path | None" = None
            self._allowlist_mtime: "int | None" = None
        else:
            self._allowlists_dir = Path(allowlists_dir) if allowlists_dir else (
                _contracts_dir() / "allowlists")
            self._allowlist_path = self._allowlists_dir / f"{_ALLOWLIST_NAME}.yml"
            # R3-59 (2026-08-26): remember the on-disk mtime so
            # reload_allowlist_if_changed() can detect an operator edit.
            self._allowlist_mtime = _file_mtime_ns(self._allowlist_path)
            self._allowlist = load_allowlist(self._allowlists_dir, _ALLOWLIST_NAME)
        # incident_id -> last-emitted incident dict, so a re-emission can be
        # recognized as an UPDATE (same id) rather than manufacturing a
        # fresh one every call. NOT bounded implicitly by window-key
        # eviction (that claim was inaccurate -- an independent 2026-08-19
        # review found window eviction only frees the window_counter's OWN
        # state; this dict and `_sides` below are separate side tables that
        # were only ever written, never pruned, so a track touched exactly
        # once grew both dicts forever). Actually bounded now by
        # `_sweep_dead_tracks()`, called periodically from `_update_track`.
        self._last_incident: dict[str, dict] = {}
        # incident_id -> ADR-009 `incident.graph` payload emitted alongside
        # the SAME incident promotion/update (2026-08-28, WP-2-C; since
        # 2026-09-02, WP-3-A, the payload is VERSION 2 -- the typed causal
        # DAG, which supersedes v1 on the topic). Mirrors
        # `_last_incident` exactly: same key set (written together in the
        # promotion branch, pruned together by `_sweep_dead_tracks`), so it
        # inherits the same boundedness -- never more than one entry per
        # live promoted track, evicted when the track's window membership
        # dies. No separate unbounded side table.
        self._incident_graphs: dict[str, dict] = {}
        # incident_id -> the `side` fingerprint the cached `_incident_graphs`
        # entry was built from (efficiency finding, 2026-09-03): every
        # promoted-track alert used to rebuild the WHOLE typed-DAG graph from
        # ALL live members, even a redelivery that adds nothing new -- O(cap)
        # work repeated on up to `member_cap` alerts per incident, O(cap^2)
        # over its lifetime. A cheap per-member fingerprint (no sha256, no
        # edge-pair loop) lets `_update_track` skip the rebuild and reuse the
        # cached graph when the live member set's relevant fields are
        # unchanged since the last build. Pruned alongside `_incident_graphs`.
        self._graph_sigs: dict[str, tuple] = {}
        # ADR-012: (tenant, ns, h) -> {incident_id: frozenset(member ids)}, the
        # per-instance view used ONLY to suppress links for a key that another
        # incident also holds; dies with the incident (see _sweep_dead_tracks).
        self._key_holders: dict[tuple, dict] = {}
        self._incident_key_refs: dict[str, set] = {}
        self.links_cross_incident_total = 0
        self.reconstructed_cross_incident_total = 0
        # track_key -> {alert_id: {tactic, score, time}}. The window_counter
        # only knows MEMBERSHIP (alert_id + time); tactic/score need a side
        # table keyed the same way, pruned to the same live-member set on
        # every hit AND capped at `member_cap` (2026-08-26 gap-hunt finding:
        # member_cap used to bound only the emitted payload, so a sustained
        # attack past the cap grew `_sides[key]` without limit -- reproduced
        # as 401 side-table entries at member_cap=200). Oldest members are
        # evicted when the cap binds; the tracked evidence survives in
        # `_side_meta` below, so capping never erases a track's tactics.
        # Instance attribute (not class-level) -- a class-level
        # dict here would silently share state across every Correlator
        # instance, which is exactly the kind of cross-tenant/cross-test
        # leak this module's own tenant-isolation discipline exists to
        # prevent elsewhere.
        # track_key -> {"first_seen": ms, "tactics": set, "truncated": bool}.
        # The STABLE per-track aggregate that survives `_sides` member-cap
        # eviction (and horizon eviction, for as long as the track itself
        # stays live): promotion tactics and the incident_id anchor
        # (first_seen) must never depend on which members happen to have
        # survived truncation -- a 1-recon + 400-brute-force track used to
        # silently freeze (truncated list showed one tactic) and could emit
        # under multiple incident_ids as the truncation minimum shifted
        # (2026-08-26 gap-hunt findings). Bounded: one tiny dict per live
        # track, pruned by the same `_sweep_dead_tracks()` sweep as `_sides`.
        # track_key -> now_ms of its most recent _update_track call -- mirrors
        # shared/window.py's own `_last[key]` exactly (same field, same
        # purpose: staleness is measured from processing time, the SAME
        # basis `window_counter.hit()` uses to evict, not from an event's
        # own possibly-attacker-controlled `time` field). Used by
        # `_sweep_dead_tracks` instead of asking the window_counter itself,
        # since `members()` doesn't self-trim by current time -- it only
        # reflects whatever the window counter's OWN periodic sweep (a
        # different cadence, keyed off total hit count across every key)
        # has gotten around to evicting so far, which is not necessarily by
        # the time OUR sweep runs.
        self._last_touch: dict[str, int] = {}
        # reason -> count of alerts that opened NO track (no_trackable_entity
        # -- e.g. WS-5's enrichment alerts carry no actor/src_endpoint at
        # all -- or allowlisted_device/allowlisted_ip shared infrastructure).
        # 2026-08-26 gap-hunt: every WS-5 alert used to be a SILENT no-op in
        # correlation; degrade-don't-crash means the silence is observable.
        self._skip_reasons: dict[str, int] = {}
        self.truncated_count = 0
        # Called with one `incident.members` payload per member that is about to leave a
        # track, BEFORE it leaves (main.make_handler puts it on the bus). It must raise when
        # the record is not safe: the member then stays and the alert is delivered again.
        # None: nobody keeps the records, and the incidents say so (`members_recorded`).
        self.on_leave: "Callable[[dict], None] | None" = None
        self.left_count = 0
        # incident_id -> (what _evaluate needs to build it again, revision of the track it was built
        # from), written and pruned with _last_incident. See `superseded`.
        self._built_from: "dict[str, tuple[tuple[str, str, str, str, str | None], int]]" = {}
        self.promotions_count = 0
        self._update_calls = 0  # counts _update_track calls, for _sweep_dead_tracks' cadence

    def _now_ms(self) -> int:
        return int(self._now_fn() * 1000)

    def _track_key(self, tenant: str, entity_type: str, entity_value: str) -> str:
        return f"{tenant}:{entity_type}:{entity_value}"

    def _horizon_bucket(self, basis_ms: int) -> int:
        return basis_ms // self.horizon_ms

    def _incident_id(self, tenant: str, entity_type: str, entity_value: str, first_seen: int,
                     created_ms: "int | None", now_ms: int) -> str:
        """The id of an incident that has none yet: ``{tenant}:{entity_type}:{entity_value}:{number}``.

        The number is the time bucket of ``first_seen`` when no earlier, expired track of this entity can
        have had it (`_bucket_is_free`). Otherwise it is the time the track was created, in epoch
        milliseconds: two tracks of one entity are created at least a horizon apart. For a track without
        that time (an older ws8 began it) it is now; `_bind_id` keeps the first answer.
        The two kinds cannot meet: a bucket counts horizons of a second or more, see _CREATED_FROM."""
        bucket = self._horizon_bucket(first_seen)
        number = bucket if self._bucket_is_free(bucket, created_ms) else (created_ms or now_ms)
        # What does not fit is cut in the id only; entity_value stays as it is. (- 2: a cut inside a
        # character leaves a replacement character that is up to two bytes longer.)
        room = INCIDENT_ID_MAX_BYTES - len(f"{tenant}:{entity_type}::{number}".encode()) - 2
        return f"{tenant}:{entity_type}:{_bounded_entity_value_fn(entity_value, room)}:{number}"

    def _bucket_is_free(self, bucket: int, created_ms: "int | None") -> bool:
        """Is it certain that no earlier, expired track of the entity had this time bucket in its id?

        That track saw its last alert at least one horizon before this one was created, and no event time is
        accepted more than MAX_CLOCK_SKEW_MS ahead of the clock. So the bucket is free when it starts later than
        that. The skew counts twice, for replicas whose clocks differ. A bucket after the creation was
        made under another horizon setting. In doubt the answer is no."""
        if created_ms is None:
            return False
        margin = 2 * MAX_CLOCK_SKEW_MS
        return created_ms - self.horizon_ms + margin < bucket * self.horizon_ms <= created_ms + margin

    def _bounded_entity_value(self, entity_value) -> str:
        """Bound entity_value so the incident doc id -- which embeds it --
        can never exceed OpenSearch's 512-byte document-id limit. See
        shared.entity_helpers.bounded_entity_value for the algorithm (shared
        with WS-9's resolver.py, which needs the identical bound)."""
        return _bounded_entity_value_fn(entity_value)

    def _member_id(self, alert: dict) -> str:
        """The window/side-table member id for ``alert``. See
        shared.entity_helpers.deterministic_member_id for the algorithm
        (shared with WS-9's resolver.py, which needs the identical id for
        the same alert shape)."""
        return deterministic_member_id(alert)

    def _cooccurring_entities(self, alert: dict, own_type: str) -> list[tuple[str, str]]:
        """The OTHER entity fields this single alert carries, as
        ``(entity_type, entity_value)`` pairs -- the provenance-backed
        relationship sources of the incident graph (WP-2-C, ADR-009).

        Mirrors ingest_alert's per-leg extraction EXACTLY (same
        degrade-don't-crash handling for a non-dict ``actor.user``, same
        mac-or-hostname device fallback, same raw values the tracks key
        on), minus the leg that IS this track: ``own_type`` excludes the
        track's own entity, because a track's member can never co-occur
        with itself. An allowlisted shared-infra ip/hostname still appears
        here -- it is a fact evidenced by the recording alert's own fields
        (never a cross-alert merge; the allowlist's job, not opening an
        ``ip:``/``device:`` TRACK, is untouched)."""
        out: list[tuple[str, str]] = []
        actor = alert.get("actor") or {}
        user = actor.get("user") or {}
        if not isinstance(user, dict):
            user = {}
        if user.get("name") and own_type != "actor":
            out.append(("actor", str(user["name"])))
        src = alert.get("src_endpoint") or {}
        if src.get("ip") and own_type != "ip":
            # Canonical spelling, same IPv6 identity discipline as the ip:
            # track leg (an expanded/case-variant co-occurring address must
            # reference the SAME node the track would key).
            out.append(("ip", _canonical_ip(src["ip"])))
        device = src.get("mac") or src.get("hostname")
        if device and own_type != "device":
            out.append(("device", str(device)))
        return out

    def _build_incident_graph(self, tenant: str, entity_type: str, entity_value: str,
                              incident: dict, side: dict) -> dict:
        """Build the ADR-009 ``incident.graph`` payload for a promoted
        track from its live member side-table entries.

        - ``nodes``: the incident's member entities -- the track's own
          anchor plus every co-occurring entity its member alerts carry --
          as ``{entity_type}:{entity_value}`` (the SAME track identity the
          incident itself captures). Every value was bounded at STORE time
          by ``_update_track`` (``entry["cooccur"]`` goes through
          ``_bounded_entity_value``), so an attacker-controlled >448-byte
          name cannot blow the payload here (same doc-id-budget discipline
          as the incident's own entity_value).
        - ``edges``: ONLY pairs co-occurring within a SINGLE member alert's
          own fields, deduped with the EARLIEST (ts_ms, event_id)
          provenance kept. **No transitive inference**: two alerts that
          merely share an entity never produce an edge between their other
          entities -- an edge exists iff one member alert carries both
          endpoints itself.
        - ``tactic_sources``: tactic -> member alert ids (live members)
          carrying it, mirroring the incident's own member_alert_ids
          attribution (a tactic whose only member was cap-evicted lists no
          live source; the tactic still appears, exactly as it does in the
          incident's ``tactics``).
        Deterministic under redelivery (same members -> same nodes, edges,
        provenance) and bounded by the member set: <=3 co-occurring pairs
        per member, so <=3*len(live) edges; nodes = 1 anchor + distinct
        co-occurring values across live members."""
        anchor = f"{entity_type}:{entity_value}"
        nodes = {anchor}
        # (from,to,kind) -> (ts_ms, event_id); the EARLIEST provenance wins,
        # so an edge evidenced by several members cites the first evidence.
        best: dict[tuple, tuple] = {}
        for member_id, entry in side.items():
            refs = [(entity_type, entity_value)]
            for other_type, other_value in entry.get("cooccur") or []:
                # Already bounded at STORE time -- `_update_track` writes
                # `entry["cooccur"]` through `_bounded_entity_value` (the
                # single writer of this table), so no re-bound here.
                refs.append((other_type, other_value))
            for i in range(len(refs)):
                for j in range(i + 1, len(refs)):
                    spec = _edge_spec(refs[i][0], refs[j][0])
                    if spec is None:
                        continue
                    kind, from_type, to_type = spec
                    a, b = refs[i], refs[j]
                    fv = a[1] if a[0] == from_type else b[1]
                    tv = b[1] if b[0] == to_type else a[1]
                    f_node, t_node = f"{from_type}:{fv}", f"{to_type}:{tv}"
                    nodes.add(f_node)
                    nodes.add(t_node)
                    key = (f_node, t_node, kind)
                    # Edge provenance, deterministic under redelivery. For a
                    # member whose entry time was the wall-clock fallback
                    # (time-less / skew-future alert -- entry time may differ
                    # across redeliveries), pin ts_ms to a stable digest of the
                    # member id instead, so the graph is identical no matter
                    # when it is rebuilt (independent-review WP-2-C #2: the
                    # "identical graph under redelivery" claim must hold for
                    # time-less alerts too). event_id is already deterministic
                    # via _provenance_event_id.
                    if entry.get("time_fallback"):
                        import hashlib  # local: fallback path only
                        ts = int(hashlib.sha256(
                            str(member_id).encode("utf-8", errors="replace")
                        ).hexdigest()[:12], 16)
                    else:
                        ts = entry.get("time", 0)
                    cand = (ts, entry.get("event_id") or member_id)
                    if key not in best or cand < best[key]:
                        best[key] = cand
        edges = [{"from": f, "to": t, "kind": k, "event_id": ev, "ts_ms": ts}
                 for (f, t, k), (ts, ev) in sorted(best.items())]
        tactic_sources = {
            tactic: sorted(mid for mid, e in side.items() if e.get("tactic") == tactic)
            for tactic in incident["tactics"]
        }
        return {
            "version": 1,
            "incident_id": incident["incident_id"],
            "tenant_id": incident["tenant_id"],
            "nodes": sorted(nodes),
            "edges": edges,
            "tactic_sources": tactic_sources,
        }

    @staticmethod
    def _graph_signature(side: dict, foreign=()) -> tuple:
        """Fingerprint of every field `_build_incident_graph_v2` reads off
        `side`'s member entries: ``(mid, time, tactic, event_id,
        time_fallback, cooccur, typed_signal)`` per member, sorted for a
        deterministic tuple regardless of dict iteration order. Two calls
        with the SAME fingerprint are guaranteed to build the SAME v2 graph
        (see `_update_track`'s cache-skip); this is a fingerprint of the
        INPUT, not a hash of the built graph, so it stays O(members) with no
        sha256/edge-derivation work -- the cost the cache exists to avoid."""
        return (tuple(sorted(
            (mid, entry["time"], entry.get("tactic"), entry.get("event_id"),
             entry.get("time_fallback"), tuple(entry.get("cooccur") or ()),
             entry.get("typed_signal"),
             tuple(tuple(k) for k in entry.get("causal_keys") or ()),
             json.dumps(entry.get("lineage"), sort_keys=True, separators=(",", ":")))
            for mid, entry in side.items()
        )), tuple(sorted(foreign)))

    def _build_incident_graph_v2(self, tenant: str, entity_type: str, entity_value: str,
                                 incident: dict, side: dict,
                                 foreign=frozenset()) -> dict:
        """Build the ADR-009 ``incident.graph`` VERSION-2 payload -- the typed
        causal DAG (WP-3-A, 2026-09-02). SUPERSEDES v1 on the bus topic; the
        ``version`` field (integer 2) distinguishes the shape.

        Shape:
          ``nodes`` -- one object per incident entity:
            ``{"entity_id", "entity_type", "entity_value", "label"}`` where
            ``entity_id`` is the WS-9 canonical identity
            (``canonical_entity_id(tenant, entity_type, entity_value)``:
            sha256 of the pipe-joined tenant/entity_type/CANONICAL value,
            collapsing e.g. IPv6 spelling variants to ONE digest),
            ``entity_value`` is the incident's OWN track spelling (what WS-8
            stored, already 448-byte-bounded at store time), and ``label`` is
            the v1-style track ref (``actor:Alice``). An un-normalizable
            value (non-str, or an ip ``valid_ip`` rejects) yields NO node --
            degrade, never fabricate (the WS-9 skip discipline).
          ``edges`` -- one object per co-occurring pair:
            ``{"from", "to", "kind", "event_id", "ts_ms"}`` plus the ADR-011
            optional evidence-interval fields ``first_ts_ms``/``last_ts_ms``
            (min/max sanitized event time over ALL distinct member alerts
            carrying both endpoints, fallback-timed excluded; null iff
            ``timed_evidence_count`` == 0), ``evidence_count``,
            ``timed_evidence_count``; ``ts_ms`` semantics unchanged. ``from``/
            ``to`` are the endpoints' ``entity_id`` strings and ``kind`` is
            EXACTLY one of: the v1 field-pair kinds (used_ip/used_device/
            seen_at_ip) for the same pairs, OR a typed kind (caused_by/
            invoked/authenticated_as/wrote_to/changed) when the evidencing
            alert's OWN fields carry the documented semantic signal captured
            on its member entry at store time (``typed_signal`` ->
            ``_typed_kind``). When several members evidence one pair with
            different kinds, the highest-ranked kind wins (typed before
            field-pair; ``_TYPED_KIND_ORDER`` among typed), then the EARLIEST
            (ts_ms, event_id) provenance -- same earliest-wins dedup as v1.
          ``tactic_sources`` -- identical to v1.
          ``links`` / ``links_truncated`` -- ADR-012 additive key-evidence
            links between member alerts (see ``_causal_link_candidates``):
            ``{from_event_id, to_event_id, basis, order, from_ts_ms,
            to_ts_ms, trust}`` sorted by (basis, from, to), capped at
            ``LINKS_CAP`` with ``links_truncated``. A link is key evidence
            only; ``trust`` says who vouches for the scope, and an
            ``asserted``/``declared`` link is NEVER a causal claim.

        Same guarantees as v1, inherited verbatim: rebuilt from the track's
        LIVE members on every promotion -> deterministic + idempotent under
        redelivery (the same incident promoted twice, even from fresh
        instances, emits byte-identical nodes/edges/provenance); bounded by
        the member set (<=3 pairs per live member; one edge per pair; nodes
        = anchor + distinct co-occurring values); the cached payload is
        stored under the same incident_id in ``_incident_graphs`` and dies
        WITH its incident in the same ``_sweep_dead_tracks`` sweep. **No
        transitive inference**: an edge exists iff ONE member alert carries
        both endpoints in its own fields -- two alerts that merely share an
        entity never yield an edge between their other entities.
        """
        nodes: dict[str, dict] = {}  # entity_id -> node object
        best: dict[tuple, tuple] = {}  # (from_id, to_id) -> (rank, ts_ms, event_id)
        best_kind: dict[tuple, str] = {}  # (from_id, to_id) -> winning kind
        # ADR-011 option C: per pair, distinct member id -> sanitized event time
        # (None when the member's time was the fallback). Keyed by member id so
        # redelivery and one member reaching a pair twice count once.
        evidence: dict[tuple, dict] = {}
        for member_id, entry in side.items():
            refs = [(entity_type, entity_value)]
            for other_type, other_value in entry.get("cooccur") or []:
                # Already bounded at STORE time -- `_update_track` writes
                # `entry["cooccur"]` through `_bounded_entity_value`, so no
                # re-bound here (same discipline as v1).
                refs.append((other_type, other_value))
            signal = entry.get("typed_signal") or (None, None, None)
            for rtype, rvalue in refs:
                eid = canonical_entity_id(tenant, rtype, rvalue)
                if eid is None:
                    continue  # un-normalizable value: skip the node (never fabricate)
                existing = nodes.get(eid)
                # Same canonical id from different raw spellings (e.g. actor
                # "Alice" vs "alice" on one ip-track incident, or IPv6 case/
                # compression variants): ONE node, deterministic raw value
                # (lexicographically smallest) so redelivery is byte-identical.
                if existing is None or rvalue < existing["entity_value"]:
                    nodes[eid] = {"entity_id": eid, "entity_type": rtype,
                                  "entity_value": rvalue, "label": f"{rtype}:{rvalue}"}
            for i in range(len(refs)):
                for j in range(i + 1, len(refs)):
                    spec = _edge_spec(refs[i][0], refs[j][0])
                    if spec is None:
                        continue  # same-type pair: no kind exists (prohibited)
                    kind, from_type, to_type = spec
                    a, b = refs[i], refs[j]
                    fv = a[1] if a[0] == from_type else b[1]
                    tv = b[1] if b[0] == to_type else a[1]
                    f_id = canonical_entity_id(tenant, from_type, fv)
                    t_id = canonical_entity_id(tenant, to_type, tv)
                    if f_id is None or t_id is None:
                        continue  # un-normalizable endpoint: no edge (never fabricate)
                    typed = _typed_kind(from_type, to_type, signal)
                    eff_kind = typed or kind  # typed kind REPLACES the field-pair kind
                    key = (f_id, t_id)
                    if entry.get("time_fallback"):
                        # Same deterministic ts as v1's fallback path: pin
                        # ts_ms to a stable digest of the member id so the
                        # graph is identical no matter when it is rebuilt.
                        ts = int(hashlib.sha256(
                            str(member_id).encode("utf-8", errors="replace")
                        ).hexdigest()[:12], 16)
                    else:
                        ts = entry.get("time", 0)
                    evidence.setdefault(key, {})[member_id] = (
                        None if entry.get("time_fallback") else entry.get("time", 0))
                    cand = (_KIND_RANK.get(eff_kind, 99), ts,
                            entry.get("event_id") or member_id)
                    if key not in best or cand < best[key]:
                        best[key] = cand
                        best_kind[key] = eff_kind
        edges = []
        for (f, t), (_, ts, ev) in sorted(best.items()):
            ev_times = evidence[(f, t)]
            timed = [v for v in ev_times.values() if v is not None]
            # ADR-011: fallback-timed members count in evidence_count only;
            # their sha256-digest/wall-clock stand-in never reaches these fields.
            edges.append({"from": f, "to": t, "kind": best_kind[(f, t)],
                          "event_id": ev, "ts_ms": ts,
                          "first_ts_ms": min(timed) if timed else None,
                          "last_ts_ms": max(timed) if timed else None,
                          "evidence_count": len(ev_times),
                          "timed_evidence_count": len(timed)})
        tactic_sources = {
            tactic: sorted(mid for mid, e in side.items() if e.get("tactic") == tactic)
            for tactic in incident["tactics"]
        }
        cands, suppressed = _causal_link_candidates(side, foreign)
        if suppressed:
            self.links_cross_incident_total += suppressed
        rcands, rsuppressed = _reconstructed_link_candidates(side, foreign)
        if rsuppressed:
            self.links_cross_incident_total += rsuppressed
            self.reconstructed_cross_incident_total += rsuppressed
        cands += rcands
        links = _sort_links(cands)
        return {
            "version": 2,
            "incident_id": incident["incident_id"],
            "tenant_id": incident["tenant_id"],
            **({"incident_day": incident["incident_day"]} if "incident_day" in incident else {}),
            "nodes": [nodes[eid] for eid in sorted(nodes)],
            "edges": edges,
            "tactic_sources": tactic_sources,
            "links": links[:LINKS_CAP],
            "links_truncated": len(links) > LINKS_CAP,
        }

    def _unregister_causal_keys(self, incident_id: str) -> None:
        for old in self._incident_key_refs.pop(incident_id, ()):
            holders = self._key_holders.get(old)
            if holders is not None:
                holders.pop(incident_id, None)
                if not holders:
                    del self._key_holders[old]

    def _register_causal_keys(self, tenant: str, incident_id: str, side: dict) -> frozenset:
        """Record which of this incident's members hold which linkable keys and
        return the ``(ns, h)`` pairs ALSO held by a member of a DIFFERENT
        incident that is not a member of this one (cross-incident hits: no
        link, counted). Per-instance and order-dependent by nature: an
        incident built before its peer registered keeps its links until its
        next update."""
        self._unregister_causal_keys(incident_id)
        mine: dict = {}
        for mid, entry in side.items():
            for ns, _role, h, _trust in _entry_keys(entry):
                if ns in _KEY_BASIS:
                    mine.setdefault((tenant, ns, h), set()).add(mid)
            lin = _entry_lineage(entry)
            if lin is not None:  # S13: a member's own reconstructed identity (only `self`, never an ancestor hash)
                mine.setdefault((tenant, "rproc", lin[0]), set()).add(mid)
        if not mine:
            return frozenset()
        foreign = set()
        for k, mids in mine.items():
            holders = self._key_holders.setdefault(k, {})
            # One foreign holder settles it. The holders passed over before it hold only
            # alerts of ours, so there are at most two (the other tracks) per alert.
            for other_id, other_mids in holders.items():
                if other_id != incident_id and not other_mids <= mids:
                    foreign.add((k[1], k[2]))
                    break
            holders[incident_id] = frozenset(mids)
        self._incident_key_refs[incident_id] = set(mine)
        # S13: an ANCESTOR hash of one of our members that another incident holds as a member's own identity is a
        # cross-incident hit (never registered as held: only `self` is). _reconstructed_link_candidates then emits
        # nothing past it and counts it.
        members = frozenset(side)
        for entry in side.values():
            lin = _entry_lineage(entry)
            for item in (lin[1] if lin is not None else ()):
                h = item[0] if isinstance(item, (list, tuple)) and item else None
                for other_id, other_mids in (self._key_holders.get((tenant, "rproc", h)) or {}).items():
                    if other_id != incident_id and not other_mids <= members:
                        foreign.add(("rproc", h))
                        break
        return frozenset(foreign)

    def _sweep_dead_tracks(self, now_ms: int) -> None:
        """Drop `_sides`/`_side_meta`/`_last_incident`/`_last_touch` entries
        for tracks not touched within the last `horizon_s` (2026-08-19
        review finding, closed).

        `_update_track`'s own per-hit prune (below) only touches the ONE key
        being hit right now -- a track that simply stops receiving alerts is
        never revisited, so its `_sides[key]` entry (and any `_last_incident`
        entries pointing at it) would otherwise live forever, exactly the
        unbounded per-key-dict growth `shared/window.py`'s own `_sweep()`
        exists to prevent for the window counter itself. This is the same
        fix at the correlator's OWN side-table layer, on the same "a full
        scan every N calls is cheap enough, an unbounded dict is not"
        tradeoff `shared/window.py:_SWEEP_EVERY` already accepts -- and the
        SAME staleness basis (processing-time `now_ms`, via `_last_touch`,
        not the window_counter's own independently-timed internal sweep).

        A key only gets dropped once it hasn't been touched for a full
        horizon -- not merely "not touched this instant" -- so a still-live
        track (and the incident_id `test_replay_idempotency` depends on
        staying stable across redeliveries) is never touched.
        """
        stale_before = now_ms - self.horizon_ms
        dead_keys = [k for k, ts in self._last_touch.items() if ts < stale_before]
        if not dead_keys:
            return
        for k in dead_keys:
            self.state.forget_track(k)   # no-op on Redis: EXPIRE reclaims shared tracks
            self._last_touch.pop(k, None)
        dead_keys_set = set(dead_keys)
        for incident_id, incident in list(self._last_incident.items()):
            track_key = self._track_key(
                incident["tenant_id"], incident["entity_type"], incident["entity_value"])
            if track_key in dead_keys_set:
                del self._last_incident[incident_id]
                self._built_from.pop(incident_id, None)
                # WP-2-C: the incident.graph payload dies WITH its incident
                # (same key set, written together in the same promotion
                # branch, pruned together here) -- never an orphaned entry.
                self._incident_graphs.pop(incident_id, None)
                self._graph_sigs.pop(incident_id, None)
                self._unregister_causal_keys(incident_id)
                self.state.forget_incident(incident_id)

    def _bind_id(self, key: str, tenant: str, entity_type: str, entity_value: str, meta: dict, now_ms: int) -> str:
        """The track's incident id. Bound to the track (first caller wins, shared across replicas): a late
        alert that lowers first_seen across a horizon boundary must not mint a second id for the same chain."""
        return self.state.bind_incident_id(key, self._incident_id(
            tenant, entity_type, entity_value, meta["first_seen"], meta["recorded_since"], now_ms))

    def _members_recorded(self, incident_id: str, recorded_since: "int | None") -> bool:
        """Is it certain that every member that left this incident has a record?

        Not for a track without the mark (an older ws8 began it), and not when an earlier, expired
        track may have had the same incident id (an older ws8 beside this one bound it): its members
        went without a record."""
        if recorded_since is None or self.on_leave is None:
            return False
        number = int(incident_id.rsplit(":", 1)[1])
        return number == recorded_since or self._bucket_is_free(number, recorded_since)

    def _member_record(self, tenant: str, incident_id: str, entry: dict, now_ms: int) -> dict:
        """The `incident.members` payload (contracts/bus-topics.md) for one member that leaves."""
        day = self._incident_day(incident_id, now_ms)
        if day is None:         # the alert's own day is as stable
            day = entry["time"] // _DAY_MS * _DAY_MS
        return {"v": 1, "incident_id": incident_id, "tenant_id": tenant, "alert_id": entry["alert_id"],
                "alert_time": entry["time"], "incident_day": day}

    def _incident_day(self, incident_id: str, now_ms: int) -> "int | None":
        """00:00 UTC of the day the number in the incident id stands for (_incident_id), in epoch milliseconds.

        It depends on the id only, so every message about one incident names the same daily index, whatever
        happens to first_seen and whichever replicas of ws8 and ws3 handle them. None for an id minted under
        another horizon setting, whose number gives a day that never was."""
        number = int(incident_id.rsplit(":", 1)[1])
        day = number if number >= _CREATED_FROM else number * self.horizon_ms
        return day // _DAY_MS * _DAY_MS if now_ms - 400 * _DAY_MS < day <= now_ms + _DAY_MS else None

    def _update_track(self, tenant: str, entity_type: str, entity_value: str,
                       alert: dict, now_ms: int) -> dict | None:
        """Record ``alert`` on one entity track; return a fresh incident
        dict if the track is (still, or newly) promoted, else None."""
        self._update_calls += 1
        if self._update_calls % _SIDES_SWEEP_EVERY == 0:
            self._sweep_dead_tracks(now_ms)
        # entity_value is attacker-controlled and embedded in the incident
        # doc id; bound it BEFORE any keying so the bounded form is the
        # single source of truth everywhere (track key, incident id, the
        # sweep's `_last_incident` reconstruction). The full value stays
        # visible on the incident as `entity_value_full` when truncated.
        bounded_value = self._bounded_entity_value(entity_value)
        entity_value_full = entity_value if bounded_value != entity_value else None
        entity_value = bounded_value
        key = self._track_key(tenant, entity_type, entity_value)
        self._last_touch[key] = now_ms
        # `_member_id()`, NOT `_to_str(alert.get("alert_id"))`: a missing
        # alert_id used to stringify to the literal 'None', collapsing every
        # id-less alert onto ONE shared member (see `_member_id`'s own
        # docstring for the synthetic-id fallback).
        member = self._member_id(alert)
        self.window_counter.hit(key, now_ms, self.horizon_ms, member=member)
        # Attacker-controlled alert `time` must not drive the track's anchors
        # (first_seen -> incident_id bucket, member-cap eviction ordering): apply
        # the same _valid_window_time guard WS-4 uses; a rejected value falls back
        # to now_ms (honest processing time).
        valid_time = _valid_window_time(alert.get("time"), now_ms)
        entry = {
            "alert_id": member,
            "tactic": (alert.get("mitre") or {}).get("tactic"),
            "score": alert.get("score") or 0,
            # `valid_time or now_ms`: a rejected/falsy time (None, 0, NaN,
            # non-numeric, skew-future) falls back to the honest processing
            # time -- preserving the original `alert.get("time") or now_ms`
            # fallback WHILE adding the _valid_window_time guard, and keeping
            # a data-anchored first_seen only for genuine nonzero past times.
            "time": valid_time or now_ms,
            # Additive provenance flag (independent-review WP-2-C #2): records
            # that this entry's time was the wall-clock FALLBACK, not the
            # alert's own time -- so the incident graph can derive a stable
            # edge ts for time-less alerts instead of re-observing a different
            # wall clock on every redelivery. No consumer reads it; it exists
            # only for the graph's deterministic-provenance path. NOTE: the
            # falsy check `not valid_time` (not `valid_time is None`) covers
            # the `time: 0` case too -- a zero timestamp is not a usable anchor
            # (entry["time"] falls back to now_ms), so it must get the stable
            # digest, not a wall-clock edge ts (adversarial-reverify finding).
            "time_fallback": not valid_time,
        }
        # The entry is built COMPLETE before it is stored (it is serialised to the
        # shared store on Redis; nothing may mutate it afterwards).
        entry["event_id"] = _provenance_event_id(alert, member)
        entry["cooccur"] = [
            (t, self._bounded_entity_value(v))
            for t, v in self._cooccurring_entities(alert, entity_type)
        ]
        # WP-3-A (2026-09-02): the typed-kind derivation signal, captured at
        # STORE time from the alert's OWN fields (a pure, redelivery-stable
        # function of the alert dict -- see `_typed_kind_signal`/`_typed_kind`).
        # Additive entry field; BOUNDED by construction (three scalars; the
        # `unmapped` component is pre-reduced to one documented scalar), so
        # the member-cap/window-eviction discipline is untouched.
        entry["typed_signal"] = _typed_kind_signal(alert)
        # ADR-012: the alert's causal evidence keys (<= 6 x [ns, role, h,
        # trust], validated), captured at store time like typed_signal.
        entry["causal_keys"] = _causal_keys_signal(alert)
        # ADR-012 S13: the alert's reconstructed process chain (validated, <= 8 ancestors), captured at store time.
        entry["lineage"] = _lineage_signal(alert)
        # Record (idempotent, atomic per alert), THEN snapshot the side table, THEN
        # ask the window. That order matters with several replicas: a peer hits the
        # window before it records, so an entry visible in our snapshot is in the
        # (later) window answer unless it aged out or a peer evicted it, and a
        # peer's fresh entry is never pruned as stale.
        self.state.record(key, member, entry, now_ms)
        return self._evaluate(key, tenant, entity_type, entity_value, entity_value_full, now_ms)

    def _evaluate(self, key: str, tenant: str, entity_type: str, entity_value: str,
                  entity_value_full: "str | None", now_ms: int) -> dict | None:
        """The incident of a track as it is stored now, or None: takes a snapshot, lets members
        leave (horizon, cap) and builds incident and graph from what is left."""
        side, meta = self.state.snapshot(key)
        # Ask only about the members in the snapshot (at most the cap plus what is in
        # flight), never for the whole window: the cost must not depend on its length.
        stale = self.window_counter.absent_members(key, side)
        incident_id: "str | None" = None

        def record_leaving(ids) -> None:
            """Hand over the record of every member that is about to leave. Always before it
            leaves: an interruption then repeats a record (same id, stored once), and never
            loses one. The incident need not exist yet; the id it will get is bound now."""
            nonlocal incident_id
            if incident_id is None:
                incident_id = self._bind_id(key, tenant, entity_type, entity_value, meta, now_ms)
            if self.on_leave is not None:
                for m in ids:
                    self.on_leave(self._member_record(tenant, incident_id, side[m], now_ms))
            self.left_count += len(ids)

        if stale:
            # Past the horizon, or evicted by a peer (which recorded it, too).
            record_leaving(stale)
            if not (meta["left"] or meta["truncated"]):
                self.state.mark_left(key)
            meta["left"] = True
            self.state.prune(key, stale)
            for m in stale:
                del side[m]
            # A peer may have evicted for the cap after our snapshot. It sets the flag
            # before it takes the members out, so reading the flag again sees it.
            meta["truncated"] = meta["truncated"] or self.state.is_truncated(key)

        # `meta` is the stable per-track aggregate that survives member_cap
        # eviction: first_seen is the min member time EVER seen on this live track,
        # tactics the set EVER seen (so a sustained attack past the cap can neither
        # freeze the incident nor shift its id). On Redis it is shared by replicas.

        # member_cap bounds the side table ITSELF, not just the emitted payload.
        # Evict the OLDEST members (by time) when the cap binds; the tracked
        # evidence survives in `meta`, so capping never erases a track's tactics.
        # An evicted member leaves the window too, so the list behind a track is as
        # short as the track. The member id breaks ties in time: the members are then
        # the newest `cap` of everything seen, whatever the order of arrival, so a
        # redelivered old alert is evicted again and two replicas evict the same ones.
        if len(side) > self.member_cap:
            excess = len(side) - self.member_cap
            evicted = sorted(side, key=lambda m: (side[m]["time"], m))[:excess]
            record_leaving(evicted)
            if not meta["truncated"]:
                self.state.mark_truncated(key)   # before the members go, see above
                meta["truncated"] = True
            # Window first: an interruption between the two leaves an entry that the
            # next alert prunes as stale, not an id in the window that nobody owns.
            self.window_counter.drop_members(key, evicted)
            self.state.prune(key, evicted)
            for evict_id in evicted:
                del side[evict_id]
            self.truncated_count += 1

        live = list(side.values())
        if not live:
            return None  # in-window set empty (e.g. cap just dropped the only member)

        tactics = sorted(meta["tactics"])
        if len(tactics) < 2:
            return None  # single-tactic (or untagged-only) track: not yet an incident

        # Bucketed on first_seen (a property of the DATA), never on now_ms
        # (wall-clock processing time) -- the exact anti-pattern WS-4's own
        # Rule.alert_key() docstring calls out and avoids: "a stateful 'open
        # incident' anchor would key the id on processing order... the exact
        # undeduplicatable-duplicate failure this key exists to prevent."
        # Keying on now_ms was a real bug (caught by adversarial review,
        # 2026-08-19): a redelivery or a late-arriving alert for the SAME
        # growing track, processed at a different wall-clock moment than the
        # first promotion, would land in a different horizon bucket and mint
        # a SECOND incident_id for one conceptual incident -- silently
        # forking it into two documents, defeating the whole point of a
        # deterministic id. first_seen here is the `_side_meta` minimum
        # (stable even under member_cap truncation -- gap-hunt finding),
        # so the id stays anchored to the track's earliest evidence for as
        # long as the track itself stays live.
        first_seen = meta["first_seen"]
        if incident_id is None:
            incident_id = self._bind_id(key, tenant, entity_type, entity_value, meta, now_ms)
        incident = {
            "incident_id": incident_id,
            "tenant_id": tenant,
            "entity_type": entity_type,
            "entity_value": entity_value,
            "first_seen": first_seen,
            "last_seen": max(m["time"] for m in live),
            "tactics": tactics,
            "member_alert_ids": sorted(m["alert_id"] for m in live),
            "member_count": len(live),
            "severity": min(sum(m["score"] for m in live), 1000),
            "truncated": meta["truncated"],
            # Members left the list, for the cap or with the horizon. `members_recorded`: it is certain
            # that each of them has an `incident.members` record.
            "members_left": meta["left"] or meta["truncated"],
            "members_recorded": self._members_recorded(incident_id, meta["recorded_since"]),
        }
        if entity_value_full is not None:
            incident["entity_value_full"] = entity_value_full
        day = self._incident_day(incident_id, now_ms)
        if day is not None:
            incident["incident_day"] = day      # the daily index WS-3 stores it in; the graph carries it too
        is_new = self.state.claim_incident(incident_id)
        self._last_incident[incident_id] = incident
        self._built_from[incident_id] = ((key, tenant, entity_type, entity_value, entity_value_full),
                                         meta.get("rev", 0))
        # WP-2-C (ADR-009): emit the incident.graph payload alongside EVERY
        # promotion/update -- purely ADDITIVE; the incident dict above keeps
        # its exact shape, the tactic-accumulation path is untouched (the
        # contract tests exercise that path unchanged). WP-3-A (2026-09-02):
        # the emitted payload is now VERSION 2 -- the typed causal DAG --
        # which SUPERSEDES v1 on the topic (v1's `_build_incident_graph`
        # stays in the file byte-for-byte for byte-compat consumers; the
        # incidents payload itself is byte-for-byte unchanged). Rebuilt from
        # the track's LIVE members each call, so it is deterministic and
        # idempotent under redelivery (same members -> identical payload
        # under the same incident_id) and bounded by the member set
        # (<=3 edges per live member; one cache entry per incident_id,
        # pruned by _sweep_dead_tracks with _last_incident).
        # Fingerprint the live member set's graph-relevant fields -- NOT a
        # sha256/edge-derivation pass, just a tuple built from what's already
        # in `side`. A redelivery (or any alert that touched a DIFFERENT
        # track this call) re-derives the SAME fingerprint for THIS track's
        # unchanged members, so the expensive rebuild below only runs when
        # the member set genuinely changed (a new member, an eviction, or a
        # stale member dropping out). Factored into its own method (not
        # inlined) so a test can call it directly on two hand-built `side`
        # states to prove it actually distinguishes them (mutation-soundness:
        # a fingerprint that omitted a field `_build_incident_graph_v2` reads
        # could produce a FALSE cache hit and silently serve a stale graph).
        foreign = self._register_causal_keys(tenant, incident_id, side)
        graph_sig = self._graph_signature(side, foreign)
        if graph_sig != self._graph_sigs.get(incident_id):
            self._incident_graphs[incident_id] = self._build_incident_graph_v2(
                tenant, entity_type, entity_value, incident, side, foreign)
            self._graph_sigs[incident_id] = graph_sig
        if is_new:
            self.promotions_count += 1
        return incident

    def reload_allowlist_if_changed(self) -> bool:
        """R3-59 (2026-08-26): hot-reload the allowlist when the file on disk
        changes.

        WS-8 never called ``allowlist.invalidate_dir``, so once a
        shared_infrastructure.yml was loaded (cached in shared/allowlist's
        module cache) a subsequent operator edit stayed invisible for the
        process lifetime -- and, worse, an allowlist that failed to load was
        cached ``ok=False`` forever, so a broken file that was later fixed
        kept NOT suppressing (opening ip:/device: tracks) until restart.
        This is called on every ingest (cheap stat against the remembered
        mtime); when the file changed, invalidate_dir() drops the stale cache
        entry and load_allowlist() re-reads the new one.

        Returns True if a reload actually happened. A no-op when the
        correlator was constructed with a caller-injected ``allowlist`` (no
        on-disk source to watch)."""
        if self._allowlists_dir is None or self._allowlist_path is None:
            return False
        mtime = _file_mtime_ns(self._allowlist_path)
        if mtime is None or mtime == self._allowlist_mtime:
            return False
        invalidate_dir(self._allowlists_dir)  # the R3-59 hook that was never called
        self._allowlist_mtime = mtime
        self._allowlist = load_allowlist(self._allowlists_dir, _ALLOWLIST_NAME)
        _log.info("allowlist re-loaded after on-disk change",
                  path=str(self._allowlist_path))
        return True

    def ingest_alert(self, alert: dict) -> list[dict]:
        """Feed one alert through its entity tracks. Returns 0-3 fresh/
        updated incident dicts (actor-track, ip-track, and device-track
        incidents) -- empty if no track is promoted, or if the alert has no
        trackable entity at all (recorded as a skip reason in metrics(), so
        WS-5's enrichment alerts are an observable no-op, never a silent
        one)."""
        tenant = _validated_tenant(alert.get("tenant_id"))
        alert = _fold_actor_alias(tenant, alert)
        now_ms = self._now_ms()
        incidents: list[dict] = []

        # R3-59 run-loop reload: an on-disk allowlist edit (or a repaired
        # previously-broken file) must take effect without a restart. Cheap
        # stat; no-op unless the file changed.
        self.reload_allowlist_if_changed()

        # Degrade, don't crash on a malformed actor block: `.get("user") or
        # {}` alone still returns a plain-string user, and a string has no
        # `.get` -- so a non-dict user must be flattened to "no actor name"
        # explicitly, or the whole ingest would raise AttributeError
        # (gap-hunt finding; the alert's OTHER legs must keep working).
        actor = alert.get("actor") or {}
        user = actor.get("user") or {}
        if not isinstance(user, dict):
            user = {}
        actor_name = user.get("name")
        src_endpoint = alert.get("src_endpoint") or {}
        src_ip = src_endpoint.get("ip")
        device_id = src_endpoint.get("mac") or src_endpoint.get("hostname")

        opened = False
        if actor_name:
            opened = True
            inc = self._update_track(tenant, "actor", str(actor_name), alert, now_ms)
            if inc is not None:
                incidents.append(inc)

        ip_suppressed = False
        if src_ip:
            # Canonical spelling for BOTH the allowlist check and the track
            # key (IPv6 identity gap, 2026-08-29 review): one address spelled
            # in case/compression variants must be ONE identity -- a spelling
            # split would both evade multi-tactic promotion and duplicate
            # allowlist lookups.
            ip_value = _canonical_ip(src_ip)
            if self._allowlist.matches(ip_value):
                ip_suppressed = True  # shared infra: no ip: track, by design
            else:
                opened = True
                inc = self._update_track(tenant, "ip", ip_value, alert, now_ms)
                if inc is not None:
                    incidents.append(inc)

        device_suppressed = False
        if device_id:
            # Pivot-correlation (2026-08-19): mac/hostname is a directly
            # parser-populated OCSF field, not an inferred link -- prefer mac
            # (stable across a DHCP-driven IP change on the same interface),
            # fall back to hostname when mac is absent. Since 2026-08-26 the
            # shared-infrastructure allowlist suppresses the device: track
            # too (gap-hunt finding): a hostname is as spoofable and
            # unauthenticated as the src ip the ip: leg already allowlists,
            # so shared infra must never open a device: track either.
            # Fails closed: an unloadable allowlist matches nothing.
            if self._allowlist.matches(str(device_id)):
                device_suppressed = True
            else:
                opened = True
                inc = self._update_track(tenant, "device", str(device_id), alert, now_ms)
                if inc is not None:
                    incidents.append(inc)

        if not opened:
            # Degrade, don't crash: an alert that opened no track is a
            # correlation no-op -- record WHY so the silence is observable
            # instead of silently vanishing (WS-5's enrichment alerts carry
            # no actor/src_endpoint at all, so EVERY one of them used to be
            # an invisible no-op; gap-hunt finding).
            if device_suppressed:
                reason = "allowlisted_device"
            elif ip_suppressed:
                reason = "allowlisted_ip"
            else:
                reason = "no_trackable_entity"
            self._skip_reasons[reason] = self._skip_reasons.get(reason, 0) + 1

        return incidents

    def superseded(self, incident_id: str) -> bool:
        """Did another replica record an alert on the track since this replica built the incident?

        The last message about an incident is the one that stays (WS-3), so it must carry the newest
        state. The sender (main.make_handler) sends the incident of its alert in any case, then asks.
        If yes, the other message may be on the bus already, before this one, so it builds the
        incident again. If the track changed once more until then, it stops: that alert came after
        this message, and its replica sends after it. Otherwise it sends again and asks again.
        Whoever sends last has therefore seen no newer change."""
        args, rev = self._built_from[incident_id]
        return self.state.revision(args[0]) > rev

    def rebuild(self, incident_id: str) -> dict | None:
        """The incident built again from the state of its track now."""
        return self._evaluate(*self._built_from[incident_id][0], self._now_ms())

    def incident_graph(self, incident_id: str) -> dict | None:
        """The ADR-009 ``incident.graph`` payload last emitted for
        ``incident_id`` (stored alongside every incident promotion/update,
        same promotion path as the incident itself), or None when that
        incident is not live (never promoted, or already swept with its
        dead track).

        WP-3-A (2026-09-02): the returned/cached payload is VERSION 2 --
        the typed causal DAG (nodes carry canonical ``entity_id`` objects,
        edges carry typed kinds; see ``_build_incident_graph_v2``). The
        v1 builder ``_build_incident_graph`` remains callable (byte-for-byte)
        for the byte-compat test, but the bus topic is produced from HERE,
        so the emitted payload is v2.

        This is the produce source for the ``incident.graph`` bus topic
        (partition key ``incident_id``, same as ``incidents``): a bus
        wiring (main.py) pairs each incident it publishes with this payload.
        The ``incidents`` emission itself is completely unchanged -- the
        graph is purely additive. Returns a deep copy so callers can never
        mutate the correlator's cached payload."""
        graph = self._incident_graphs.get(incident_id)
        return copy.deepcopy(graph) if graph is not None else None

    def metrics(self) -> dict:
        # ws8_active_tracks: was cumulative ever-seen (2026-08-19 review
        # finding) since nothing ever removed a dead key from `_sides`. Now
        # tracks genuinely-active tracks, lagging real time by at most
        # `_SIDES_SWEEP_EVERY` calls (`_sweep_dead_tracks`'s own cadence) --
        # same staleness bound `shared/window.py`'s own key count already
        # accepts for the identical reason.
        #
        # ws8_skipped_alerts_by_reason stays as the nested dict -- that is the
        # /metrics JSON contract (test_ws5_shaped_alert_is_skipped_with_reason
        # reads it). render_prometheus (shared/runner.py) only emits NUMERIC
        # leaves as gauges, so the nested dict was invisible to /metrics/prom:
        # add a sibling FLAT `ws8_skipped_reason_<reason>` numeric key per
        # reason (2026-08-27 finding) -- sibling series, never repurposing the
        # honest nested field.
        out = {
            "ws8_active_tracks": (len(self._last_touch) if self.state.shared
                              else len(self._sides)),
            "ws8_promotions_total": self.promotions_count,
            "ws8_truncated_total": self.truncated_count,
            "ws8_members_left_total": self.left_count,
            "ws8_skipped_alerts_by_reason": dict(self._skip_reasons),
            "ws8_skipped_total": sum(self._skip_reasons.values()),
            "ws8_links_cross_incident_suppressed_total": self.links_cross_incident_total,
            "ws8_reconstructed_links_cross_incident_suppressed_total": self.reconstructed_cross_incident_total,
        }
        for reason, count in self._skip_reasons.items():
            out[f"ws8_skipped_reason_{reason}"] = count
        return out
