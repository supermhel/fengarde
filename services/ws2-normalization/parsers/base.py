"""Base parser contract for WS-2 Normalization.

Each source type gets ONE parser, isolated in its own module and registered in
``parsers/__init__.py``. A parser turns a raw bus payload
(``{source_type, raw, meta}`` from ``raw.events``, Contract B) into a single OCSF
event that validates against Contract A.

Invariants every parser MUST honour:

* ``type_uid`` is **derived**, never hand-set — use
  :func:`shared.ocsf.make_type_uid`.
* The ``siem.*`` block (``sector``, ``source_type``, ``ingest_id``, ``trace_id``,
  ``tenant``) is always set -- the last two via ``base_event(meta=...)``
  (Envelope v1, ``contracts/bus-topics.md``).
* ``category_uid`` is ``class_uid // 1000`` (floored), per Contract A.
* The output validates: ``shared.ocsf.validate(event) == []``.

Adding a new source = adding one ``Parser`` subclass module and registering it.
No existing parser is touched.
"""
from __future__ import annotations

import math
import uuid
from typing import Optional

from shared.ocsf import OCSF_VERSION, make_type_uid, valid_ip
from shared.envelope import SCHEMA_VERSION, default_tenant, new_trace_id

# Octet-bounded IPv4 (0-255 per octet). A loose ``\d{1,3}`` accepts 999.999.999.999,
# which parses fine but then FAILS Contract A's endpoint pattern -> the whole event
# is dead-lettered. Attacker-controllable via a "from <ip>" field in a log line, so
# an out-of-range address must simply not be captured (fall back to meta.ip / none).
# ``[0-9]``, not ``\d``: Python's ``\d`` also matches other Unicode digits, which Contract A's pattern rejects.
IPV4 = r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"


# OCSF severity_id values (Contract A).
SEV_UNKNOWN = 0
SEV_INFO = 1
SEV_LOW = 2
SEV_MEDIUM = 3
SEV_HIGH = 4
SEV_CRITICAL = 5
SEV_FATAL = 6


# Cross-source severity rubric (P2.2): each parser's product-specific verb table
# maps its own verbs to one of these CATEGORIES, not to a hand-picked severity --
# otherwise the same real-world action (deleting a resource) lands at CRITICAL
# for one source and MEDIUM for another, which skews scoring.yaml's weighted
# sum and the severity-floor rule differently per source for no security reason.
SEV_BY_CATEGORY = {
    "read": SEV_INFO,        # view/list/query, no state change
    "write": SEV_INFO,        # routine create of ordinary data
    "modify": SEV_MEDIUM,     # update/reconfigure existing state
    "destroy": SEV_CRITICAL,  # delete/drop/remove -- irreversible loss
    "privilege": SEV_CRITICAL,  # grant/revoke/alter-permissions/create-principal
}

# siem.sector enum (Contract A ocsf-event.schema.json). An override outside this
# set would otherwise reach the schema's enum check unvalidated and fail the
# WHOLE event (dead-letter) instead of falling back to the parser's own sector.
#: Longest ``activity_name``. It comes from the source's text and is indexed as one term; OpenSearch refuses a document
#: with a term over 32,766 bytes.
_MAX_ACTIVITY_NAME = 64

_VALID_SECTORS = frozenset({"bank", "datacenter", "common"})


# Outcome-token vocabularies for status_from_outcome(). Kept broad on purpose:
# a security-relevant event (a failed login) recorded as "Success" suppresses the
# very rules that watch for it, so an explicit failure signal must win.
_SUCCESS_TOKENS = frozenset({
    "success", "succeeded", "succeed", "ok", "true", "allow", "allowed",
    "pass", "passed", "complete", "completed", "granted", "200", "201", "204",
})
_FAILURE_TOKENS = frozenset({
    "failure", "failed", "fail", "error", "denied", "deny", "false", "invalid",
    "unauthorized", "forbidden", "reject", "rejected", "401", "403", "500",
    # M1 (2026-07-30 audit): a blocked/dropped auth attempt must count as a
    # failure too -- cef.py's own local _DENY_TOKENS (network branch) already
    # includes these; the shared vocabulary (auth branch) was missing them,
    # so act=blocked on an identity-bearing CEF line fell through to the
    # "Success" default, silently suppressing brute-force detection.
    "blocked", "block", "drop", "dropped",
})


def _ingest_id_str(value) -> str:
    """The siem.ingest_id for a source-supplied id: a non-empty string is kept, a numeric id (k8s auditID 123) becomes
    its decimal string (a valid id, not a schema type error), and anything else (None, bool, container, empty, or an int
    past Python's 4300-digit str() limit) gets a fresh uuid. Numeric 1 and the string "1" therefore share one id, as two
    equal string ids always did."""
    if isinstance(value, str) and value:
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return str(value)
        except ValueError:  # int with more than 4300 digits
            pass
    return str(uuid.uuid4())


def status_from_outcome(rec: dict,
                        keys=("status", "result", "outcome", "success"),
                        default: str = "Success") -> str:
    """Derive an OCSF ``status`` ("Success"/"Failure") from a record's real outcome
    field instead of hardcoding it. Robust to the shapes real logs use: bool,
    HTTP-ish numbers, and success/failure word tokens (incl. the string ``"false"``
    and ``"succeeded"`` that naive truthiness / exact-match checks get wrong).
    Returns ``default`` when no recognized outcome field is present -- so absence
    never fabricates a failure, but an explicit failure signal is always honored."""
    val = None
    if isinstance(rec, dict):
        for k in keys:
            if rec.get(k) is not None:
                val = rec.get(k)
                break
    if val is None:
        return default
    if isinstance(val, bool):
        return "Success" if val else "Failure"
    if isinstance(val, (int, float)):
        if isinstance(val, float) and not math.isfinite(val):  # JSON Infinity/NaN: never raise
            return default
        n = int(val)
        if 200 <= n < 400:
            return "Success"
        if 400 <= n < 600:
            return "Failure"
        return "Success" if n else "Failure"
    s = str(val).strip().lower()
    if s in _SUCCESS_TOKENS:
        return "Success"
    if s in _FAILURE_TOKENS:
        return "Failure"
    return default


def device_object(host: str) -> dict:
    """OCSF ``device`` for a device-state event: the reporting device by address or name, type unknown (0)."""
    ip = valid_ip(host)
    return {"type_id": 0, "ip": ip} if ip else {"type_id": 0, "hostname": host}


class Parser:
    """Abstract per-source parser.

    Subclasses set ``SOURCE_TYPE``, ``SECTOR`` and ``ORIGINAL_FORMAT`` and
    implement :meth:`parse`.
    """

    #: Source type string this parser handles (matches ``raw["source_type"]``).
    SOURCE_TYPE: str = ""
    #: Routing sector for the ``siem.*`` block: bank | datacenter | common.
    SECTOR: str = "common"
    #: metadata.original_format enum value for this source.
    ORIGINAL_FORMAT: str = "json"
    #: metadata.product describing the source product.
    PRODUCT: dict = {"name": "unknown"}
    #: True when ``parse`` reads ``raw["raw"]`` as ONE text line (a syslog string), never a JSON record. These types
    #: may be declared per ws1 syslog port (``SYSLOG_EXTRA_LISTENERS``) and get the declared-type fallback in
    #: ``parsers.resolve_declined`` (a line the declared parser declines is handled as an unidentified syslog line).
    TEXT_LINE: bool = False

    def parse(self, raw: dict) -> Optional[dict]:
        """Parse one raw bus payload into a single OCSF event.

        :param raw: ``{"source_type": str, "raw": <str|dict>, "meta": dict}``.
        :returns: an OCSF event (Contract A) or ``None`` if the line is not
            relevant / unparseable (caller drops ``None``).
        """
        raise NotImplementedError

    # ---- helpers shared by every parser -------------------------------

    def base_event(
        self,
        class_uid: int,
        activity_id: int,
        severity_id: int,
        time_ms: int,
        ingest_id: Optional[str] = None,
        logged_time: Optional[int] = None,
        status: Optional[str] = None,
        message: Optional[str] = None,
        meta: Optional[dict] = None,
        sector: Optional[str] = None,
        activity_name: Optional[str] = None,
    ) -> dict:
        """Build the common OCSF scaffold with a derived ``type_uid``.

        Parsers fill in ``src_endpoint`` / ``dst_endpoint`` / ``actor`` on the
        returned dict.

        ``meta`` is the raw.events ``meta`` dict (Envelope v1): when it carries
        ``trace_id``/``tenant_id`` (stamped by WS-1 via
        ``shared.envelope.stamp_meta``), those propagate onto the event so the
        same trace_id/tenant follows one source event collector -> alert.
        Absent (older producers, direct-construction test fixtures) falls back
        to a fresh trace_id and the deployment's default tenant -- never blocks
        normalization on a missing envelope field.

        ``activity_name`` is the source's own word for what happened. OCSF wants it with activity 99 (Other); it is
        cut to ``_MAX_ACTIVITY_NAME`` characters.
        """
        category_uid = class_uid // 1000  # floored, per Contract A
        meta = meta or {}
        event = {
            "metadata": {
                "version": OCSF_VERSION,
                "schema_version": SCHEMA_VERSION,
                "product": dict(self.PRODUCT),
                "original_format": self.ORIGINAL_FORMAT,
            },
            "class_uid": class_uid,
            "category_uid": category_uid,
            "activity_id": activity_id,
            "type_uid": make_type_uid(class_uid, activity_id),  # derived, never hand-set
            "severity_id": severity_id,
            "time": time_ms,
            "siem": {
                "sector": sector or self.SECTOR,
                "source_type": self.SOURCE_TYPE,
                "ingest_id": _ingest_id_str(ingest_id),
                "trace_id": meta.get("trace_id") or new_trace_id(),
                "tenant": meta.get("tenant_id") or default_tenant(),
            },
        }
        if logged_time is not None:
            event["metadata"]["logged_time"] = logged_time
        if status is not None:
            event["status"] = status
        if message is not None:
            event["message"] = message
        if activity_name:
            event["activity_name"] = activity_name[:_MAX_ACTIVITY_NAME]
        return event

    @staticmethod
    def stamp_key_scope(event: dict, host: Optional[str], sensor: str) -> bool:
        """ADR-012: record the uniqueness scope for the causal keys a parser set
        (``siem.key_scope = {host, sensor}``; ``boot`` stays absent, no boot-epoch
        source exists). Fail closed: without a host a Windows-side key would match
        across machines, so the caller must then drop its keys (returns False)."""
        if not host:
            return False
        event["siem"]["key_scope"] = {"host": host, "sensor": sensor}
        return True

    def resolve_sector(self, meta: dict) -> str:
        """``meta.sector`` overrides this parser's default SECTOR, but only when
        it's a recognized value -- an unvalidated override reaching Contract A's
        enum-checked ``siem.sector`` field would fail the whole event (dead-letter)
        instead of degrading to the parser's own sector."""
        val = meta.get("sector") if isinstance(meta, dict) else None
        if isinstance(val, str) and val in _VALID_SECTORS:
            return val
        return self.SECTOR

    @staticmethod
    def partition_key(event: dict) -> str:
        """Bus partition key for ``normalized.events`` = ``src_endpoint.ip``."""
        return (event.get("src_endpoint") or {}).get("ip", "0.0.0.0")
