"""Generic DB-audit parser: database audit events -> OCSF Datastore Activity (6005).

Un-dormants `contracts/rules/bank_db_priv_esc.yml`, which references class 6005 /
activity_id 5 but had NO real parser producing it (confirmed by
`tools/check_rule_producers.py` — the rule could pass every synthetic test yet
never fire on real data, the exact bug class flagged in
`contracts/detection-coverage.md`).

Vendor-agnostic: Oracle/SQL-Server/Postgres audit logs converge on the same
shape once shipped through a collector — {operation, object, user, host, ip,
timestamp}. A vendor-specific parser can be split out later without touching
this one (per-source isolation, `docs/guides/adding-a-parser.md`).

Activity_id mapping (Contract A / ocsf-classes.md, Datastore Activity):
    1 Query, 2 Write, 3 Update, 4 Delete, 5 Privileged Op

Raw bus payload ``raw`` is a DB-audit event dict, e.g.::

    {"operation": "GRANT", "object": "customers", "user": "dba_svc",
     "host": "db-prod-01", "ipAddress": "10.4.4.9", "timestamp": 1750000100000}
"""
from __future__ import annotations

import json
import time
from typing import Optional

from .base import Parser, SEV_INFO, SEV_BY_CATEGORY, status_from_outcome
from .timeutil import to_epoch_ms
from shared.ocsf import valid_ip, safe_str

_CLASS = 6005  # Datastore Activity

# operation keyword -> (activity_id, severity). GRANT/ALTER/REVOKE are privileged
# ops (5) -- the class the bank_db_priv_esc rule targets. Severities come from
# the shared cross-source rubric (base.SEV_BY_CATEGORY, P2.2) so "delete a row"
# and "drop a table" both land as CRITICAL like vmware's delete/destroy does,
# not a source-specific MEDIUM that dodges the severity floor.
# FIX 3: privilege/rare-first ordering so "GRANT SELECT ON t" is classified as
# activity 5 (privilege), not downgraded to activity 1 (read) by the substring
# "select" matching first. A list-of-tuples guarantees the iteration order
# (a dict also preserves insertion order in CPython, but the tuple list makes
# the ordering explicit and version-proof).
_OP_MAP: list[tuple[str, tuple[int, int]]] = [
    # Privilege ops (checked FIRST -- the longer compound key "create user"
    # appears before any shorter substring it could shadow).
    ("create user", (5, SEV_BY_CATEGORY["privilege"])),
    ("grant", (5, SEV_BY_CATEGORY["privilege"])),
    ("revoke", (5, SEV_BY_CATEGORY["privilege"])),
    ("alter", (5, SEV_BY_CATEGORY["privilege"])),
    # Destructive ops
    ("drop", (4, SEV_BY_CATEGORY["destroy"])),
    ("delete", (4, SEV_BY_CATEGORY["destroy"])),
    # Modify
    ("update", (3, SEV_BY_CATEGORY["modify"])),
    # Write
    ("insert", (2, SEV_BY_CATEGORY["write"])),
    ("write", (2, SEV_BY_CATEGORY["write"])),
    # Read (catch-all -- checked LAST so privilege ops can't hide behind reads)
    ("select", (1, SEV_BY_CATEGORY["read"])),
    ("query", (1, SEV_BY_CATEGORY["read"])),
]


class DbAuditParser(Parser):
    SOURCE_TYPE = "db_audit"
    SECTOR = "bank"
    ORIGINAL_FORMAT = "json"
    PRODUCT = {"name": "DB Audit", "vendor_name": "generic"}

    def parse(self, raw: dict) -> Optional[dict]:
        rec = raw.get("raw")
        if isinstance(rec, str):
            try:
                rec = json.loads(rec)
            except (ValueError, TypeError):
                return None
        if not isinstance(rec, dict):
            return None
        meta = raw.get("meta") or {}

        # FIX 11: operation can be a non-string (int/list/dict) out of a
        # structured JSON record -- str() guards against .lower() crashing.
        operation = str(rec.get("operation") or "").strip().lower()
        activity_id, severity_id = 1, SEV_INFO
        for kw, (aid, sev) in _OP_MAP:
            if kw in operation:
                activity_id, severity_id = aid, sev
                break

        time_ms = self._time_ms(rec, meta)
        user = rec.get("user") or rec.get("userName")
        db_object = rec.get("object") or rec.get("table")
        host = rec.get("host")
        src_ip = rec.get("ipAddress") or rec.get("ip") or meta.get("ip")

        verb = {1: "queried", 2: "wrote to", 3: "updated", 4: "deleted",
               5: "ran a privileged op on"}[activity_id]
        message = f"{rec.get('operation') or 'DB op'}: {user or '?'} {verb} " \
                  f"{db_object or 'database'}"

        event = self.base_event(
            class_uid=_CLASS,
            activity_id=activity_id,
            severity_id=severity_id,
            time_ms=time_ms,
            ingest_id=meta.get("ingest_id"),
            logged_time=self._logged_time(rec, meta),
            status=status_from_outcome(rec),
            message=message,
            meta=meta,
            sector=self.resolve_sector(meta),
        )

        src_ip = valid_ip(src_ip)
        host = safe_str(host)
        if src_ip:
            event["src_endpoint"] = {"ip": src_ip}
        if host:
            event["dst_endpoint"] = {"hostname": host}
        user = safe_str(user)
        if user:
            event["actor"] = {"user": {"name": user}}

        # v0.5 A4: expose the accessed object/table so a distinct-count rule
        # can watch for one account touching many DIFFERENT tables in a
        # window (contracts/rules/bank_mass_card_read.yml) -- additive field,
        # doesn't change any existing behavior/test.
        db_object = safe_str(db_object)
        if db_object:
            event["unmapped"] = {"db": {"object": db_object}}

        return event

    @staticmethod
    def _time_ms(rec: dict, meta: dict) -> int:
        return (to_epoch_ms(rec.get("timestamp"))
                or to_epoch_ms(meta.get("received_at"))
                or int(time.time() * 1000))

    @staticmethod
    def _logged_time(rec: dict, meta: dict) -> Optional[int]:
        return to_epoch_ms(meta.get("received_at"))
