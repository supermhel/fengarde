"""VMware vSphere parser: hypervisor API events -> OCSF API Activity (6003).

Maps vCenter task/event operations to API Activity activity_ids
(Contract A / ocsf-classes.md):

    1 Create, 2 Read, 3 Update, 4 Delete, 99 Other (any other operation, named in activity_name),
    0 Unknown (no operation stated)

Raw bus payload ``raw`` is a vCenter event dict, e.g.::

    {"operation": "VM.Delete", "vm": "prod-db-07", "userName": "svc_orchestrator",
     "host": "vcenter-01", "ipAddress": "172.16.5.9", "createdTime": 1750000100000}
"""
from __future__ import annotations

import json
import time
from typing import Optional

from .base import Parser, SEV_INFO, SEV_BY_CATEGORY, status_from_outcome
from .timeutil import to_epoch_ms
from shared.ocsf import valid_ip, safe_str

_CLASS = 6003  # API Activity


def _safe_int(value):
    """int() that never raises on hostile input (list/dict/non-numeric string).
    A bad ``port`` in an attacker-shaped vCenter record must not crash parse()
    and abort the whole normalization batch -- drop the field instead."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def _safe_port(value):
    """A TCP/UDP port in 0-65535, else None: an out-of-range port (a fuzzed "-443") would fail the contract
    validator and dead-letter the whole event, so the field is dropped instead."""
    port = _safe_int(value)
    return port if port is not None and 0 <= port <= 65535 else None

# FIX 12: operation keyword -> (activity_id, severity), severity from the shared
# cross-source rubric (base.SEV_BY_CATEGORY, P2.2). Listed as an ordered
# tuple-list with DELETE/DESTROY/REMOVE checked BEFORE DEPLOY/CREATE so
# "VM.Undeploy" (which contains "undeploy" -> "deploy" by substring) classifies
# as activity 4 (Destroy), not activity 1 (Create). "remove" also appears before
# "reconfig"/"read" substring shadows.
_OP_MAP: list[tuple[str, tuple[int, int]]] = [
    # Destructive ops (checked FIRST)
    ("delete", (4, SEV_BY_CATEGORY["destroy"])),
    ("destroy", (4, SEV_BY_CATEGORY["destroy"])),
    ("remove", (4, SEV_BY_CATEGORY["destroy"])),
    ("undeploy", (4, SEV_BY_CATEGORY["destroy"])),
    # Create/deploy
    ("create", (1, SEV_BY_CATEGORY["write"])),
    ("deploy", (1, SEV_BY_CATEGORY["write"])),
    # Modify
    ("update", (3, SEV_BY_CATEGORY["modify"])),
    ("reconfig", (3, SEV_BY_CATEGORY["modify"])),
    # Read (checked LAST)
    ("read", (2, SEV_BY_CATEGORY["read"])),
    ("get", (2, SEV_BY_CATEGORY["read"])),
]


class VmwareVsphereParser(Parser):
    SOURCE_TYPE = "vmware_vsphere"
    SECTOR = "datacenter"
    ORIGINAL_FORMAT = "api"
    PRODUCT = {"name": "vSphere", "vendor_name": "VMware"}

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

        # FIX 11: operation can be a non-string out of a structured record.
        operation = str(rec.get("operation") or "").strip().lower()
        activity_id, severity_id = (99 if operation else 0), SEV_INFO
        for kw, (aid, sev) in _OP_MAP:
            if kw in operation:
                activity_id, severity_id = aid, sev
                break

        time_ms = self._time_ms(rec, meta)
        user = safe_str(rec.get("userName") or rec.get("user"))
        vm = safe_str(rec.get("vm") or rec.get("target"))
        src_ip = valid_ip(rec.get("ipAddress") or meta.get("ip"))
        src_host = safe_str(rec.get("host"))

        verb = {1: "created", 2: "read", 3: "updated", 4: "deleted"}.get(activity_id, "acted on")
        message = f"{rec.get('operation') or 'API op'}: {vm or '?'} {verb} by {user or '?'}"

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
            activity_name=str(rec.get("operation")).strip() if activity_id == 99 else None,
        )

        if src_ip or src_host:
            sep: dict = {}
            if src_ip:
                sep["ip"] = src_ip
            if src_host:
                sep["hostname"] = src_host
            port = _safe_port(rec.get("port"))
            if port is not None:
                sep["port"] = port
            event["src_endpoint"] = sep
        if vm:
            event["dst_endpoint"] = {"hostname": vm}
        if user:
            event["actor"] = {"user": {"name": user}}

        return event

    @staticmethod
    def _time_ms(rec: dict, meta: dict) -> int:
        return (to_epoch_ms(rec.get("createdTime"))
                or to_epoch_ms(meta.get("received_at"))
                or int(time.time() * 1000))

    @staticmethod
    def _logged_time(rec: dict, meta: dict) -> Optional[int]:
        return to_epoch_ms(meta.get("received_at"))
