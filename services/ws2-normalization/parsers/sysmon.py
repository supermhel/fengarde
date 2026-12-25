"""Sysmon parser: Microsoft-Windows-Sysmon/Operational -> OCSF.

P0-3 (2026-07-21 audit fix plan): the single highest-leverage detection-
coverage gap the audit found. EVTX-ATTACK-SAMPLES/Splunk attack_data replay
showed FENGARDE parsed only ~9% of the Security-channel volume in real
attack captures and ZERO Sysmon -- yet Sysmon (process/network/file
telemetry) was the DOMINANT channel in both real-world corpora (EVTX:
Sysmon EventIDs 1/3/7/10/11/12/13 outnumbered every Security EventID
combined; same shape in Splunk attack_data). This parser closes the Sysmon
event types with a clean fit in Contract A's restricted OCSF profile:

    EventID 1  (ProcessCreate)     -> 1002 Kernel/Process,   activity 1 (Launch)
    EventID 3  (NetworkConnect)    -> 4001 Network Activity, activity 7 (Accept)
    EventID 5  (ProcessTerminate)  -> 1002 Kernel/Process,   activity 3 (Terminate)
                                       -- added 2026-09-10; a clean sibling to
                                       Launch (activity 1) and windows_eventlog's
                                       Priv-use (activity 2) under the SAME class,
                                       which Contract A leaves open for 0-99
                                       (see windows_eventlog.py's own comment).
    EventID 10 (ProcessAccess)     -> 1002 Kernel/Process,   activity 5 (Process access)
                                       -- added 2026-10-20 (T1003.001 LSASS access);
                                       the caller is SourceImage / SourceProcessId.
    EventID 11 (FileCreate)        -> 1001 File System Activity, activity 1 (Create)
                                       -- the FIRST producer for class 1001,
                                       previously a documented total gap
                                       (contracts/detection-coverage.md).

**Coverage re-derived 2026-09-10** against the real EVTX-ATTACK-SAMPLES corpus
(``eval/detection_accuracy/evtx_eval.py``): before this pass, IDs 1/3/11
covered 1864/3241 = 57.5% of Sysmon volume, stuck at that number since
2026-08-19 (nobody had picked the item up, not a technical blocker -- see
``fengarde-sec``'s ``2026-08-27-forward-roadmap.md`` Part 4-D). Adding ID 5
(46 events in that corpus) brings it to 1910/3241 = 58.9%. The remaining
~41% (as of 2026-09-10, before EventID 10 was mapped) is every OTHER Sysmon event type, deliberately left unmapped -- each
checked individually against Contract A's 8-class restricted profile, not
lumped together as "everything else, later":

    EventID 7  (ImageLoad)          -- a DLL/module load is neither a process
                                        launch/terminate nor a file mutation in
                                        the sense 1001 is scoped for ("auditd
                                        file access, config changes"); no
                                        Module Activity class exists in the
                                        restricted profile. Highest-volume
                                        excluded ID (654 in this corpus).
    EventID 8  (CreateRemoteThread) -- real T1055 process-injection signal
                                        (security-valuable), but it names TWO
                                        processes in a cross-process relationship
                                        that doesn't fit Launch, Terminate, or
                                        Priv-use; no Process-Access class exists.
    EventID 10 (ProcessAccess)      -- WAS in this unmapped list; mapped 2026-10-20
                                        (see the table above and _EVENT_MAP). The
                                        2026-09-10 corpus percentages in this
                                        paragraph predate that and exclude ID 10.
    EventID 12/13/14 (RegistryEvent/
                       RegistryValueSet/RegistryRename)
                                     -- no Registry Activity class in the
                                        restricted profile (documented below,
                                        unchanged from the original P0-3 note).
    EventID 18 (PipeConnected)      -- no IPC/Named-Pipe class in the
                                        restricted profile.

Every one of these is the SAME "wrong mapping is worse than an honest gap"
call already made for EventID 13 below, not a new exception -- forcing any
of them onto Kernel/Process, File System, or Network Activity would misrepresent
the event to every downstream rule and dashboard view keyed on those classes.
Closing this gap for real needs Contract A gaining a Module/Process-Access/
Registry class, which is a schema decision (contracts/ocsf-event.schema.json's
frozen enum), not a parser-file change -- tracked, not silently worked around
here.

EventID 13 (RegistryValueSet) is deliberately NOT mapped: Contract A's
restricted profile has no Registry Activity class, and forcing it onto an
ill-fitting class (Process? File?) would be exactly the "wrong mapping is
worse than an honest gap" mistake this codebase avoids elsewhere (see
agent_tool_call_burst.yml shipping with no MITRE tag rather than a forced
one). Left as a documented, honest gap for a follow-up parser revision.

Raw bus payload ``raw`` is the parsed Sysmon EventData record as a dict,
mirroring windows_eventlog.py's convention (the shape a WEF/JSON forwarder
or this repo's own EVTX/Splunk-XML extractor produces), e.g.::

    {"EventID": 1, "TimeCreated": 1750000000000, "Computer": "wks-jdoe",
     "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami",
     "ProcessId": "1234", "ParentImage": "C:\\...\\explorer.exe",
     "ParentProcessId": "800", "User": "CORP\\jdoe", "Hashes": "SHA256=..."}

    {"EventID": 3, "TimeCreated": ..., "Computer": "wks-jdoe",
     "Image": "C:\\...\\powershell.exe", "User": "CORP\\jdoe",
     "SourceIp": "10.0.1.15", "SourcePort": "51000", "SourceHostname": "wks-jdoe",
     "DestinationIp": "203.0.113.9", "DestinationPort": "443",
     "DestinationHostname": "evil.example"}

    {"EventID": 11, "TimeCreated": ..., "Computer": "wks-jdoe",
     "Image": "C:\\...\\powershell.exe", "TargetFilename": "C:\\Users\\...\\payload.exe",
     "User": "CORP\\jdoe"}
"""
from __future__ import annotations

import json
import time
from typing import Optional

from .base import Parser, SEV_INFO, SEV_MEDIUM
from shared.ocsf import valid_ip, safe_str
from shared.causal_keys import canon_guid
from .timeutil import to_epoch_ms
from .proc_launch import launch_info

_CLS_PROC = 1002    # Kernel / Process
_CLS_NET = 4001     # Network Activity
_CLS_FILE = 1001    # File System Activity

_ACT_PROC_LAUNCH = 1   # matches windows_eventlog.py's own convention
_ACT_PROC_TERMINATE = 3   # windows_eventlog.py already owns 2 (Priv use)
_ACT_PROC_ACCESS = 5      # EventID 10 ProcessAccess (2026-10-20, T1003.001); windows_eventlog.py owns 4 and 6
# NOTE: windows_eventlog.py ALSO uses 3 (service install, 2026-10-20), so type_uid 100203 has two meanings; a rule on
# activity 3 must select a field only one of them sets (contracts/ocsf-classes.md).

# GrantedAccess masks seen in credential dumping from lsass (Sigma / SwiftOnSecurity lists): process-read/VM-read
# variants plus PROCESS_ALL_ACCESS. A HEURISTIC, not a classifier. Any other mask that still grants what a memory dump
# needs (PROCESS_VM_READ plus a query right) counts too, so one extra access bit does not slip past the list.
_LSASS_DUMP_ACCESS = {"0x1010", "0x1410", "0x1438", "0x143a", "0x147a", "0x1fffff", "0x1f1fff", "0x1f3fff", "0x1f0fff"}
_VM_READ, _QUERY_RIGHTS = 0x0010, 0x0400 | 0x1000   # PROCESS_VM_READ; QUERY_INFORMATION | QUERY_LIMITED_INFORMATION
# Callers that legitimately read lsass (system components, Defender), matched on the FULL path after the drive
# letter -- a basename match would trust any renamed binary (C:\Users\Public\MsMpEng.exe).
_LSASS_TRUSTED_SOURCES = frozenset(chr(92).join(("", "windows", "system32", n)) for n in (
    "wininit.exe", "csrss.exe", "lsm.exe", "services.exe", "smss.exe")) | {
    chr(92).join(("", "program files", "windows defender", "msmpeng.exe"))}
_DEFENDER_PLATFORM = chr(92).join(("", "programdata", "microsoft", "windows defender", "platform", ""))


def _host(value) -> Optional[str]:
    """A host name, without Sysmon's ``-`` for "no reverse lookup result" (seen in a real EventID 3): not a host."""
    text = safe_str(value)
    return None if text is None or text.strip() in ("", "-") else text


def _dump_capable(access: str) -> bool:
    low = access.strip().lower()
    if low in _LSASS_DUMP_ACCESS:
        return True
    try:
        mask = int(low, 16)
    except ValueError:
        return False
    return bool(mask & _VM_READ) and bool(mask & _QUERY_RIGHTS)


def _trusted_lsass_caller(image: str) -> bool:
    path = image.lower().replace("/", chr(92))
    if len(path) > 1 and path[1] == ":":
        path = path[2:]
    return path in _LSASS_TRUSTED_SOURCES or (path.startswith(_DEFENDER_PLATFORM)
                                               and path.endswith(chr(92) + "msmpeng.exe"))

# Network Activity (4001): 6=Deny, 7=Accept, per ocsf-classes.md / cisco_asa.py's
# existing convention. Sysmon EventID 3 only fires on an ESTABLISHED connection
# (the OS already accepted it), so this is always 7/Accept, never 6/Deny.
_ACT_NET_ACCEPT = 7

# File System Activity (1001): this parser is the FIRST producer, so no prior
# convention to match -- 1=Create mirrors Account Change's own "1 Create".
_ACT_FILE_CREATE = 1

_EVENT_MAP = {
    1: (_CLS_PROC, _ACT_PROC_LAUNCH, SEV_INFO, "Process created"),
    3: (_CLS_NET, _ACT_NET_ACCEPT, SEV_INFO, "Network connection"),
    5: (_CLS_PROC, _ACT_PROC_TERMINATE, SEV_INFO, "Process terminated"),
    10: (_CLS_PROC, _ACT_PROC_ACCESS, SEV_MEDIUM, "Process accessed"),
    11: (_CLS_FILE, _ACT_FILE_CREATE, SEV_MEDIUM, "File created"),
}


class SysmonParser(Parser):
    SOURCE_TYPE = "sysmon"
    SECTOR = "common"
    ORIGINAL_FORMAT = "winevent"
    PRODUCT = {"name": "Sysmon", "vendor_name": "Microsoft Sysinternals"}

    def parse(self, raw: dict) -> Optional[dict]:
        if not isinstance(raw, dict):
            return None
        rec = raw.get("raw")
        if isinstance(rec, str):
            try:
                rec = json.loads(rec)
            except (ValueError, TypeError):
                return None
        if not isinstance(rec, dict):
            return None

        meta = raw.get("meta") or {}

        try:
            event_id = int(str(rec.get("EventID")))
        except (TypeError, ValueError):
            return None
        mapping = _EVENT_MAP.get(event_id)
        if mapping is None:
            return None
        class_uid, activity_id, severity_id, verb = mapping

        time_ms = to_epoch_ms(rec.get("TimeCreated")) or self._epoch_ms(meta.get("received_at"))
        host = safe_str(rec.get("Computer"))
        user = safe_str(rec.get("User"))
        image = safe_str(rec.get("Image"))
        pid = self._parse_pid(rec.get("ProcessId"))
        if event_id == 10:  # ProcessAccess names the caller SourceImage / SourceProcessId
            image = safe_str(rec.get("SourceImage"))
            pid = self._parse_pid(rec.get("SourceProcessId"))

        if event_id == 10:
            message = f"{verb}: {image or '?'} -> {safe_str(rec.get('TargetImage')) or '?'} (access {rec.get('GrantedAccess')})"
        elif class_uid == _CLS_PROC:
            message = f"{verb}: {image or '?'} (by {user or '?'})"
        elif class_uid == _CLS_NET:
            dst_ip = valid_ip(rec.get("DestinationIp"))
            message = f"{verb} from {image or '?'}"
            if dst_ip:
                message += f" to {dst_ip}"
        else:  # _CLS_FILE
            target = safe_str(rec.get("TargetFilename"))
            message = f"{verb}: {target or '?'} (by {image or '?'})"

        event = self.base_event(
            class_uid=class_uid,
            activity_id=activity_id,
            severity_id=severity_id,
            time_ms=time_ms,
            ingest_id=meta.get("ingest_id"),
            logged_time=self._epoch_ms(meta.get("received_at")) if meta.get("received_at") else None,
            status="Success",
            message=message,
            meta=meta,
            sector=self.resolve_sector(meta),
        )

        # actor: the process that did the thing, on every event type -- Sysmon's
        # one consistent identity (Image/ProcessId/User), unlike Security-channel
        # events where actor shape varies by class.
        actor: dict = {}
        if user:
            actor["user"] = {"name": user}
        if image or pid is not None:
            proc: dict = {}
            if image:
                proc["name"] = image
            if pid is not None:
                proc["pid"] = pid
            actor["process"] = proc
        # ADR-012 WP 3: process identity keys, canonicalised by the shared helper; a value it rejects (null GUID,
        # '-', over-length, malformed) is dropped. Keys are only meaningful with a host scope, so no Computer = no keys.
        proc_uid = canon_guid(self._field(rec, "SourceProcessGuid" if event_id == 10 else "ProcessGuid"))
        parent_uid = canon_guid(self._field(rec, "ParentProcessGuid"))
        if (proc_uid or parent_uid) and not self.stamp_key_scope(event, host, self.SOURCE_TYPE):
            proc_uid = parent_uid = None
        parent: dict = {}
        if parent_uid:
            parent["uid"] = parent_uid
        parent_pid = self._parse_pid(rec.get("ParentProcessId"))
        if parent_pid is not None:
            parent["pid"] = parent_pid
        parent_name = safe_str(rec.get("ParentImage"))
        if parent_name:
            parent["name"] = parent_name
        if proc_uid:
            actor.setdefault("process", {})["uid"] = proc_uid
        if parent and ("process" in actor or parent_uid):
            actor.setdefault("process", {})["parent_process"] = parent

        if actor:
            event["actor"] = actor

        if class_uid == _CLS_NET:
            src: dict = {}
            src_ip = valid_ip(rec.get("SourceIp"))
            src_host = _host(rec.get("SourceHostname")) or host
            if src_ip:
                src["ip"] = src_ip
            if src_host:
                src["hostname"] = src_host
            src_port = self._parse_port(rec.get("SourcePort"))
            if src_port is not None:
                src["port"] = src_port
            if src:
                event["src_endpoint"] = src

            dst: dict = {}
            dst_ip = valid_ip(rec.get("DestinationIp"))
            dst_host = _host(rec.get("DestinationHostname"))
            if dst_ip:
                dst["ip"] = dst_ip
            if dst_host:
                dst["hostname"] = dst_host
            dst_port = self._parse_port(rec.get("DestinationPort"))
            if dst_port is not None:
                dst["port"] = dst_port
            if dst:
                event["dst_endpoint"] = dst
        elif host:
            # Process/file events have no network direction; the host they ran
            # on stays on src_endpoint, matching windows_eventlog.py's own
            # convention for its non-auth (process) event classes.
            event["src_endpoint"] = {"hostname": host}

        if class_uid == _CLS_FILE:
            target = safe_str(rec.get("TargetFilename"))
            if target:
                event["unmapped"] = {"target_filename": target}

        if event_id == 1:
            event["unmapped"] = {"process_launch": launch_info(
                safe_str(rec.get("ParentImage")), image, safe_str(rec.get("CommandLine")))}

        if event_id == 10:
            target_image = safe_str(rec.get("TargetImage")) or ""
            access = safe_str(rec.get("GrantedAccess")) or ""
            lsass = target_image.lower().replace("/", chr(92)).endswith(chr(92) + "lsass.exe")
            event["unmapped"] = {
                "target_process": target_image,
                "granted_access": access,
                "lsass_access_suspicious": bool(lsass and _dump_capable(access)
                                                and not _trusted_lsass_caller(image or "")),
            }

        return event

    # ---- helpers ------------------------------------------------------

    @staticmethod
    def _field(rec: dict, name: str):
        """Sysmon spells the GUID fields ProcessGuid / ParentProcessGuid but SourceProcessGUID / TargetProcessGUID
        (EventID 10); accept either case so the exact manifest spelling is not load-bearing."""
        if name in rec:
            return rec[name]
        low = name.lower()
        for k, v in rec.items():
            if isinstance(k, str) and k.lower() == low:
                return v
        return None

    @staticmethod
    def _epoch_ms(value) -> int:
        return to_epoch_ms(value) or int(time.time() * 1000)

    @staticmethod
    def _parse_pid(value) -> Optional[int]:
        """Sysmon logs ProcessId as a plain decimal string or int (unlike
        Windows Security's occasional hex "0x1f4" -- ProcessId here is
        always decimal in real Sysmon output)."""
        if value is None or isinstance(value, bool):  # True would pass isinstance(int) and fail the schema (pid: boolean)
            return None
        if isinstance(value, int):
            return value
        try:
            return int(str(value).strip())
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _parse_port(value) -> Optional[int]:
        if value is None:
            return None
        try:
            port = int(str(value).strip())
        except (ValueError, TypeError):
            return None
        return port if 0 <= port <= 65535 else None
