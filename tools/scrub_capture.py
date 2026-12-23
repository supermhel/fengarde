#!/usr/bin/env python3
"""Scrub a Windows lab capture (Fluent Bit ``out_file`` text) before anyone reviews it for sharing.

    python tools/scrub_capture.py --in <capture>/records.ndjson --out <folder outside the repo>
    python tools/scrub_capture.py --clear <that folder> --sha256 <the digest at the end of the review list>

Input lines look like ``winevtlog.0: [<epoch>, {json}]``. Replaced by pseudonyms: computer and
domain names, user names (also their 8.3 and slug forms), SIDs that are not Windows constants,
profile paths, MAC and IP addresses, e-mail addresses, Windows Live device ids, the machine
prefix of Sysmon GUIDs, and passwords, tokens and keys that stand in a known place on a command
line. Base64 command text is decoded, scrubbed and encoded again. The pseudonyms are HMAC-SHA256
under a random key that lives only in this process, so one run is consistent and two runs cannot
be joined.

The user name, profile folder and computer name of the machine that runs the scrubber count as
known identifiers too (``--no-local-identifiers`` turns that off); ``--user`` and ``--host`` add
more.

Fail closed. Nothing is written when a line does not parse, when a record has a field this tool
does not know, when StringInserts or Message hold a value that is in no EventData field, when a
name or address field holds a shape it cannot read, or when a value of such a field, an address
or a SID is left in the result. Error messages name the line, field and category, never the
value. An output folder inside a git work tree is refused unless git ignores it.

Written: ``records.ndjson`` (same line shape) and ``SCRUB-REPORT.md`` (counts only) in the output
folder, and ``REVIEW-LIST.txt`` in a second folder beside it, ``<out>-PRIVATE``. That list starts
with every word that is on no list of public words (``scrub_verify.py``), so it can hold names and
passwords: never share that folder. While it names a word, the capture is not cleared.

What can still get through: ``NOT_COVERED`` below, repeated in every report.

Exit codes: 0 written and no word to review, 1 refused (nothing written), 2 usage or unexpected
error, 3 written but NOT cleared for publication.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import collections
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional, Union
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scrub_verify import (  # noqa: E402  (the two checks, and the public names they share)
    GENERIC, PRIVATE_SUFFIXES, PUBLIC_DOMAINS, PUBLIC_USERS, TENANT_SUFFIXES, PublicWords, Verifier, public_host)

OUT_RECORDS = "records.ndjson"
OUT_REPORT = "SCRUB-REPORT.md"
OUT_REVIEW = "REVIEW-LIST.txt"

OUT_CLEARED = "CLEARED.txt"
PRIVATE_SUFFIX = "-PRIVATE"

# The README, the changelog and every report hold these sentences word for word; a test compares them.
NOT_COVERED = (
    "A value made only of public words (`service-admin`), or of single letters and numbers of one or two digits with "
    "fewer than four of these in a row (`a-7`), or of both: neither the scrubber nor the list shows it.",
    "A name that is also a Windows word: many common names are taken off the list of public words, but not every name.",
    "A number or an id in a field that holds only numbers or ids.",
    "Signs that are neither letters nor digits (emoji), and forms that are the same on every machine: loopback addresses, "
    "`0.0.0.0`, netmasks, constant SIDs, the names of Windows' own accounts, and the numbered markers of the lab kit.",
    "A word on the review list that the reader takes for harmless.",
    "Times, process and logon ids, file hashes, versions, port numbers, the message language and the names of installed "
    "software: they stay as they are.",
)

_LINE_RE = re.compile(r"^(winevtlog(?:\.\d+)?): \[(\d+(?:\.\d+)?), (\{.*\})\]$")
_CHANNELS = ("Security", "System", "Microsoft-Windows-Sysmon/Operational")

# --------------------------------------------------------------- schema --------
# Every field this tool accepts, with the kind that says what it may hold. A field
# that is not listed always stops the run: its name alone may say something.
_TOP = {
    "ProviderName": "text", "ProviderGuid": "text", "Qualifiers": "text", "EventID": "text",
    "Version": "text", "Level": "text", "Task": "text", "Opcode": "text", "Keywords": "text",
    "TimeCreated": "text", "EventRecordID": "text", "ActivityID": "text", "RelatedActivityID": "text",
    "ProcessID": "text", "ThreadID": "text", "Channel": "text", "Computer": "host",
    "UserID": "account", "Message": "text", "StringInserts": "inserts", "EventData": "data",
}


def _kinds(kind: str, names: str) -> dict[str, str]:
    return {n: kind for n in names.split()}


_SYSMON = {
    **_kinds("account", "User ParentUser SourceUser TargetUser"),
    **_kinds("host", "SourceHostname DestinationHostname"),
    **_kinds("ip", "SourceIp DestinationIp"),
    **_kinds("text", """RuleName UtcTime ProcessGuid ProcessId Image FileVersion Description Product Company
        OriginalFileName CommandLine CurrentDirectory LogonGuid LogonId TerminalSessionId IntegrityLevel Hashes
        ParentProcessGuid ParentProcessId ParentImage ParentCommandLine TargetFilename CreationUtcTime Protocol
        Initiated SourceIsIpv6 SourcePort SourcePortName DestinationIsIpv6 DestinationPort DestinationPortName"""),
}
_SECURITY = {
    **_kinds("user", "SubjectUserName TargetUserName SamAccountName TargetOutboundUserName DisplayName UserPrincipalName"),
    **_kinds("domain", "SubjectDomainName TargetDomainName TargetOutboundDomainName"),
    **_kinds("host", "WorkstationName TargetServerName TargetInfo UserWorkstations"),
    **_kinds("sid", "SubjectUserSid TargetUserSid TargetSid MemberSid MandatoryLabel SidHistory"),
    **_kinds("ip", "IpAddress"),
    **_kinds("nodn", "MemberName AllowedToDelegateTo"),
    **_kinds("credential", "TargetName"),
    **_kinds("home", "HomeDirectory HomePath ProfilePath"),
    **_kinds("text", """AccountExpires AuthenticationPackageName CallerProcessId CallerProcessName ClientProcessId
        CommandLine CountOfCredentialsReturned Dummy ElevatedToken FailureReason
        ImpersonationLevel IpPort KeyLength LmPackageName LogonGuid LogonHours LogonProcessName LogonType
        NewProcessId NewProcessName NewUacValue OldUacValue ParentProcessName PasswordLastSet PrimaryGroupId
        PrivilegeList ProcessCreationTime ProcessId ProcessName ReadOperation RemoteCredentialGuard
        RestrictedAdminMode ReturnCode ScriptPath Status SubStatus SubjectLogonId TargetLinkedLogonId
        TargetLogonGuid TargetLogonId TokenElevationType TransmittedServices Type UserAccountControl
        UserParameters VirtualAccount"""),
}
# System events carry positional paramN names, so they are listed per EventID.
_SYSTEM = {
    10016: {**_kinds("text", "param1 param2 param3 param4 param5 param9 param10 param11"),
            "param6": "domain", "param7": "user", "param8": "sid"},
}
# Events that Windows writes without EventData: the kind of each StringInserts value.
# Any other record without EventData stops the run, because nothing says what its text holds.
_NO_DATA = {("System", 7023): ("service", "text", "service")}   # service name, error number, service key in hex

# ------------------------------------------------------- public constants ------
# Fluent Bit mangles the umlaut of "NT-AUTORITÄT" into other code points.
_MANGLED_AUTHORITY_RE = re.compile(r"^NT.?AUTORIT.{0,2}T$", re.I)
_VIRTUAL_ACCOUNT_RE = re.compile(r"^(?:DWM|UMFD)-\d+$", re.I)
_CONSTANT_RE = re.compile(r"^(?:-|%%\d+|%\{S-[\d-]+\}|NULL SID)?$")
# Words of commands and paths. Never learned from free text, where a wrong guess would rewrite every command.
_COMMON = GENERIC | frozenset("""exe com bat cmd dll ps1 vbs txt log csv xml json zip dir type copy move del echo exit start call set
    for not ran run get query add delete create show list view all any this that with from into name names file files data temp tmp
    new old backup bin src out build docs documents downloads desktop pictures music videos appdata roaming programs program windows
    system32 powershell pwsh net user users active yes true false null nul sc reg use share print open read write""".split())
_NO_MAC = ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")

_PUBLIC_SID_RE = re.compile(
    r"^S-1-(?:0-0|1-0|2-[01]|3-\d+|5-(?:\d|1\d|20)|5-32-\d+|5-64-\d+|5-80-0|5-90-0(?:-\d+)?|5-93-2-[12]"
    r"|5-96-0(?:-\d+)?|5-113|5-114|16-\d+)$", re.I)
_SID_ANY_RE = re.compile(r"S-1-\d+(?:-\d+)+", re.I)   # also glued: "TaskUserS-1-5-21-...-1001Core"
_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_PRIVATE_QUAD_RE = re.compile(r"(?<!\d)((?:10([-_.])\d{1,3}|172([-_.])(?:1[6-9]|2\d|3[01])|192([-_.])168|169([-_.])254)"
                              r"(?:[-_.]\d{1,3}){2})(?!\d)")
_WINSXS_RE = re.compile(r"_[0-9a-f]{16}_$", re.I)
_V6_RUN_RE = re.compile(r"[0-9A-Fa-f]{0,4}(?::{1,2}[0-9A-Fa-f]{1,4}){1,8}(?:::)?")
_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}([:._ -]))(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])"
    r"|(?<![0-9A-Fa-f.:-])[0-9A-Fa-f]{4}([.:-])[0-9A-Fa-f]{4}\2[0-9A-Fa-f]{4}(?![0-9A-Fa-f:-])"
    r"|(?<![0-9A-Fa-f-])[0-9A-Fa-f]{6}[:-][0-9A-Fa-f]{6}(?![0-9A-Fa-f-])"
    r"|(?:(?<![0-9A-Za-z-])|(?<=0x)|(?<=0X))(?=[0-9]*[A-Fa-f])[0-9A-Fa-f]{12}(?![0-9A-Za-z])")
_GUID_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{8})(-?)([0-9A-Fa-f]{4}\2[0-9A-Fa-f]{4}\2[0-9A-Fa-f]{4}\2[0-9A-Fa-f]{12})"
                      r"(?![0-9A-Fa-f])")
_WINDOWS_LIVE_RE = re.compile(r"(WindowsLive:\((?:cert|token)\):name=)([A-Za-z0-9_-]+)", re.I)
_LIVE_TARGET_RE = re.compile(r"WindowsLive:\((?:cert|token)\):name=[A-Za-z0-9_-]+(?:;serviceuri=(\*|[A-Za-z0-9.-]+))?", re.I)
_PUBLIC_CREDENTIALS = frozenset(("windowslive:target=virtualapp/didlogical",))

# ---- hosts
# not after "C:" or a folder, where the separators of a path are only doubled; "/LOG:\\srv" and "/c\\srv" are options
_UNC_RE = re.compile(r"(?:(?<![\w\\:.%])|(?<=:)(?<![^\w*/-][A-Za-z]:)(?<!^[A-Za-z]:)|(?<=[\s\"'][-/]\w)|(?<=[\s\"'][-/]\w\w))"
                     r"(?:\\{2,}[?.]\\+UNC\\+|\\{2,}(?![?.]\\))([A-Za-z0-9][A-Za-z0-9_.-]*)", re.I | re.M)
_SLASH_UNC_RE = re.compile(r"(?:(?<=[\s\"'=(])|^)//([A-Za-z0-9][A-Za-z0-9_.-]*)/")
_URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://(?:([^/\s\"'@:]*)(?::([^/\s\"'@]*))?@)?(?:\[[^\]]*\]|([A-Za-z0-9._-]+))", re.I)
_FQDN_RE = re.compile(r"(?<![\w.-])(?:[\w-]+\.)+(?:%s)(?![\w-]|\.\w)" % "|".join(
    [re.escape(s) for s in TENANT_SUFFIXES] + list(PRIVATE_SUFFIXES)), re.I)
_ENDINGS = """com org net eu info biz cloud dev app shop online site tech store group company gmbh berlin hamburg koeln bayern
    de at ch li nl be lu fr it es pt uk ie us ca au nz dk se fi cz hu ro gr tr ru ua jp cn kr br mx za io ai co me tv""".split()
# two letters that end file names more often than host names; with three labels the others count as a country
_FILE_ENDINGS = "ax cc cs db go gz hs js kt la mk md ml mm mo pl pm ps py qm rb rc rs sh so tf ts ui vb vc xz am in is"
_PUBLIC_FQDN_RE = re.compile(   # one case only: "System.Net" and "COMMAND.COM" are no hosts
    r"(?<![\w.-])(?!(?:more|tree|mode|chcp|format|command|diskcomp|diskcopy|graftabl|edit)\.com)(?!(?<=\\)[\w-]+\.com\b)"
    rf"((?:[a-z0-9-]+\.)+(?:{'|'.join(_ENDINGS)})|(?:[A-Z0-9-]+\.){{2,}}(?:{'|'.join(_ENDINGS).upper()})"
    rf"|(?:[a-z0-9-]*[a-z][a-z0-9-]*\.){{2,}}(?!(?:{'|'.join(_FILE_ENDINGS.split())})\b)[a-z]{{2}})(?![\w.-])")
_DEFAULT_NAME_RE = re.compile(r"(?<![A-Za-z0-9])(?!(?i:WIN-?(?:X|ARM)?(?:32|64|86))(?![0-9A-Za-z]))"
                              r"(?:(?i:(?:DESKTOP|LAPTOP|WIN|PC|NB|SRV|WS|VM|MININT|EC2AMAZ)-(?=[A-Z]*\d)[A-Z0-9]{5,15})"
                              # without a digit only the exact length that Windows gives out, in capitals
                              r"|(?:(?:DESKTOP|MININT|EC2AMAZ)-[A-Z]{7}|LAPTOP-[A-Z]{8}|WIN-[A-Z]{11}))(?![A-Za-z0-9])")
# ---- folders that carry an account name; any number of separators, a path quoted twice has four backslashes
_PROFILE_RE = re.compile(
    r"(?:[\\/]+(?:Users|Benutzer|Documents and Settings|Dokumente und Einstellungen|Utilisateurs|Usuarios)\$?"
    r"|(?:(?<=[\s\"'=:,;(>])|^|(?<![\w\\/])[\\/]{2,}[\w.-]+)[\\/]+(?:home|homes|homedirs?|userhomes|profiles?|userdata|userprofiles?)\$?)"
    r"[\\/]+([^\\/\"\r\n]*)(?=([\\/\"\r\n]|$))", re.I)   # the separator stays, the next path may start with it
_STEP_BACK_RE = re.compile(r"[\\/]+(?!\.\.?[\\/])[^\\/\"\r\n]+[\\/]+\.\.(?=[\\/])|[\\/]+\.(?=[\\/])")   # "\Public\..", "\."
_OWN_PROFILE_RE = re.compile(r"%(?:userprofile|public)%|%homedrive%%homepath%|\$\{?env:(?:userprofile|public)\}?|\$home\b", re.I)
_ONEDRIVE_RE = re.compile(r"OneDrive - ([^\\/\"\r\n:*?<>|]+)", re.I)   # the folder is named after the company
_SHAREPOINT_RE = re.compile(r"/personal/([A-Za-z0-9-]+(?:_[A-Za-z0-9-]+)*)", re.I)
_FOLDER_VARIABLE_RE = re.compile(r"%\w+%|\$\{?env:\w+\}?|\$\{?user(?:name)?\}?|\$_(?:\.\w+)*|\$\(.*|<[^<>]*>|\{\d*\}|\*", re.I)
_MAIL_RE = re.compile(r"([^\s\"'<>()\[\]{},;:=@\\/|&%]+)@(?!v?\d+\.\d|latest\b)([A-Za-z0-9_][\w.-]*)")
# ---- arguments
_VALUE = r"(?:\\?\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s\"',;&|<>(){}]+)"
_LIST = rf"@?\(?[ \t]*{_VALUE}(?:[ \t]*,\s*{_VALUE})*"   # a list may go on in the next line
_VALUE_RE = re.compile(_VALUE)
_HOST_OPTION_RE = re.compile(rf"(?<![\w-])(?:--?|/)"
                             r"(?:comp(?:u(?:t(?:er?\w*)?)?)?|cn|server\w*|node|machine\w*|host(?:name)?|dnshostname|vmname|dc|domain)"
                             rf"(?:[ \t]*[:=][ \t]*|[ \t]+)({_LIST})", re.I)
_USER_OPTION_RE = re.compile(rf"(?<![\w-])(?:--?|/)"
                             r"(?:user(?:name|id|principalname)?|cred(?:ential)?|login(?:name)?|logon(?:name)?|account(?:name)?"
                             rf"|members?|identity|samaccountname|runasuser|owner)(?:[ \t]*[:=][ \t]*|[ \t]+)({_LIST})", re.I)
_USER_PAIR_RE = re.compile(rf"(?<![\w-])(?:user|username|user[_ ]?id|uid|login|account|accountname|owner|samaccountname)(?:\\?[\"'])?"
                           rf"(?:[ \t]*=[ \t]*|[ \t]*:[ \t]*(?=\\?[\"']))({_VALUE})", re.I)
_HOST_PAIR_RE = re.compile(rf"(?<![\w-])"
                           r"(?:computer|computername|host|hostname|server|servername|machine|machinename|data source|domain)"
                           r"(?:\\?[\"'])?"
                           rf"(?:[ \t]*=[ \t]*|[ \t]*:[ \t]*(?=\\?[\"']))({_VALUE})", re.I)
_SECRET_WORD = (r"(?:password|passwort|passwd|passphrase|kennwort|pass|pwd|secret|api[_-]?key|access[_-]?key|account[_-]?key"
                r"|key[_-]?material|recovery[_-]?key|(?<!publickey)token|bearer|psk|ntlm|rc4|aes128|aes256)")
_SECRET_VALUE = r"(?:\\?\"[^\"\r\n]*\"|\\?'[^'\r\n]*'|(?!\()[^\s\"';&|<>]+)"   # a password may hold a comma or a bracket
_SECRET_NAME = rf"[\w.-]*?(?:{_SECRET_WORD}|(?<![A-Za-z])(?:sig|pw))(?:value|text|plain|in|out)?"
_SECRET_PAIR_RE = re.compile(rf"(?:(?<![A-Za-z])|(?<=[_-])){_SECRET_NAME}(?:\\?[\"'])?[ \t]*"
                             rf"(?:=|:(?!/|\\(?![\"'])))[ \t]*({_SECRET_VALUE})", re.I)
_SECRET_OPTION_RE = re.compile(rf"(?<![\w-])(?:--?|/){_SECRET_NAME}[ \t]+(?![-/])({_SECRET_VALUE})", re.I)
_SETX_RE = re.compile(rf"\bsetx?(?:\.exe)?[ \t]+[\"']?{_SECRET_NAME}[\"']?[ \t]+(?![=/])({_SECRET_VALUE})", re.I)
_NUMERIC_KEY_RE = re.compile(r"(?<!\d)(\d{6}(?:-\d{6}){7})(?!\d)")   # a BitLocker recovery key
# reg add ... /v DefaultPassword ... /d value; Set-ItemProperty ... -Name DefaultPassword -Value value
_REG_VALUE_RE = re.compile(rf"(?:/v|-Name)[ \t]+[\"']?([\w.-]+)[\"']?(?=[ \t])"
                           rf"[^\r\n&|]*?[ \t](?:/d|-Value)[ \t]+({_SECRET_VALUE})", re.I)
_CREDENTIAL_CALL_RE = re.compile(r"(?:PSCredential|NetworkCredential)[ \t]*\(?[ \t]*[\"']([^\"'\r\n]+)[\"']"
                                 r"(?:[ \t]*,[ \t]*[\"']([^\"'\r\n]+)[\"'])?", re.I)
_CONNECT_CALL_RE = re.compile(r"(?:GetHostEntry|GetHostAddresses|GetHostByName|GetHostByAddress|TcpClient|UdpClient|\.Connect"
                              r"|ConnectAsync|BeginConnect"
                              r"|\.Send(?:PingAsync)?)[ \t]*\([ \t]*[\"']([\w.-]+)", re.I)
_HOST_PORT_RE = re.compile(r"(?<![\w:\\/.@-])([A-Za-z][\w.-]*):"
                           r"(?:2[1235]|53|80|88|135|139|389|443|445|636|1433|3306|3389|5432|598[56]|8080|8443)(?![\w:])")
_LOGIN_AT_RE = re.compile(r"(?<![\w/:@.-])(?:([\w.-]+)/)?(?!(?:mailto|sip|sips|xmpp|acct|smtp):)"
                          r"([\w.-]+):([^\s@\"'/]+)@(?=[\w.-]+)", re.I)
_GRANT_RE = re.compile(r"/(?:grant|deny|remove|setowner|findsid|substitute|g|p)(?::[rgd])?"
                       r"[ \t]+[\"']?((?:[^\s\"':*\\/]+\\{1,2})?[^\s\"':*\\/]+)(?=[:\"']|[ \t]|$)", re.I)
_WMIC_NAME_RE = re.compile(r"\bwhere[ \t]+[(\"' ]*(?:name|caption|fullname)[ \t]*(?:=|like)[ \t]*[\"'\\]*([^\"'\\\r\n)]+)", re.I)
_FILTER_RE = re.compile(r"\b(name|samaccountname|username|userprincipalname|displayname|owner|mail"
                        r"|computername|pscomputername)[ \t]+-c?(?:eq|like|match)"
                        r"[ \t]+[\"']+([^\"'\r\n]+)", re.I)
# (what must be in the text, pattern, kind of each group)
_PLACES: tuple[tuple[str, re.Pattern, tuple[str, ...]], ...] = tuple((n, re.compile(p, re.I), k) for n, p, k in (
    ("-p", rf"(?<!\S)-[ul][ \t]+({_VALUE})[^\r\n&|]*?[ \t]-p[ \t]+(?!-)({_SECRET_VALUE})", ("user", "secret")),
    ("dc=", r"(?<![\w-])cn=([^,\"'/\r\n]+)", ("user",)),
    ("dc=", r"(?<![\w-])(?:dc|ou)=([^,\"'/\r\n\s]+)", ("host",)),
    ("user.", rf"\buser\.(?:name|email)(?:[ \t]+|=)({_VALUE})", ("user",)),
    ("rename", rf"\brename-computer\b[^\r\n&|]*?-newname[ \t]+({_VALUE})", ("host",)),
    ("rename", rf"\bcall[ \t]+rename[ \t]+({_VALUE})", ("host",)),
    ("obj=", rf"\bobj=[ \t]*({_VALUE})", ("user",)),
    ("wlan", rf"\b(?:ssid|name|profile)=({_VALUE})", ("host",)),
    ("/u:", rf"(?<![\w-])/u:({_VALUE})", ("user",)),
    ("/fullname:", rf"/fullname:({_VALUE})", ("user",)),
    ("address=", rf"\b(?:connect|listen)address=({_VALUE})", ("host",)),
    ("peerlist:", rf"peerlist:({_VALUE})", ("host",)),
    ("/", r"(?<![\w/\\.-])(?:cifs|termsrv|mssqlsvc|wsman|rpcss|ldap|krbtgt|host|http)/(?!\d)([\w.-]+)", ("host",)),
    ("cookie", r"\bcookie:[ \t]*([^\"'\r\n]+)", ("secret",)),
))
_SSH_TAKES_VALUE = frozenset("liopPFJLRDbcmSW")   # options of ssh and scp that are followed by a value
_TOKEN_RE = re.compile(
    r"(AKIA[0-9A-Z]{12,}|ASIA[0-9A-Z]{12,}|gh[opsur]_\w{16,}|github_pat_\w{16,}|glpat-[\w-]{12,}|xox[a-z]-[\w-]{8,}|AIza[\w-]{20,}"
    r"|\bsk-[\w-]{16,}|eyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]*|\b[0-9A-Fa-f]{32}:[0-9A-Fa-f]{32}\b)"
    r"|\b(?:Bearer|Basic)[ \t]+([^\s\"'$]{6,})")
# program -> (options that name an account, a computer, a secret)
_PROGRAMS: dict[str, tuple[str, str, str]] = {
    **dict.fromkeys("""schtasks tasklist taskkill systeminfo driverquery gpresult getmac openfiles eventcreate whoami
                       csvde ldifde""".split(),
                    ("u ru", "s", "p rp")),
    **dict.fromkeys("dsquery dsadd dsmod dsget".split(), ("u name samid upn fn ln display email", "s", "p pwd")),
    "setspn": ("L R", "", ""),
    "mstsc": ("", "v", ""), "winrs": ("u", "r", "p"), "wevtutil": ("u", "r", "p"), "shutdown": ("", "m", ""),
    **dict.fromkeys("psexec psexec64 pskill pslist psservice psloggedon psinfo paexec".split(), ("u", "", "p")),
    **dict.fromkeys("plink pscp psftp putty kitty".split(), ("l", "", "pw")), **dict.fromkeys(("ssh", "scp", "sftp"), ("l", "", "")),
    "sshpass": ("", "", "p"), "manage-bde": ("", "", "rp pw"), "takeown": ("u", "s", "p"),
    "wsl": ("u", "", ""), "sudo": ("u", "", ""), **dict.fromkeys(("curl", "wget"), ("u", "", "")),
    **dict.fromkeys(("mysql", "mysqldump"), ("u", "h", "p")), **dict.fromkeys(("psql", "pg_dump"), ("U", "h", "")),
    **dict.fromkeys(("sqlcmd", "osql", "bcp"), ("U u", "S s", "P p")), "nltest": ("", "server dsgetdc", ""),
    "cmdkey": ("user", "add generic delete", "pass"),
    **dict.fromkeys("crackmapexec nxc netexec evil-winrm smbclient xfreerdp rdesktop".split(), ("u U d", "i v", "p H")),
    **dict.fromkeys("7z 7za 7zr rar winrar".split(), ("", "", "p hp")),
    **dict.fromkeys("net net1 msg query su chown icacls cacls convertto-securestring get-credential".split(), ("", "", "")),
    **dict.fromkeys("""ping tracert traceroute pathping nslookup telnet ftp tftp psping test-connection test-netconnection tnc
        resolve-dnsname enter-pssession etsn nc ncat nmap nbtstat test-wsman get-adcomputer remove-computer finger quser
        qwinsta dig new-pssession new-cimsession dnscmd""".split(),
                    ("", "", "")),
}
_FIRST_HOST_ONLY = frozenset("ssh sftp nc ncat telnet enter-pssession etsn new-pssession new-cimsession dnscmd".split())
_HOST_PROGRAMS = _FIRST_HOST_ONLY | frozenset("""ping tracert traceroute pathping nslookup ftp tftp psping test-connection
    test-netconnection tnc resolve-dnsname nmap nbtstat test-wsman get-adcomputer remove-computer finger quser qwinsta dig""".split())
_GLUED = frozenset("7z 7za 7zr rar winrar mysql mysqldump".split())
# program -> kind of the value written right after a one-letter option (-Usa); these letters are case-sensitive
_GLUED_KINDS = {**dict.fromkeys(("sqlcmd", "osql", "bcp"), {"S": "host", "U": "user", "P": "secret"}),
                **dict.fromkeys(("curl", "wget"), {"u": "user"}), **dict.fromkeys(("ssh", "scp", "sftp"), {"l": "user"}),
                **dict.fromkeys(("mysql", "mysqldump"), {"u": "user", "h": "host"}),
                **dict.fromkeys(("psql", "pg_dump"), {"U": "user", "h": "host"}), "sshpass": {"p": "secret"}}
_CMDLET = r"(?:new|get|set|remove|enable|disable|add|rename|unlock|search)-(?:local|ad)(?:user|account\w*|group\w*|serviceaccount)"
_PROGRAM_RE = re.compile(rf"(?<![\w.-])({'|'.join(sorted(map(re.escape, _PROGRAMS), key=len, reverse=True))}|{_CMDLET})"
                         r"(?:\.exe|\.com)?(?=[\"']?(?:\s|$))[\"']?", re.I)
_ARG_RE = re.compile(r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|;(?=\S)|[^\s&|<>;])+")
_ENCODED_FLAG_RE = re.compile(r"(?<![\w-])[-/](e[a-z]{0,13})[ \t:]+[\"']?([A-Za-z0-9+/_-]{8,}={0,2})", re.I)
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_B64_CALL_RE = re.compile(r"FromBase64String\(\s*[\"']([A-Za-z0-9+/]+={0,2})[\"']", re.I)
_VARIABLE_RE = re.compile(r"%\w+%|%%?\w|\$\(.*"
                          r"|\$\{?(?:env:)?(?:p|pw|pass\w*|pwd\w*|cred\w*|secret\w*|sec\w*|token\w*|key\w*|_)\}?", re.I)
_VERSION_LABEL = "FileVersion: "   # how a Sysmon message writes the FileVersion field

_IP = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class ScrubError(Exception):
    """The run stops and nothing is written. The message never holds a value."""


class UnknownEvent(ScrubError):
    """A record of an event type this tool does not know. All of them are named before the run stops."""


def _safe_name(key: str) -> str:
    return key if re.fullmatch(r"[A-Za-z0-9_]{1,40}", key) else "<unprintable>"


def _public_user(value: str) -> bool:
    return bool(_CONSTANT_RE.match(value) or value.casefold() in PUBLIC_USERS or _VIRTUAL_ACCOUNT_RE.match(value))


def _public_domain(value: str) -> bool:
    return bool(_CONSTANT_RE.match(value) or value.casefold() in PUBLIC_DOMAINS or _MANGLED_AUTHORITY_RE.match(value))


def _parse_ip(value: str) -> Optional[_IP]:
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return None


def _unmapped(ip: _IP) -> _IP:
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped is not None else ip


def _public_ip(ip: _IP) -> bool:
    """Addresses that are the same on every machine."""
    ip = _unmapped(ip)
    if ip.is_unspecified or ip.is_loopback:
        return True
    if ip.version == 4:
        # multicast group addresses, the netmask / broadcast shapes, and "4.0.0.0" (a version or a whole /8)
        return ip.is_multicast or str(ip).startswith("255.") or str(ip).endswith(".0.0.0")
    # ff02::1 style groups; a solicited-node group (ff02::1:ffxx:xxxx) carries host bits
    return ip.is_multicast and not str(ip).startswith("ff02::1:ff")


def _decode_b64(token: str) -> Optional[tuple[str, str]]:
    """(text, encoding) when the token is base64 of readable text, else None."""
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    wide = len(raw) % 2 == 0 and raw[1::2].count(0) > len(raw) // 4
    encoding = "utf-16-le" if wide else "utf-8"
    try:
        text = raw.decode(encoding)
    except UnicodeDecodeError:
        return None
    if text and sum(c.isprintable() or c in "\r\n\t" for c in text) >= 0.95 * len(text):
        return text, encoding
    return None


def _encoded_flags(text: str) -> Iterator[str]:
    """Arguments of PowerShell's -EncodedCommand (any prefix of the name, or -ec)."""
    shell = re.search(r"powershell|pwsh", text, re.I)
    for m in _ENCODED_FLAG_RE.finditer(text):
        flag = m.group(1).lower()
        if not (shell or flag.startswith("enc")):
            continue
        if flag == "ec" or "encodedcommand".startswith(flag):
            yield m.group(2)


def _encoded(text: str, depth: int) -> Iterator[tuple[str, str, str]]:
    """(token, decoded text, encoding) of every base64 run that holds text."""
    tokens = [*(m.group(0) for m in _B64_RE.finditer(text)), *_encoded_flags(text), *(m.group(1) for m in _B64_CALL_RE.finditer(text))]
    for token in dict.fromkeys(tokens):
        decoded = _decode_b64(token)
        if decoded:
            if depth >= 3:
                raise ScrubError("base64 nested more than three deep")
            yield token, decoded[0], decoded[1]


def _unescaped(text: str) -> str:
    """The text with URL (also twice encoded) and JSON escapes undone, to learn from; never written."""
    for _ in range(3):
        plain = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), unquote(text))
        if plain == text:
            break
        text = plain
    return text


def _straight(text: str) -> str:
    r"""The text with "\Public\..\" and "\.\" walked, to see which folder a path means; never written."""
    text = _OWN_PROFILE_RE.sub(r"C:\\Users\\Public", text)
    for _ in range(20):
        shorter = _STEP_BACK_RE.sub("", text, count=1)
        if shorter == text:
            break
        text = shorter
    return text


def _profiles(text: str) -> Iterator[tuple[str, bool]]:
    """(folder name, is its end certain) for every folder directly under a profile root."""
    if re.search(r"[\\/]\.\.?[\\/]", text) and _straight(text) != text:
        yield from _profiles(_straight(text))
    for m in _PROFILE_RE.finditer(text):
        folder, end = m.group(1), m.group(2)
        before = re.sub(r"[\\/]+", "/", text[max(m.start(1) - 60, 0):m.start(1)]).casefold()
        if before.endswith("domains/account/users/"):   # a registry key: only what follows "Names\" is an account
            if folder.casefold() == "names" and end in "\\/" and end:
                yield re.split(r"[\\/\s\"']", text[m.end():].lstrip("\\/"), maxsplit=1)[0], True
            if folder.casefold().startswith("names") or re.match(r"[0-9a-f]{8}\b", folder, re.I):
                continue
        certain = end in ("\\", "/") and not (re.search(r"[:*?<>|&]|'(?!\w)", folder) or folder.endswith(" "))
        if not certain:
            folder = re.split(r"\s+(?=[-/&|<>]|\S?:)|[&|<>)\]}*?:]|'(?!\w)", folder)[0]
        folder = folder.strip(" ',;.")
        if len(folder) == 1 and folder.isalnum():
            raise ScrubError("a profile folder with a one-character name cannot be replaced safely")
        if folder and not _FOLDER_VARIABLE_RE.fullmatch(folder):
            yield folder.strip("${}"), certain


_TRANSLIT = {"ä": "ae", "ö": "oe", "ü": "ue", "ß": "ss", "ø": "oe", "å": "aa", "æ": "ae",
             "œ": "oe", "ł": "l", "đ": "d", "ð": "d", "þ": "th"}


def _fuzzy_re(name: str) -> str:
    """A name with letters outside ASCII, also decomposed, transliterated, stripped or mangled by the shipper."""
    out = []
    for c in unicodedata.normalize("NFC", name.lower()):
        if c.isascii():
            out.append(re.escape(c))
            continue
        plain = unicodedata.normalize("NFD", c)
        forms = {c, plain, plain[0], _TRANSLIT.get(c, c)}
        out.append(f"(?:{'|'.join(sorted(map(re.escape, forms), key=len, reverse=True))}|[\ue000-\uf8ff\ufffd?_]{{1,2}})")
    return "".join(out)


def _name_parts(value: str) -> list[str]:
    parts = re.split(r"[\s._\-,;'’()]+", value)
    return [p for p in parts if len(p) >= 3 and p.casefold() not in _COMMON and not p.isdigit()]


def _name_variants(value: str, parts: bool) -> set[str]:
    """The spellings Windows and tools give one account: joined, slugged, URL-encoded, and each part."""
    out = {value}
    split = [p for p in re.split(r"[\s._\-,;]+", value) if p]
    if len(split) > 1:
        out.update(sep.join(split) for sep in ("", " ", "-", "_", ".", "%20", "+"))
    if parts:
        out.update(_name_parts(value))
    return out


def _short_name_re(value: str) -> Optional[str]:
    """8.3 form: first six usable characters (or two plus a hash), ~N, and three letters of an extension."""
    base, dot, ext = value.rpartition(".")
    if not dot:
        base, ext = value, ""
    stem = re.sub(r"[ .]", "", base)
    if len(stem) < 2 or (len(base) <= 8 and stem == base and len(ext) <= 3 and value.isascii()):
        return None

    def form(count: int) -> str:
        return "".join(re.escape(c) if c.isascii() and c not in "+,;=[]" else r"[^\\/\s~]{0,2}" for c in stem[:count])
    tail = rf"(?:\.{re.escape(ext[:3])})?" if ext.isascii() and ext else ""
    return rf"(?<![A-Za-z0-9])(?:{form(6)}|{form(2)}[0-9A-F]{{4}})~\d+{tail}"


# ----------------------------------------------------------- command lines -----
def _inner(text: str, start: int, end: int) -> tuple[int, int]:
    """The span without the quotes around it (also ``\\"``)."""
    while start < end and (text[start] in "\"'" or text.startswith('\\"', start)):
        start += 2 if text[start] == "\\" else 1
    while end > start and text[end - 1] in "\"'":
        end -= 2 if text[end - 2:end - 1] == "\\" and end - 2 >= start else 1
    return start, end


def _arguments(text: str) -> Iterator[tuple[str, int, int]]:
    """(kind, start, end) of every place on a command line known to take an account, a computer or a secret.
    "user!" and "host!" are written right after the letter of an option ("-Usa")."""
    for pattern, kind in ((_HOST_OPTION_RE, "host"), (_USER_OPTION_RE, "user"), (_USER_PAIR_RE, "user"), (_HOST_PAIR_RE, "host")):
        for m in pattern.finditer(text):
            for v in _VALUE_RE.finditer(text, m.start(1), m.end(1)):
                yield (kind, *_inner(text, v.start(), v.end()))
    for pattern in (_SECRET_PAIR_RE, _SECRET_OPTION_RE, _SETX_RE):
        for m in pattern.finditer(text):
            yield ("secret", *_inner(text, m.start(1), m.end(1)))
    for pattern in (_TOKEN_RE, _NUMERIC_KEY_RE):
        for m in pattern.finditer(text):
            yield "secret", m.start(m.lastindex or 0), m.end(m.lastindex or 0)
    for m in _REG_VALUE_RE.finditer(text):
        name = m.group(1)
        kind = "secret" if re.fullmatch(_SECRET_NAME, name, re.I) else "user" if re.search(r"user|owner|login", name, re.I) \
            else "host" if re.search(r"domain|host|computer|server", name, re.I) else ""
        if kind:
            yield (kind, *_inner(text, m.start(2), m.end(2)))
    for pattern, kinds in ((_CREDENTIAL_CALL_RE, ("user", "secret")), (_LOGIN_AT_RE, ("host", "user", "secret")),
                           (_CONNECT_CALL_RE, ("host",)), (_HOST_PORT_RE, ("host",))):
        for m in pattern.finditer(text):
            yield from ((kind, m.start(n), m.end(n)) for n, kind in enumerate(kinds, 1) if m.group(n))
    if re.search(r"\bi?cacls\b", text, re.I):
        yield from (("user", m.start(1), m.end(1)) for m in _GRANT_RE.finditer(text))
    if re.search(r"useraccount|sysaccount|\bgroup\b|computersystem|netlogin", text, re.I):
        yield from (("user", m.start(1), m.end(1)) for m in _WMIC_NAME_RE.finditer(text))
    for m in _FILTER_RE.finditer(text):
        if m.group(1).casefold() != "name" or re.search(r"-(?:AD|Local)|useraccount", text, re.I):
            yield "host" if "computer" in m.group(1).casefold() else "user", m.start(2), m.end(2)
    low = text.casefold()
    for need, pattern, roles in _PLACES:
        if need in low:
            for m in pattern.finditer(text):
                yield from ((kind, *_inner(text, m.start(n), m.end(n))) for n, kind in enumerate(roles, 1))
    for m in _URL_RE.finditer(text):
        if m.group(1):
            yield "user", m.start(1), m.end(1)
        if m.group(2):
            yield "secret", m.start(2), m.end(2)
    for m in _PROGRAM_RE.finditer(text):
        yield from _program_arguments(text, m.group(1).casefold(), m.end())


def _program_arguments(text: str, name: str, pos: int) -> Iterator[tuple[str, int, int]]:
    args: list[tuple[int, int]] = []
    while True:
        gap = re.compile(r"[ \t]*").match(text, pos)
        arg = _ARG_RE.match(text, gap.end() if gap else pos)
        if arg is None:
            break
        args.append(arg.span())
        pos = arg.end()

    def values(index: int) -> Iterator[tuple[int, int]]:
        """The argument at ``index`` and those that commas join to it, one by one."""
        while index < len(args):
            start, end = args[index]
            if re.match(r"[\"']?[-/]", text[start:end]):
                return
            for v in _VALUE_RE.finditer(text, start, end):
                yield _inner(text, v.start(), v.end())
            index += 1
            if not text[start:end].endswith(","):
                return

    cmdlet = "-" in name and name not in _PROGRAMS
    users, hosts, hidden = ("name newname fullname description displayname givenname surname", "", "") if cmdlet else _PROGRAMS[name]
    kinds = {**dict.fromkeys(users.split(), "user"), **dict.fromkeys(hosts.split(), "host"), **dict.fromkeys(hidden.split(), "secret")}
    plain: list[tuple[int, int]] = []
    ssh = name in ("ssh", "scp", "sftp")
    for index, (start, end) in enumerate(args):
        if ssh and index and text[args[index - 1][0]:args[index - 1][1]] in {f"-{c}" for c in _SSH_TAKES_VALUE}:
            continue   # the value of the option before it
        close = re.match(r"[\"']?-([A-Za-z])(?!ri\b|se[BD])(?=[^-:=\s])(.+)$", text[start:end], re.S)   # not -Uri, -UseB...
        role = _GLUED_KINDS.get(name, {}).get(close.group(1)) if close else None
        if close and role:
            first, last = _inner(text, start + close.start(2), end)
            cut = text.find(":", first, last) if name in ("curl", "wget") else -1
            yield role + "!", first, cut if cut > 0 else last
            if cut > 0:
                yield "secret", cut + 1, last
            continue
        opt = re.match(r"[\"']?(?:--?|/)([A-Za-z][\w-]*)(?:[:=](.*))?$", text[start:end], re.S)
        if not opt:
            glued = re.match(r"[\"']?-(hp|p)(.+)$", text[start:end], re.S) if name in _GLUED else None
            if glued:
                yield ("secret", *_inner(text, start + glued.start(2), end))
            elif not re.match(r"-", text[start:end]):
                plain.append(_inner(text, start, end))
            continue
        flag = opt.group(1)
        kind = kinds.get(flag) or kinds.get(flag.casefold())
        if kind and opt.group(2):
            span = _inner(text, start + opt.start(2), end)
            if kind == "user" and name in ("curl", "wget") and ":" in text[slice(*span)]:
                cut = text.index(":", span[0])
                yield "user", span[0], cut
                yield "secret", cut + 1, span[1]
            elif kind == "secret":
                yield (kind, *span)
            else:
                for v in _VALUE_RE.finditer(text, *span):
                    yield (kind, *_inner(text, v.start(), v.end()))
        elif kind == "secret":
            if index + 1 < len(args) and not re.match(r"[\"']?/", text[slice(*args[index + 1])]):
                yield ("secret", *_inner(text, *args[index + 1]))
        elif kind:
            for start2, end2 in values(index + 1):
                cut = text.find(":", start2, end2) if name in ("curl", "wget") else -1
                if cut > 0:
                    yield "secret", cut + 1, end2
                yield kind, start2, cut if cut > 0 else end2
        elif name in _GLUED:
            for wanted in ("hp", "p", "u"):   # replaced in place: "-uann" is one word
                prefix = flag[:len(wanted)] if "mysql" not in name and flag[:len(wanted)].casefold() == wanted else wanted
                if flag.startswith(prefix) and len(flag) > len(prefix) and text[start:end].startswith("-"):
                    yield "secret", start + 1 + len(prefix), end
                    break
    if name == "scp":
        for start, end in plain:   # host:path
            remote = re.match(r"([A-Za-z][\w.-]+):(?!\\)", text[start:end])
            if remote:
                yield "host", start, start + remote.end(1)
    if name in _HOST_PROGRAMS:
        for span in plain[:1] if name in _FIRST_HOST_ONLY else plain:
            if "@" not in text[slice(*span)]:
                yield ("host", *span)
    elif name in ("get-credential", "msg") or cmdlet:
        # a cmdlet's first word is the account only when no option comes before it
        if plain and (not cmdlet or plain[0][0] - args[0][0] <= 1):
            yield ("user", *plain[0])
    elif name in ("query", "su", "chown"):
        rest = plain
        if name == "query":
            rest = plain[1:] if plain and text[slice(*plain[0])].casefold() in ("user", "session") else []
        for start, end in rest[:1]:
            cut = text.find(":", start, end)
            yield "user", start, cut if cut > 0 else end
    elif name == "convertto-securestring":
        for index, (start, end) in enumerate(args[:-1]):
            if text[start:end].casefold() == "-string":
                yield ("secret", *_inner(text, *args[index + 1]))
        yield from (("secret", *span) for span in plain[:1])
    elif name in ("net", "net1") and plain:
        sub, rest = text[slice(*plain[0])].casefold(), plain[1:]
        if sub in ("user", "users"):
            yield from (("user", *span) for span in rest[:1])
            yield from (("secret", *span) for span in rest[1:2])
        elif sub in ("localgroup", "group"):
            yield from (("user", *span) for span in rest)
        elif sub in ("send", "name"):
            yield from (("user", *span) for span in rest[:1])
        elif sub == "use":
            yield from (("secret", *span) for span in rest if not re.match(r"\\\\|[a-z]:$|\*$|lpt\d", text[slice(*span)], re.I))


_POWERSHELL_RE = re.compile(r"powershell|pwsh|\$\w+\s*=|(?<![\w-])(?:get|set|new|add|start|invoke|convertto|enable|enter)-[a-z]", re.I)


def _is_secret(value: str, text: str = "") -> bool:
    """``text`` is the command: outside PowerShell "$Password1" is no variable, but what was typed."""
    if not value.strip() or value.casefold() in ("*", "true", "false", "null", "yes", "no", "none"):
        return False
    if value.startswith("(") or re.match(r"\[[\w.]+\](?:::|[$(\"'\[])", value):   # a call, a cast
        return False
    if re.fullmatch(r"\$\w+", value) and text and not _POWERSHELL_RE.search(text):
        return True
    return not _VARIABLE_RE.fullmatch(value)


def _glued_spans(text: str) -> list[tuple[int, int]]:
    """Names without a gap before them, where a search for the name does not find a word; up to the first backslash."""
    return sorted({(s, s + len(re.split(r"[\\/@]", text[s:e])[0])) for kind, s, e in _arguments(text) if kind[-1] == "!"})


def _secret_spans(text: str) -> list[tuple[int, int]]:
    """Where a password, token or key stands; spans that overlap are joined."""
    out: list[tuple[int, int]] = []
    for start, end in sorted((s, e) for kind, s, e in _arguments(text) if kind == "secret" and _is_secret(text[s:e], text)):
        if out and start < out[-1][1]:
            out[-1] = (out[-1][0], max(end, out[-1][1]))
        else:
            out.append((start, end))
    return out


_SERVICES = frozenset("""cifs host http https termsrv ldap mssqlsvc rpcss wsman krbtgt dns gc restrictedkrbhost kadmin nfs ftp
    microsoftoffice16_data:ssp:user""".split())


class Scrubber:
    """One capture, one random key: learn every identifier, then replace, then verify."""

    def __init__(self, extra_users: Iterable[str] = (), extra_hosts: Iterable[str] = (), key: Optional[bytes] = None):
        self._key = key if key is not None else secrets.token_bytes(32)
        self.distinct: collections.Counter = collections.Counter()
        self.replaced: collections.Counter = collections.Counter()
        self.verifier = Verifier()
        self.words = PublicWords(self.verifier)
        self._names: dict[str, tuple[str, str]] = {}   # lower-case spelling -> (pseudonym, category)
        self._sids: dict[str, str] = {}
        self._ips: dict[str, str] = {}
        self._macs: dict[str, str] = {}
        self._devices: dict[str, str] = {}
        self._prefixes: dict[str, str] = {}
        self._guids: set[str] = set()      # GUIDs that Sysmon wrote: only their machine prefix changes
        self._patterns: dict[str, str] = {}   # regex of 8.3 forms and of names outside ASCII -> pseudonym
        self._pseudonyms: set[str] = set()
        self.versions: set[str] = set()    # whole FileVersion values: their quads are not addresses
        self._ip_fields: set[str] = set()
        self._short_folders: set[str] = set()
        self._name_res: Optional[list[re.Pattern]] = None
        for host in extra_hosts:
            self.learn_host(host)
            self.verifier.forbid("host", host)
        for user in extra_users:
            self.learn_user(user)
            self.verifier.forbid("user", user)
        self.given = self.distinct.copy()

    # ------------------------------------------------------------ pseudonyms --
    def _h(self, label: str, value: str) -> str:
        return hmac.new(self._key, f"{label}\0{value}".encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    def _unique(self, make: Callable[[int], str]) -> str:
        n = 0
        while make(n).casefold() in self._pseudonyms:
            n += 1
        value = make(n)
        self._pseudonyms.add(value.casefold())
        return value

    def _add_names(self, spellings: Iterable[str], pseudonym: str, category: str) -> None:
        for s in spellings:
            key = s.lower()
            if len(s) >= 2 and key not in self._names and key not in self._pseudonyms:
                self._names[key] = (pseudonym, category)
                self._name_res = None
                if not key.isascii():
                    self._patterns.setdefault(rf"(?<![^\W\d_]){_fuzzy_re(key)}(?![^\W\d_])", pseudonym)

    def _known(self, value: str) -> Optional[str]:
        """The pseudonym of a name learned before, also when the shipper mangled a letter of it."""
        found = self._names.get(value.lower())
        if found:
            return found[0]
        if not value.isascii() or "?" in value:
            for pattern, pseudonym in self._patterns.items():
                if re.fullmatch(pattern, value, re.I):
                    return pseudonym
        return None

    def learn_user(self, value: str, *, parts: bool = True, alias: Optional[str] = None) -> Optional[str]:
        """Returns the pseudonym, or None for a public account and for a value that is no name."""
        value = value.strip()
        if _public_user(value) or value.casefold() in self._pseudonyms:
            return None
        if _SID_ANY_RE.fullmatch(value):
            self.learn_sid(value)
            return None
        if "\\" in value or ("/" in value and "@" not in value):
            domain, _, name = value.replace("/", "\\").rpartition("\\")
            self.learn_host(domain)
            return self.learn_user(name)
        if value.endswith("$"):
            self.learn_host(value[:-1])
            return None
        if "@" in value.strip("@"):
            self.learn_email(value)
            return None
        known = self._known(value)
        if known or len(value) < 2:
            return known
        key = value.lower()
        pseudonym = alias or self._unique(lambda n: f"user-{self._h(f'user{n}', key)[:8]}")
        if not alias:
            self.distinct["user"] += 1
        self._add_names(_name_variants(value, parts), pseudonym, "user")
        short = _short_name_re(value)
        if short:
            self._patterns.setdefault(short, pseudonym)
        return pseudonym

    def learn_email(self, value: str) -> None:
        """The address, the account before the @ (also on its own) and the mail domain."""
        if value.lower() in self._names:
            return
        local, _, domain = value.rpartition("@")
        pseudonym = None
        if local.casefold() not in _COMMON and not _public_user(local):
            pseudonym = self.learn_user(local)
        key = value.lower()
        self._add_names({value}, pseudonym or self._unique(lambda n: f"user-{self._h(f'email{n}', key)[:8]}"), "email")
        self.distinct["email"] += 1
        if not public_host(domain) and domain.casefold() not in _COMMON:
            self.learn_host(domain, machine=False)

    def learn_secret(self, value: str) -> str:
        """A secret is replaced where it stands; one that is no ordinary word is also searched for elsewhere."""
        fake = f"secret-{self._h('secret', value)[:8]}"
        if fake not in self._pseudonyms:
            self._pseudonyms.add(fake)
            self.distinct["secret"] += 1
        if len(value) >= 5 and value.casefold() not in _COMMON and not _public_user(value):
            self._add_names({value}, fake, "secret")
        return fake

    def learn_host(self, value: str, *, machine: bool = True, labels: bool = False) -> None:
        """``machine=False`` (a URL host) keeps the first label and the DNS suffix as ordinary words;
        ``labels`` (the domain of a computer in a field) takes every label."""
        value = value.strip().strip("\\").rstrip("$")
        if "/" in value:   # a service principal name, "cifs/host.domain:445", or "host/share"
            first, second = value.split("/")[:2]
            value = second if first.casefold() in _SERVICES else first
        if _parse_ip(value) is None and value.count(":") == 1:
            value = value.split(":")[0]
        value = value.strip(".") if value != "." else value
        if _public_domain(value) or value.casefold() in self._pseudonyms:
            return
        if _parse_ip(value) is not None:
            self.learn_ip(value)
            return
        key = value.lower()
        if len(value) < 2 or key in self._names:
            return
        label = value.split(".", 1)[0]
        # one machine: "name.domain.tld", "name" and the 15-character NetBIOS form
        for known in (label.lower(), label.lower()[:15]):
            if known in self._names and self._names[known][1] == "host":
                pseudonym = self._names[known][0]
                break
        else:
            pseudonym = self._unique(lambda n: f"host-{self._h(f'host{n}', key)[:8]}")
            self.distinct["host"] += 1
        spellings = {value}
        if machine:
            if label.casefold() not in _COMMON and len(label) >= 3:
                spellings.add(label)
            if len(label) > 15:
                spellings.add(label[:15])
        if labels or any(key.endswith("." + s) for s in (*PRIVATE_SUFFIXES, *TENANT_SUFFIXES)):
            tenant = next((s for s in TENANT_SUFFIXES if key.endswith("." + s)), "")
            own = value[:-len(tenant) - 1] if tenant else value.rpartition(".")[0]
            spellings.update(p for p in own.split(".") if len(p) >= 4 and p.casefold() not in _COMMON and not p.isdigit())
        self._add_names(sorted(spellings), pseudonym, "host")
        suffix = value.partition(".")[2]
        if machine and "." in suffix and not public_host(suffix) and suffix.casefold() not in TENANT_SUFFIXES:
            self.learn_host(suffix, machine=False, labels=True)   # "corp.example-ad.local" of "name.corp.example-ad.local"

    def learn_sid(self, value: str) -> None:
        sid = value.upper()
        if _PUBLIC_SID_RE.match(sid) or sid in self._sids or sid.casefold() in self._pseudonyms:
            return
        parts = sid.split("-")
        if parts[2:4] == ["5", "21"] and len(parts) >= 7:
            head, secret, tail = parts[:4], parts[4:7], parts[7:]   # keep the RID, hide the domain
        elif len(parts) > 4:
            head, secret, tail = parts[:4], parts[4:], []
        else:
            head, secret, tail = parts[:3], parts[3:], []
        digest = self._h("sid", "-".join(secret))
        fake = [str(int(digest[i * 8 % 56:i * 8 % 56 + 8], 16) % 2**31) for i in range(len(secret))]
        pseudonym = "-".join(head + fake + tail)
        self._sids[sid] = pseudonym
        self._pseudonyms.add(pseudonym.casefold())
        self.distinct["sid"] += 1

    def learn_ip(self, value: str) -> None:
        parsed = _parse_ip(value)
        if parsed is None or _public_ip(parsed):
            return
        ip = _unmapped(parsed)
        real = ip.compressed
        if real in self._ips or real in self._pseudonyms:
            return
        if ip.version == 4:
            def make(n: int) -> str:   # 198.18.0.0/15, the benchmark range
                return str(ipaddress.IPv4Address(0xC6120000 + int(self._h(f"ip4{n}", real)[:8], 16) % 0x1FFFE + 1))
        else:
            prefix = 0xFE80 << 112 if ip.is_link_local else 0x20010DB8 << 96

            def make(n: int) -> str:
                return ipaddress.IPv6Address(prefix + int(self._h(f"ip6{n}", real)[:16], 16)).compressed
        self._ips[real] = self._unique(make)
        self.distinct["ip"] += 1

    def learn_mac(self, value: str) -> None:
        key = re.sub(r"(..)(?=.)", r"\1:", re.sub(r"[^0-9a-f]", "", value.lower()))
        if key in _NO_MAC or key in self._macs or key in self._pseudonyms:
            return
        digest = self._h("mac", key)
        fake = ":".join(["02"] + [digest[i:i + 2] for i in range(0, 10, 2)])
        self._macs[key] = fake
        self._pseudonyms.add(fake)
        self.distinct["mac"] += 1

    def learn_device(self, value: str) -> None:
        key = value.casefold()
        if key in self._devices or key in self._pseudonyms:
            return
        fake = "02" + "".join(chr(97 + int(c, 16)) for c in self._h("device", key)[:14])
        self._devices[key] = fake
        self._pseudonyms.add(fake)
        self.distinct["device-id"] += 1

    def learn_prefix(self, guid: str, where: str = "GUID") -> None:
        if guid in ("", "-"):
            return
        m = _GUID_RE.fullmatch(guid.strip("{}"))
        if not m or not m.group(2):
            raise ScrubError(f"{where}: a Sysmon GUID in an unknown form")
        key = m.group(1).lower()
        if key == "00000000":
            return
        self._guids.add(m.group(0).lower())
        if key in self._prefixes or key in self._pseudonyms:
            return
        self._prefixes[key] = self._unique(lambda n: self._h(f"guid{n}", key)[:8])
        self.verifier.forbid("prefix", key)
        self.distinct["guid-prefix"] += 1

    # ------------------------------------------------------------- learning ---
    def learn_field(self, kind: str, value: str, where: str) -> None:
        if kind in ("user", "host", "domain", "account"):
            pieces = value.split(",") if kind == "host" else [value]
            for piece in (p.strip() for whole in pieces for p in whole.split("\\")):
                if len(piece.rstrip("$")) == 1 and piece not in ("-", "."):
                    raise ScrubError(f"{where}: a one-character name cannot be replaced safely")
            self.verifier.forbid("user" if kind in ("user", "account") else "host", value)
        if kind == "user":
            self.learn_user(value)
        elif kind == "host":
            for part in value.split(","):
                self.learn_host(part, labels=True)
                if "/" in part and part.split("/")[0].casefold() not in _SERVICES:
                    self.learn_host(part.split("/")[1], labels=True)
        elif kind == "domain":
            self.learn_host(value, labels=True)
        elif kind == "account":
            domain, sep, name = value.rpartition("\\")
            if sep:
                self.learn_host(domain, labels=True)
            self.learn_user(name)
        elif kind == "home":   # "D:\homes\annsmith": the last folder is the account
            name = re.split(r"[\\/]+", value.rstrip("\\/"))[-1]
            if not (_CONSTANT_RE.match(value) or name.startswith("%")):
                self.verifier.forbid("user", name)
                self.learn_user(name)
        elif kind == "service":   # a display name is free text, and per-user services carry an id
            if len(value) >= 2 and value.lower() not in self._names:
                self.distinct["service"] += 1
                self._add_names({value}, self._unique(lambda n: f"service-{self._h(f'service{n}', value.lower())[:8]}"), "service")
        elif kind == "sid":
            if _CONSTANT_RE.match(value):
                return
            found = _SID_ANY_RE.findall(value)
            if not found or _SID_ANY_RE.sub("", value).strip(" %{},;"):
                raise ScrubError(f"{where}: a SID field holds something that is not a SID")
            for sid in found:
                self.learn_sid(sid)
                self.verifier.forbid("sid", sid)
        elif kind == "ip":
            if _CONSTANT_RE.match(value) or value.casefold() == "localhost":
                return
            parsed = _parse_ip(value)
            if parsed is None:
                raise ScrubError(f"{where}: an address field holds something that is not an address")
            self.learn_ip(value)
            self.verifier.forbid("ip", value)
            self._ip_fields.add(_unmapped(parsed).compressed)
        elif kind == "nodn":
            if not _CONSTANT_RE.match(value):
                raise ScrubError(f"{where}: a directory name or delegation target is not supported")
        elif kind == "credential":
            live = _LIVE_TARGET_RE.fullmatch(value)
            if not ((live and (live.group(1) in (None, "*") or public_host(live.group(1)))) or _CONSTANT_RE.match(value)
                    or value.casefold() in _PUBLIC_CREDENTIALS):
                raise ScrubError(f"{where}: a stored credential target of an unknown kind")

    def _learn_argument(self, kind: str, value: str, text: str = "") -> None:
        kind, value = kind.rstrip("!"), value.strip()
        if kind == "secret":
            if _is_secret(value, text):
                self.learn_secret(value)
            return
        if (len(value) < 2 or value[0] in "-/$%@*[<({" or value.casefold() in _COMMON or re.match(r"[A-Za-z]:[\\/]|\.+[\\/]", value)
                or re.fullmatch(r"\d{1,4}", value)):
            return   # an option, a variable, a path or an ordinary word; the check of the result decides about the rest
        if kind == "user":
            self.learn_user(value)
        elif not public_host(value):
            self.learn_host(value)

    def learn_text(self, text: str, depth: int = 0) -> None:
        """Identifiers recognisable by shape or by the place they stand in."""
        for m in _SID_ANY_RE.finditer(text):
            self.learn_sid(m.group(0))
        for m in _MAC_RE.finditer(text):
            self.learn_mac(m.group(0))
        for value in self._text_ips(text):
            self.learn_ip(value)
        for who, certain in _profiles(text):
            if re.search(r"~\d+(?:\.\w{1,3})?$", who):
                self._short_folders.add(who)   # after every account is known: it may be the short form of one
                continue
            if certain:
                self.learn_user(who)
                continue
            # no separator closes the folder name: take the first word, and the whole phrase as the same account
            first, *others = who.split(" ")
            alias = self.learn_user(first.strip("',;")) if first.casefold() not in PUBLIC_USERS else None
            if others:
                alias = self.learn_user(who, parts=False, alias=alias) or alias
                for word in others:
                    if word[:1].isupper() and _name_parts(word):
                        self.learn_user(word.strip("',;"), alias=alias)
        for m in _ONEDRIVE_RE.finditer(text):
            if m.group(1).strip().casefold() not in ("personal", "persönlich", "privat"):
                self.learn_host(m.group(1).strip())
        for m in _SHAREPOINT_RE.finditer(text):   # "/personal/ann_smith_corp_com"
            words = [w for w in m.group(1).split("_") if w]
            alias = self.learn_user("_".join(words[:-2]) if len(words) > 2 else words[0])
            self._add_names({m.group(1), *(w for w in words[:-1] if len(w) >= 4 and w.casefold() not in _COMMON)},
                            alias or f"user-{self._h('site', m.group(1))[:8]}", "user")
        for m in _MAIL_RE.finditer(text):
            if "." in m.group(2):
                self.learn_email(m.group(0).rstrip("."))
            else:   # "ssh ann@srv01"
                self._learn_argument("user", m.group(1))
                self._learn_argument("host", m.group(2))
        for kind, start, end in _arguments(text):
            self._learn_argument(kind, text[start:end], text)
        for pattern in (_UNC_RE, _SLASH_UNC_RE, _FQDN_RE, _DEFAULT_NAME_RE):
            for m in pattern.finditer(text):
                host = m.group(m.lastindex or 0)
                if not public_host(host) and not _LOGIN_AT_RE.search(host):
                    self.learn_host(host)
        for pattern, group in ((_URL_RE, 3), (_PUBLIC_FQDN_RE, 1)):
            for m in pattern.finditer(text):
                if m.group(group) and not public_host(m.group(group)):
                    self.learn_host(m.group(group), machine="." not in m.group(group))
        for m in _WINDOWS_LIVE_RE.finditer(text):
            self.learn_device(m.group(2))
        for _, decoded, _ in _encoded(text, depth):
            self.learn_text(decoded, depth + 1)
        plain = _unescaped(text)
        if plain != text and depth < 3:
            self.learn_text(plain, depth + 1)

    def learn_account_refs(self, texts: Iterable[str]) -> None:
        r"""``KNOWNHOST\name`` names an account; needs every host learned first."""
        hosts = [n for n, (_, category) in self._names.items() if category == "host"] or ["\0"]
        alt = "|".join(re.escape(h) for h in sorted(hosts, key=len, reverse=True))
        # not after a backslash: "\\HOST\share" names a share, not an account
        ref = re.compile(rf"(?<![A-Za-z0-9\\])(?:{alt})\\{{1,2}}([^\\/:*?\"<>|\s,;=()']+)(?![\\/])", re.I)

        def scan(text: str, depth: int) -> None:
            for m in ref.finditer(text):
                self._learn_argument("user", m.group(1).rstrip("."))
            for _, decoded, _ in _encoded(text, depth):
                scan(decoded, depth + 1)

        for text in texts:
            scan(text, 0)
        for folder in sorted(self._short_folders):
            if not any(re.fullmatch(form, folder, re.I) for form in self._patterns):
                self.learn_user(folder, parts=False)

    def _is_version(self, text: str, start: int, value: str) -> bool:
        """A dotted quad is a file version only where a file version is written, and never when it is a private address."""
        if value in self._ip_fields or _PRIVATE_QUAD_RE.fullmatch(value):
            return False
        return text in self.versions or (value in self.versions and text[:start].endswith(_VERSION_LABEL)) \
            or bool(_WINSXS_RE.search(text[max(start - 18, 0):start]))

    def _text_ips(self, text: str) -> Iterator[str]:
        for m in _IPV4_RE.finditer(text):
            if _parse_ip(m.group(0)) is not None and not self._is_version(text, m.start(), m.group(0)):
                yield m.group(0)
        for m in _PRIVATE_QUAD_RE.finditer(text):   # also "ip-10-20-30-40" and one inside a longer dotted run
            quad = re.sub(r"[-_]", ".", m.group(0))
            if _parse_ip(quad) is not None:
                yield quad
        for m in _V6_RUN_RE.finditer(text):
            found = self._v6(m)
            if found:
                yield m.group(0)[found[0]:found[1]]

    @staticmethod
    def _v6(m: re.Match) -> Optional[tuple[int, int]]:
        """The part of a run of hex groups that is an address: "mac:fe80::1" starts with a label."""
        run, start, end = m.group(0), 0, len(m.group(0))
        if run[:1] != ":" and re.match(r"\w", m.string[max(m.start() - 1, 0):m.start()]):
            start = run.index(":")
        if re.match(r"\.\d", m.string[m.end():m.end() + 2]):   # "::ffff:10.1.2.3": the IPv4 rule takes the rest
            end = run.rindex(":")
        if run[start:start + 1] == ":" and run[start:start + 2] != "::":
            start += 1
        value = run[start:end]
        # "[Type]::Add" is valid IPv6 syntax; a real address has two groups or more
        if _parse_ip(value) is None or len([g for g in value.split(":") if g]) < 2:
            return None
        return start, end

    # ------------------------------------------------------------ replacing ---
    def _count(self, category: str, replacement: str) -> str:
        self.replaced[category] += 1
        return replacement

    def text(self, text: str, depth: int = 0) -> str:
        for token in _encoded_flags(text):
            if _decode_b64(token) is None:
                raise ScrubError("an encoded command that cannot be decoded")
        for token, decoded, encoding in list(_encoded(text, depth)):
            clean = self.text(decoded, depth + 1)
            if clean != decoded:
                text = text.replace(token, self._count("encoded-command", base64.b64encode(clean.encode(encoding)).decode()))
        for start, end in reversed(_secret_spans(text)):
            if text[start:end].casefold() not in self._pseudonyms:
                text = text[:start] + self._count("secret", self.learn_secret(text[start:end])) + text[end:]

        for start, end in reversed(_glued_spans(text)):
            found = self._names.get(text[start:end].lower())
            if found:
                text = text[:start] + self._count(found[1], found[0]) + text[end:]

        def sid(m: re.Match) -> str:
            fake = self._sids.get(m.group(0).upper())
            return self._count("sid", fake) if fake else m.group(0)

        def mac(m: re.Match) -> str:
            fake = self._macs.get(re.sub(r"(..)(?=.)", r"\1:", re.sub(r"[^0-9a-f]", "", m.group(0).lower())))
            if not fake:
                return m.group(0)
            digits = iter(fake.replace(":", ""))   # keep the separators as they are written
            return self._count("mac", "".join(next(digits) if c.isalnum() else c for c in m.group(0)))

        def address(m: re.Match) -> str:
            real = re.sub(r"[-_]", ".", m.group(0))
            if _parse_ip(real) is None or real not in self._ips or self._is_version(m.string, m.start(), real):
                return m.group(0)
            separator = "." if "." in m.group(0) else "-" if "-" in m.group(0) else "_"
            return self._count("ip", self._ips[real].replace(".", separator))

        def address6(m: re.Match) -> str:
            found = self._v6(m)
            parsed = _parse_ip(m.group(0)[found[0]:found[1]]) if found else None
            real = _unmapped(parsed).compressed if parsed else ""
            if not found or real not in self._ips:
                return m.group(0)
            return m.group(0)[:found[0]] + self._count("ip", self._ips[real]) + m.group(0)[found[1]:]

        def guid(m: re.Match) -> str:
            fake = self._prefixes.get(m.group(1).lower())
            if fake is None:
                return m.group(0)
            rest = m.group(3)
            if m.group(0).lower() not in self._guids:   # the MachineGuid itself, or one no Sysmon field holds
                digits = iter(self._h("machine-guid", m.group(0).lower().replace("-", "")))
                rest = "".join(next(digits) if c.isalnum() else c for c in rest)
            new = fake + m.group(2) + rest
            return self._count("guid-prefix", new.upper() if m.group(0).isupper() else new)

        def device(m: re.Match) -> str:
            fake = self._devices.get(m.group(2).casefold())
            return m.group(1) + self._count("device-id", fake) if fake else m.group(0)

        def named(m: re.Match) -> str:
            if m.group(0).casefold() in self._pseudonyms:   # an account may be called "user" or "host"
                return m.group(0)
            found = self._names.get(m.group(0).lower())
            return self._count(found[1], found[0]) if found else m.group(0)

        if self._name_res is None:
            self._name_res = []
            ordered = sorted(self._names, key=len, reverse=True)
            # a digit or "_" may stand next to a name ("zoey2024"), but not next to a two-letter one;
            # "%5Cname", "%255Cname" and "\u005cname": the letter before the name belongs to an escape
            for names, edge in (([n for n in ordered if len(n) > 2], r"[^\W\d_]"),
                                ([n for n in ordered if len(n) == 2], r"[A-Za-z0-9]")):
                if names:
                    self._name_res.append(re.compile(
                        rf"(?:(?<!{edge})|(?<=%[0-9A-F]{{2}})|(?<=%25[0-9A-F]{{2}})|(?<=\\u00[0-9A-F]{{2}}))"
                        rf"(?:(?:user|host|secret|service)-[0-9a-f]{{8}}|(?:{'|'.join(map(re.escape, names))})(?!{edge}))", re.I))
        for form, pseudonym in self._patterns.items():
            text = re.sub(form, lambda m: self._count(pseudonym.partition("-")[0], pseudonym), text, flags=re.I)
        for pattern in self._name_res:
            text = pattern.sub(named, text)
        for pattern, replace in ((_SID_ANY_RE, sid), (_MAC_RE, mac), (_V6_RUN_RE, address6), (_IPV4_RE, address),
                                 (_PRIVATE_QUAD_RE, address), (_GUID_RE, guid), (_WINDOWS_LIVE_RE, device)):
            text = pattern.sub(replace, text)
        return text

    # -------------------------------------------------------------- verify ----
    def leftovers(self, text: str, version: str = "") -> list[str]:
        """Categories of anything identifying still in a scrubbed string: a value this run learned,
        or whatever the independent check finds suspicious."""
        hits: set[str] = set()
        self.verifier.issue(self._pseudonyms)
        low = self.verifier.blank(text).lower()
        for name, (_, category) in self._names.items():
            if name in low and (len(name) >= 5 and name not in _COMMON
                                or re.search(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])", low)):
                hits.add(category)
        hits.update(category for table, category in ((self._devices, "device-id"), (self._ips, "ip"))
                    for real in table if real in low and not (table is self._ips and self._is_version(low, low.index(real), real))
                    and re.search(rf"(?<!\d){re.escape(real)}(?!\d)", low))
        if any(form in low for real in self._macs for form in (real, real.replace(":", "-"), real.replace(":", ""))):
            hits.add("mac")
        hits.update(self.verifier.findings(text, version))
        return sorted(hits)


# --------------------------------------------------------------- records -------
def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def parse_capture(raw: bytes) -> list[tuple[int, str, str, dict]]:
    """(line number, tag, timestamp, record) for every line; any other line stops the run."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScrubError(f"the input is not UTF-8 (byte offset {exc.start})") from None
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    out = []
    for number, line in enumerate(lines, 1):
        m = _LINE_RE.match(line.rstrip("\r"))
        if not m:
            raise ScrubError(f"line {number}: not a `winevtlog: [<epoch>, {{json}}]` line")
        try:
            record = json.loads(m.group(3), object_pairs_hook=_no_duplicates)
        except ValueError:
            raise ScrubError(f"line {number}: the record is not valid JSON or repeats a key") from None
        if record.get("Channel") not in _CHANNELS:
            raise ScrubError(f"line {number}: unknown or missing Channel")
        out.append((number, m.group(1), m.group(2), record))
    if not out:
        raise ScrubError("the input holds no record")
    return out


def walk_record(record: dict, number: int) -> Iterator[tuple[str, str, str]]:
    """(kind, field path, string value) of every string in a record; unknown fields stop the run."""
    channel = record["Channel"]
    if channel == "Security":
        data_fields = _SECURITY
    elif channel == "System":
        event = record.get("EventID")
        data_fields = _SYSTEM.get(event, {}) if isinstance(event, int) else {}
    else:
        data_fields = _SYSMON

    insert_kinds = () if record.get("EventData") else _NO_DATA.get((channel, record.get("EventID", 0)), ())

    def leaf(kind: Optional[str], path: str, value: object) -> Iterator[tuple[str, str, str]]:
        where = f"line {number}, field {path}"
        if kind is None:   # also when it is empty: the field name itself would be copied unchecked
            raise UnknownEvent(f"{where}: a field this tool does not know")
        if isinstance(value, str):
            yield kind, path, value
        elif not (value is None or isinstance(value, (bool, int, float))):
            raise ScrubError(f"{where}: unexpected nested value")
        elif kind != "text" and value is not None:
            raise ScrubError(f"{where}: a name, SID or address field holds a number")

    for key, value in record.items():
        kind = _TOP.get(key)
        if kind == "data" and isinstance(value, dict):
            for name, item in value.items():
                yield from leaf(data_fields.get(name), f"EventData.{_safe_name(name)}", item)
        elif kind == "inserts" and isinstance(value, list):
            for index, item in enumerate(value):
                yield from leaf(insert_kinds[index] if index < len(insert_kinds) else "text", f"StringInserts[{index}]", item)
        elif kind in ("data", "inserts"):
            if value is not None:
                raise ScrubError(f"line {number}, field {key}: unexpected type")
        else:
            yield from leaf(kind, _safe_name(key), value)


_NAME_LABEL_RE = re.compile(r"user|account|domain|computer|host|server|login|workstation|address"
                            r"|benutzer|konto|rechner|arbeitsstation|adress", re.I)


def check_structure(record: dict, number: int, words: PublicWords) -> None:
    """Windows builds StringInserts and Message from the EventData values. A value that is in no
    EventData field was never classified, so the run stops."""
    def norm(value: object) -> str:
        return str(value).strip().rstrip(".").casefold()

    data, inserts, message = record.get("EventData"), record.get("StringInserts") or [], record.get("Message") or ""
    if not data:
        kinds = _NO_DATA.get((record["Channel"], record.get("EventID", 0)))
        if kinds is None and (any(i not in (None, "", "-") for i in inserts) or message.strip()):
            raise UnknownEvent(f"line {number}: text in a record without EventData, of an event this tool does not know")
        if kinds is not None and len(inserts) > len(kinds):
            raise ScrubError(f"line {number}, field StringInserts: more values than this event has")
        if kinds is not None and any(kind == "text" and not re.fullmatch(r"(?:%%)?\d*", str(item or ""))
                                     for kind, item in zip(kinds, inserts)):
            raise ScrubError(f"line {number}, field StringInserts: text where this event has an error number")
        data, inserts = {str(n): v for n, v in enumerate(inserts)}, []   # for the rows of the Message
    whole = [str(v) for v in data.values() if v is not None]
    known = {norm(v) for v in whole} | {norm(row) for v in whole for row in v.splitlines()} | {"", "-"}
    for index, item in enumerate(inserts):
        if item is not None and norm(item) not in known:
            raise ScrubError(f"line {number}, field StringInserts[{index}]: a value that is in no EventData field")
    # "%%1833" is written out in the message language, so as many short values may differ
    translated = sum(len(re.findall(r"%%\d+", v)) for v in whole)
    for row in message.splitlines():
        m = re.match(r"\s*([^:\t]{2,60}):[ \t]+(.*\S)", row)
        if not m or norm(m.group(2)) in known or re.fullmatch(r"<[^<>]*>", m.group(2)):
            continue
        named = _NAME_LABEL_RE.search(m.group(1)) and norm(m.group(2)) not in ("yes", "no", "ja", "nein")
        if named or len(m.group(2).split()) <= 6:
            translated -= 1
            if named or translated < 0 or words.unknown(m.group(2)):   # Windows translates "%%1833" into words of its own
                raise ScrubError(f"line {number}, field Message: a value that is in no EventData field")


def scrub_capture(raw: bytes, scrubber: Scrubber) -> tuple[bytes, dict]:
    """The scrubbed capture and its counts, or ScrubError. Touches no file."""
    records = parse_capture(raw)
    strings: dict[str, None] = {}   # every distinct string, in input order
    fields: list[tuple[str, str, str]] = []
    events: collections.Counter = collections.Counter()
    refused: dict[str, list[str]] = {}
    for number, _, _, record in records:
        event = record.get("EventID")
        name = f"{record['Channel']} {event if isinstance(event, int) else '?'}"
        try:
            for _ in walk_record(record, number):
                pass
            check_structure(record, number, scrubber.words)
        except UnknownEvent as exc:
            refused.setdefault(name, []).append(str(exc))
            continue
        events[name] += 1
        sysmon = record["Channel"].startswith("Microsoft-Windows-Sysmon")
        for kind, path, value in walk_record(record, number):
            # a message is learned, replaced and checked row by row: most rows repeat, and no rule spans two rows
            strings.update(dict.fromkeys(value.splitlines() if path == "Message" else [value]))
            if kind not in ("text", "inserts"):
                fields.append((kind, f"line {number}, field {path}", value))
            if path == "EventData.FileVersion":
                scrubber.versions.add(value)
            if sysmon and path in ("EventData.ProcessGuid", "EventData.ParentProcessGuid", "EventData.LogonGuid"):
                scrubber.learn_prefix(value, f"line {number}, field {path}")
    if refused:
        rows = [f"{name}: {len(found)} records, the first at {found[0]}" for name, found in sorted(refused.items())]
        raise ScrubError(f"{len(refused)} event types this tool cannot read\n  " + "\n  ".join(rows))

    # Hosts first and the longest name first, so "HOST$", "HOST\name" and the NetBIOS form are one machine.
    # Names with a letter the shipper mangled come last, so they find the account they belong to.
    seen: set[tuple[str, str]] = set()
    for kind, where, value in sorted(fields, key=lambda f: (f[0] != "host", bool(re.search("[\ue000-\uf8ff\ufffd?]", f[2])),
                                                            -len(f[2]) if f[0] == "host" else 0)):
        if (kind, value) not in seen:
            seen.add((kind, value))
            scrubber.learn_field(kind, value, where)
    for value in strings:
        scrubber.learn_text(value)
    scrubber.learn_account_refs(strings)

    cache: dict[tuple[str, str], tuple[str, collections.Counter, list[str]]] = {}

    def clean_value(node: object, where: str, version: str) -> object:
        if isinstance(node, dict):
            return {k: clean_value(v, f"{where}.{_safe_name(k)}" if "field" in where else f"{where}, field {_safe_name(k)}", version)
                    for k, v in node.items()}
        if isinstance(node, list):
            return [clean_value(v, f"{where}[{i}]", version) for i, v in enumerate(node)]
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            if scrubber.leftovers(str(node)):
                raise ScrubError(f"{where}: a number is a known identifier")
            return node
        if not isinstance(node, str):
            return node
        if where.endswith("field Message") and re.search(r"[\r\n]", node):
            return "".join(str(clean_value(row, where, version)) if row.strip() else row for row in re.split(r"([\r\n]+)", node))
        key = (node, version if version and version in node else "")
        if key not in cache:
            before = scrubber.replaced.copy()
            clean = scrubber.text(node)
            cache[key] = (clean, scrubber.replaced - before, scrubber.leftovers(clean, key[1]))
        else:
            scrubber.replaced.update(cache[key][1])
        clean, _, hits = cache[key]
        if hits:
            raise ScrubError(f"{where}: still identifying after scrubbing ({', '.join(hits)})")
        return clean

    out_lines, cleaned = [], []
    for number, tag, stamp, record in records:
        version = (record.get("EventData") or {}).get("FileVersion")
        clean_record = clean_value(record, f"line {number}", version if isinstance(version, str) else "")
        cleaned.append(clean_record)
        body = json.dumps(clean_record, ensure_ascii=False, separators=(",", ":"))
        out_lines.append(f"{tag}: [{stamp}, {body}]")
    newline = "\r\n" if b"\r\n" in raw else "\n"
    try:
        payload = (newline.join(out_lines) + newline).encode("utf-8")
    except UnicodeEncodeError:
        raise ScrubError("a record holds a lone surrogate and cannot be written") from None
    scrubber.verifier.issue(scrubber._pseudonyms)
    unknown = collections.Counter(pair for record in cleaned for pair in scrubber.words.of_record(record))
    found = scrubber.distinct - scrubber.given
    return payload, {"records": len(records), "events": dict(sorted(events.items())),
                     "distinct": dict(sorted(found.items())), "given": dict(sorted(scrubber.given.items())),
                     "replaced": dict(sorted(scrubber.replaced.items())),
                     "unknown": unknown, "shapes": render_shapes(cleaned)}


# ----------------------------------------------------------- review list -------
def render_words(unknown: collections.Counter) -> list[str]:
    """Every word that is on no public list, as it is written: nothing here is folded or cut."""
    fields: dict[str, set[str]] = {}
    counts: collections.Counter = collections.Counter()
    for (field, word), count in unknown.items():
        fields.setdefault(word, set()).add(field)
        counts[word] += count
    lines = [f"== Words to check: {len(counts)} ==",
             "Not public words and not pseudonyms of this run. A name, a company, a place or a password here is a leak:",
             "run the scrubber again with --user or --host for it, or do not share the output.", "count\tword\tfields"]
    return lines + [f"{counts[w]}\t{w}\t{', '.join(sorted(fields[w]))}" for w in sorted(counts, key=lambda w: (w.casefold(), w))]


def render_review(stats: dict, output_digest: str, out_dir: Path) -> str:
    return "\n".join([
        f"PRIVATE. This file can hold names and passwords. Share {OUT_RECORDS} only, never this file or its folder.", "",
        *render_words(stats["unknown"]), "", *stats["shapes"],
        "== When every line above has been read and is harmless ==",
        f'python tools/scrub_capture.py --clear "{out_dir}" --sha256 {output_digest}', ""])


def _shape(text: str, depth: int = 0) -> str:
    """The text with everything that varies from record to record folded, so equal commands count as one."""
    for token, decoded, _ in list(_encoded(text, depth)) if depth < 3 else []:
        text = text.replace(token, f"<base64: {_shape(decoded, depth + 1)}>")
    for pattern, replacement in (
            (r"\b(user|host|secret|service)-[0-9a-f]{8}(?![0-9A-Za-z])", r"<\1>"),
            (r"198([._-])1[89]\1\d+\1\d+|(?:fe80:|2001:db8:)[0-9a-f:]+", "<ip>"),
            (r"\b02[a-p]{14}\b", "<device>"), (r"\b02([-:. _])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}\b", "<mac>"),
            (r"\b02[0-9a-fA-F]{2}([.:-])[0-9a-fA-F]{4}\1[0-9a-fA-F]{4}\b|\b02[0-9a-fA-F]{4}[:-][0-9a-fA-F]{6}\b", "<mac>"),
            (r"\{?[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?", "<guid>"),
            (r"0x[0-9A-Fa-f]+", "<hex>"), (r"(?<![0-9A-Za-z])(?=[A-Fa-f]*\d)[0-9A-Fa-f]{8,}(?![0-9A-Za-z])", "<hex>"), (r"\d+", "#"),
            (r"\s*[\r\n]+\s*", " <newline> ")):
        text = re.sub(pattern, replacement, text)
    return text.strip()


def render_shapes(records: list) -> list[str]:
    """Every distinct shape of the scrubbed records: command lines, message rows, other values."""
    commands: collections.Counter = collections.Counter()
    rows: collections.Counter = collections.Counter()
    values: collections.Counter = collections.Counter()
    for record in records:
        data = record.get("EventData") or {}
        for name, value in data.items():
            if isinstance(value, str) and value:
                if name.endswith("CommandLine"):
                    commands[("", _shape(value))] += 1
                else:
                    values[(name, _shape(value))] += 1
        for name, value in record.items():
            if isinstance(value, str) and name not in ("Message", "TimeCreated"):
                values[(name, _shape(value))] += 1
        if not data:
            for value in record.get("StringInserts") or []:
                values[("StringInserts", _shape(str(value)))] += 1
        message = record.get("Message") or ""
        for value in sorted((v for v in data.values() if isinstance(v, str) and len(v) > 3), key=len, reverse=True):
            message = message.replace(value, "<value>")
        event = f"{record['Channel'].rpartition('/')[0].rpartition('-')[2] or record['Channel']} {record.get('EventID')}"
        for row in message.splitlines():
            if row.strip():
                rows[(event, _shape(row))] += 1
    lines = ["The words above in context. Here numbers, ids and pseudonyms are folded (#, <hex>, <guid>, <user>, <host>, <secret>)",
             "and base64 is decoded, so this part alone does not show everything.", ""]
    for title, table in (("Command lines", commands), ("Message rows (<value> is a field value)", rows),
                         ("Other field values", values)):
        lines += [f"== {title}: {len(table)} distinct ==", "count\tshape"]
        ordered = sorted(table.items(), key=lambda kv: (kv[0][0], -kv[1], kv[0][1]))
        lines += [f"{count}\t{': '.join(p for p in key if p)}" for key, count in ordered]
        lines.append("")
    return lines


# ---------------------------------------------------------------- output -------
def _git(folder: Path, *args: str) -> subprocess.CompletedProcess:
    redirects = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR")
    env = {k: v for k, v in os.environ.items() if k not in redirects}
    return subprocess.run(["git", "-C", str(folder), *args], capture_output=True, text=True, env=env)


# a temp folder can hold tens of thousands of folders; there, only the ones named like a repository are opened
_MANY_FOLDERS = 2000


def _linked_work_trees(target: Path) -> Iterator[tuple[Path, Path]]:
    """(git folder, work tree) of repositories whose ``core.worktree`` or environment puts the work tree
    elsewhere: that work tree has no ``.git`` in it. Looks at the folders beside each parent of the
    target, at the current folder and at this script's repository."""
    folders = dict.fromkeys((*target.parents, Path.cwd(), *Path.cwd().parents, Path(__file__).resolve().parent.parent))
    candidates = [Path(p) for p in (os.environ.get("GIT_DIR"),) if p] + [f / ".git" for f in folders]
    for folder in folders:
        try:
            with os.scandir(folder) as entries:
                children = [e for e in entries if e.is_dir()]
        except OSError:
            continue
        for child in children:
            # a bare repository by the usual names ("dotfiles.git", ".dotfiles"), or a normal one beside the target
            if child.name.endswith(".git") or child.name.startswith("."):
                candidates.append(Path(child.path))
            if len(children) <= _MANY_FOLDERS:
                candidates.append(Path(child.path, ".git"))
    for git_dir in dict.fromkeys(candidates):
        try:
            text = Path(git_dir, "config").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = re.search(r"^\s*worktree\s*=\s*\"?([^\"\r\n#;]+)", text, re.M | re.I)
        if m:
            yield git_dir, Path(os.path.normpath(git_dir / m.group(1).strip().replace("\\\\", "\\")))
    if os.environ.get("GIT_WORK_TREE"):
        yield Path(os.environ.get("GIT_DIR", ".git")), Path(os.environ["GIT_WORK_TREE"]).resolve()


def ensure_safe_target(path: Path) -> None:
    """Refuse a path inside a git work tree unless that repository ignores it."""
    target = path.resolve()
    refusal = ScrubError(f"refusing to write {path.name}: the target is in a git work tree and not git-ignored")
    if any(part.casefold() == ".git" for part in target.parts):
        raise ScrubError("refusing to write inside a .git folder")
    repo = next((d for d in target.parents if (d / ".git").exists()), None)
    if repo is not None:
        try:
            if _git(repo, "check-ignore", "-q", "--", str(target)).returncode != 0:
                raise refusal
        except OSError:
            raise refusal from None


def ensure_no_linked_work_tree(out: Path) -> None:
    """Refuse a folder that another repository claims as its work tree, ignored or not."""
    target = out.resolve()
    own = {d for d in (target, *target.parents) if (d / ".git").exists()}   # checked by ensure_safe_target
    for _, tree in _linked_work_trees(target / OUT_RECORDS):
        if tree.resolve() in (target, *target.parents) and tree.resolve() not in own:
            raise ScrubError("refusing to write: the target is the work tree of a repository that lies elsewhere (core.worktree)")


def render_report(stats: dict, input_digest: str, output_digest: str) -> str:
    words = len({word for _, word in stats["unknown"]})
    lines = ["# Scrub report", "",
             "Counts only. No original value is in this file, and the pseudonym key was not saved.", "",
             f"- Records: {stats['records']}",
             f"- Input SHA-256: `{input_digest}`",
             f"- Output SHA-256 (`{OUT_RECORDS}`): `{output_digest}`",
             *([f"- **NOT CLEARED FOR PUBLICATION: {words} words to review.** They are on no list of public words.",
                f"  Read them in `{OUT_REVIEW}`, in the private folder beside this one. `{OUT_CLEARED}` appears here after that."]
               if words else ["- Words to review: none. Every word is a public word or a pseudonym of this run."]), "",
             "## Identifiers", "",
             "Distinct values found in the capture, and how many places were rewritten "
             "(one value usually sits in several fields and in the message text).", "",
             "| Category | Distinct in capture | Replacements |", "|---|---:|---:|"]
    for category in sorted(set(stats["distinct"]) | set(stats["replaced"])):
        lines.append(f"| {category} | {stats['distinct'].get(category, 0)} | {stats['replaced'].get(category, 0)} |")
    given = ", ".join(f"{n} {c}" for c, n in stats["given"].items()) or "none"
    lines += ["", f"Also searched for, from the command line and the scrubbing machine: {given}.", "",
              "## Records per channel and EventID", "", "| Channel and EventID | Records |", "|---|---:|"]
    lines += [f"| {name} | {count} |" for name, count in stats["events"].items()]
    lines += ["", "## What can still be in the output", ""]
    lines += [*(f"- {row}" for row in NOT_COVERED), ""]
    return "\n".join(lines)


def private_folder(out_dir: Path) -> Path:
    """Where the review list goes: beside the output folder, so that nobody shares it with the folder."""
    out = out_dir.resolve()
    return out.with_name(out.name + PRIVATE_SUFFIX)


def write_output(targets: dict[Path, bytes]) -> None:
    for target in targets:
        if target.exists():
            raise ScrubError(f"{target.name} already exists in the output folder; choose a new folder")
    written: list[Path] = []
    try:
        for target, data in targets.items():
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "xb") as handle:
                written.append(target)
                handle.write(data)
    except BaseException:
        for target in written:
            target.unlink(missing_ok=True)
        raise


def clear(out_dir: Path, digest: str) -> str:
    """Note in the output folder that somebody ran this command with the digest of exactly this output."""
    real = hashlib.sha256((out_dir / OUT_RECORDS).read_bytes()).hexdigest()
    note = out_dir / OUT_CLEARED
    if note.exists() and real not in note.read_text(encoding="utf-8", errors="replace"):
        note.unlink()
        raise ScrubError(f"not cleared: {OUT_RECORDS} has changed since it was cleared, so {OUT_CLEARED} was removed")
    review = (private_folder(out_dir) / OUT_REVIEW).read_text(encoding="utf-8")
    if digest.strip().lower() != real or f"--sha256 {real}\n" not in review:
        raise ScrubError(f"not cleared: the digest, {OUT_RECORDS} and {OUT_REVIEW} do not belong together")
    words = re.search(r"^== Words to check: (\d+) ==$", review, re.M)
    text = (f"Cleared for publication: {OUT_RECORDS} with SHA-256 {real}\n"
            f"Somebody ran --clear with this digest. The review list of this output has {words.group(1) if words else '?'} words.\n"
            "This tool cannot know whether anybody has read them.\n")
    if not note.exists():
        write_output({note: text.encode("utf-8")})
    return text


def local_identifiers() -> tuple[list[str], list[str]]:
    """This machine's account and computer names: they must not survive either."""
    users = [os.environ.get("USERNAME") or os.environ.get("USER") or ""]
    profile = os.environ.get("USERPROFILE") or os.environ.get("HOME") or ""
    users.append(re.split(r"[\\/]", profile.rstrip("\\/"))[-1])
    hosts = [os.environ.get("COMPUTERNAME") or "", os.environ.get("USERDOMAIN") or ""]
    # "user" or "admin" as this machine's account would rewrite every command that uses the word
    return ([u for u in users if u and u.casefold() not in GENERIC | {"root", "runner"}],
            [h for h in hosts if h and h.casefold() not in GENERIC])


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--in", dest="source", type=Path, help="Fluent Bit out_file capture")
    ap.add_argument("--out", type=Path, help="output folder (outside the repo or git-ignored)")
    ap.add_argument("--clear", type=Path, metavar="FOLDER", help="after reading the review list: mark this output folder as cleared")
    ap.add_argument("--sha256", default="", help="with --clear: the digest at the end of the review list")
    ap.add_argument("--user", action="append", default=[], help="another account name to remove (repeatable)")
    ap.add_argument("--host", action="append", default=[], help="another computer name to remove (repeatable)")
    ap.add_argument("--no-local-identifiers", action="store_true",
                    help="do not treat this machine's user and computer name as identifiers")
    args = ap.parse_args(argv)
    if not args.clear and not (args.source and args.out):
        ap.error("--in and --out are needed (or --clear and --sha256)")
    try:
        if args.clear:
            print(clear(args.clear, args.sha256), end="")
            return 0
        private = private_folder(args.out)
        for target in (args.out / OUT_RECORDS, args.out / OUT_REPORT, private / OUT_REVIEW):
            ensure_safe_target(target)
        for folder in (args.out, private):
            ensure_no_linked_work_tree(folder)
        if (args.out / OUT_CLEARED).exists():   # it belongs to another output
            raise ScrubError(f"the output folder holds {OUT_CLEARED} of an earlier output; choose a new folder")
        users, hosts = ([], []) if args.no_local_identifiers else local_identifiers()
        raw = args.source.read_bytes()
        payload, stats = scrub_capture(raw, Scrubber(users + args.user, hosts + args.host))
        digest = hashlib.sha256(payload).hexdigest()
        write_output({args.out / OUT_RECORDS: payload,
                      args.out / OUT_REPORT: render_report(stats, hashlib.sha256(raw).hexdigest(), digest).encode("utf-8"),
                      private / OUT_REVIEW: render_review(stats, digest, args.out).encode("utf-8")})
    except ScrubError as exc:
        print(f"refused, nothing written: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:   # a traceback or an exception text could quote a record
        print(f"error, nothing written: {type(exc).__name__}", file=sys.stderr)
        return 2
    print(f"wrote {stats['records']} records and {OUT_REPORT} to {args.out}")
    words = len({word for _, word in stats["unknown"]})
    if not words:
        return 0
    print(f"NOT CLEARED FOR PUBLICATION: {words} words to review in {private / OUT_REVIEW}\n"
          f"That file is private: it can hold names and passwords. The command that clears the output is at its end.", file=sys.stderr)
    return 3


if __name__ == "__main__":
    sys.exit(main())
