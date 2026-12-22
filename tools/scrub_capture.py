#!/usr/bin/env python3
"""Scrub a Windows lab capture (Fluent Bit ``out_file`` text) before anyone reviews it for sharing.

    python tools/scrub_capture.py --in <capture>/records.ndjson --out <folder outside the repo>

Input lines look like ``winevtlog.0: [<epoch>, {json}]``. The output folder gets
``records.ndjson`` (same line shape) and ``SCRUB-REPORT.md`` (counts only, no
original value). Computer and domain names, user names (also their 8.3 and slug
forms), SIDs that are not Windows constants, profile paths, MAC and IP addresses,
e-mail addresses, Windows Live device ids and the machine prefix of Sysmon GUIDs
become pseudonyms. Base64 command text is decoded, scrubbed and encoded again.
The pseudonyms are HMAC-SHA256 under a random key that lives only in this
process, so one run is consistent and two runs cannot be joined.

The user name, profile folder and computer name of the machine that runs the
scrubber count as known identifiers too (``--no-local-identifiers`` turns that
off); ``--user`` and ``--host`` add more.

Fail closed. Nothing is written when a line does not parse, when a field this
tool does not know holds a value, when a name or address field holds a shape it
cannot read, or when the verify pass still finds a learned identifier or an
identifier pattern. Error messages name the line, field and category, never the
value. An output folder inside a git work tree is refused unless git ignores it.

What it cannot find: an identifier that appears only in free text in a shape no
pattern here covers (a bare host name in a command, a name hidden by an encoding
other than base64). The owner reads the output before any of it is shared.

Exit codes: 0 written, 1 refused (nothing written), 2 usage or unexpected error.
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
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional, Union

sys.path.insert(0, str(Path(__file__).resolve().parent))
from alert_labeller import _EMAIL_RE, _MAC_RE, _V6_RE, _is_v6  # noqa: E402

OUT_RECORDS = "records.ndjson"
OUT_REPORT = "SCRUB-REPORT.md"

_LINE_RE = re.compile(r"^(winevtlog(?:\.\d+)?): \[(\d+(?:\.\d+)?), (\{.*\})\]$")
_CHANNELS = ("Security", "System", "Microsoft-Windows-Sysmon/Operational")

# --------------------------------------------------------------- schema --------
# Every field this tool accepts, with the kind that says what it may hold. A field
# that is not listed stops the run unless it is empty, "-", null or a boolean.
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
    **_kinds("text", """AccountExpires AuthenticationPackageName CallerProcessId CallerProcessName ClientProcessId
        CommandLine CountOfCredentialsReturned Dummy ElevatedToken FailureReason HomeDirectory HomePath
        ImpersonationLevel IpPort KeyLength LmPackageName LogonGuid LogonHours LogonProcessName LogonType
        NewProcessId NewProcessName NewUacValue OldUacValue ParentProcessName PasswordLastSet PrimaryGroupId
        PrivilegeList ProcessCreationTime ProcessId ProcessName ProfilePath ReadOperation RemoteCredentialGuard
        RestrictedAdminMode ReturnCode ScriptPath Status SubStatus SubjectLogonId TargetLinkedLogonId
        TargetLogonGuid TargetLogonId TokenElevationType TransmittedServices Type UserAccountControl
        UserParameters VirtualAccount"""),
}
# System events carry positional paramN names, so they are listed per EventID.
_SYSTEM = {
    10016: {**_kinds("text", "param1 param2 param3 param4 param5 param9 param10 param11"),
            "param6": "domain", "param7": "user", "param8": "sid"},
}
_KNOWN_KEYS = frozenset(_TOP) | frozenset(_SYSMON) | frozenset(_SECURITY) | frozenset(k for d in _SYSTEM.values() for k in d)

# ------------------------------------------------------- public constants ------
_PUBLIC_USERS = frozenset(s.casefold() for s in (
    "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "Lokaler Dienst", "Netzwerkdienst",
    "ANONYMOUS-ANMELDUNG", "Administrator", "Administrators", "Administratoren", "Guest", "Guests", "Gast",
    "DefaultAccount", "defaultuser0", "Users", "Benutzer", "None", "Kein", "Backup Operators",
    "Sicherungs-Operatoren", "ContainerAdministrator", "ContainerUser", "TrustedInstaller", "Everyone",
    "LocalSystem", "Public", "Default", "Default User", "All Users", "Shared"))
_PUBLIC_DOMAINS = frozenset(s.casefold() for s in (
    "WORKGROUP", "NT AUTHORITY", "NT-AUTORITÄT", "NT SERVICE", "NT VIRTUAL MACHINE", "Builtin", "VORDEFINIERT",
    "Window Manager", "Font Driver Host", "User Manager", "localhost", "."))
# Fluent Bit mangles the umlaut of "NT-AUTORITÄT" into other code points.
_MANGLED_AUTHORITY_RE = re.compile(r"^NT.?AUTORIT.{0,2}T$", re.I)
_VIRTUAL_ACCOUNT_RE = re.compile(r"^(?:DWM|UMFD)-\d+$", re.I)
_CONSTANT_RE = re.compile(r"^(?:-|%%\d+|%\{S-[\d-]+\}|NULL SID)?$")
# Names too common to search for inside other words; they are matched as whole words only.
_GENERIC = frozenset(("user", "host", "admin", "test", "lab", "local", "service", "system", "account", "default",
                      "public", "owner", "guest", "work", "home", "utility"))
_PUBLIC_URL_SUFFIXES = ("microsoft.com", "windows.com", "windows.net", "w3.org", "example.com", "example.org",
                        "example.net")
_NO_MAC = ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")

_PUBLIC_SID_RE = re.compile(
    r"^S-1-(?:0-0|1-0|2-[01]|3-\d+|5-(?:\d|1\d|20)|5-32-\d+|5-64-\d+|5-80-0|5-90-0(?:-\d+)?|5-93-2-[12]"
    r"|5-96-0(?:-\d+)?|5-113|5-114|16-\d+)$", re.I)
_SID_ANY_RE = re.compile(r"(?<![A-Za-z0-9-])S-1-\d+(?:-\d+)+(?![\d-])", re.I)   # also after "_"
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_GUID_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{8})(-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})"
                      r"(?![0-9A-Fa-f])")
_WINDOWS_LIVE_RE = re.compile(r"(WindowsLive:\((?:cert|token)\):name=)([A-Za-z0-9_-]+)", re.I)
_PUBLIC_CREDENTIALS = frozenset(("windowslive:target=virtualapp/didlogical",))
_UNC_RE = re.compile(r"(?<![\\\w:.%])\\\\(?![?.]\\)([A-Za-z0-9][A-Za-z0-9_.-]*)")
_URL_RE = re.compile(r"\b(?:https?|ftp|ldaps?|smb|wss?)://(?:[^/\s\"'@]*@)?([A-Za-z0-9._-]+)", re.I)
# Like alert_labeller's, but any number of separators: a path quoted twice has four backslashes.
_PROFILE_RE = re.compile(
    r"((?:[A-Za-z]:)?[\\/]+Users[\\/]+|/home/)"
    r"([^\\/\s\"':*?<>|,;](?:[^\\/\"':*?<>|,;\r\n]{0,62}[^\\/\s\"':*?<>|,;])?(?=[\\/\"'\r\n]|$)"
    r"|[^\\/\s\"':*?<>|,;]+)", re.I)
_URL_PROFILE_RE = re.compile(r"(?:%5C|%2F)Users(?:%5C|%2F)+((?:(?!%5C|%2F)[^\\/\s\"'&?#])+)", re.I)
# a computer named as an argument: PowerShell -ComputerName, wmic /node:, /computer:
_HOST_ARG_RE = re.compile(r"(?:(?<![\w-])-(?:ComputerName|Server)[ \t:]+|/(?:node|computer):)[\"']?"
                          r"(?![%$\-.(@{\\])([A-Za-z0-9][A-Za-z0-9_.-]*)", re.I)
# [ \t], not \s: "net user" at the end of a Message line must not swallow the next label.
_USER_ARG_RE = re.compile(r"(?:/user:|[ \t]-(?:user|username)[ \t]+)[\"']?((?:[^\\/\s\"'*?]+\\)?[^\\/\s\"'*?]+)", re.I)
_NET_USER_RE = re.compile(r"\bnet1?(?:\.exe)?[\"']?[ \t]+user[ \t]+(?![/\-*%$])([^\s\"'/\\]+)", re.I)
_SLUG_PROFILE_RE = re.compile(r"(?<![A-Za-z])[A-Za-z]--Users-")
_ENCODED_FLAG_RE = re.compile(r"(?<![\w-])[-/](e[a-z]{0,13})[ \t]+[\"']?([A-Za-z0-9+/]{8,}={0,2})", re.I)
_VERSION_LABEL = "FileVersion: "   # how a Sysmon message writes the FileVersion field
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")

_IP = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


class ScrubError(Exception):
    """The run stops and nothing is written. The message never holds a value."""


def _safe_name(key: str) -> str:
    return key if re.fullmatch(r"[A-Za-z0-9_]{1,40}", key) else "<unprintable>"


def _public_user(value: str) -> bool:
    return bool(_CONSTANT_RE.match(value) or value.casefold() in _PUBLIC_USERS or _VIRTUAL_ACCOUNT_RE.match(value))


def _public_domain(value: str) -> bool:
    return bool(_CONSTANT_RE.match(value) or value.casefold() in _PUBLIC_DOMAINS or _MANGLED_AUTHORITY_RE.match(value))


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
        # multicast group addresses and the netmask / broadcast shapes
        return ip.is_multicast or str(ip).startswith("255.")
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
    if not re.search(r"powershell|pwsh", text, re.I):
        return
    for m in _ENCODED_FLAG_RE.finditer(text):
        flag = m.group(1).lower()
        if flag == "ec" or "encodedcommand".startswith(flag):
            yield m.group(2)


def _encoded(text: str, depth: int) -> Iterator[tuple[str, str, str]]:
    """(token, decoded text, encoding) of every base64 run that holds text."""
    for token in dict.fromkeys([*(m.group(0) for m in _B64_RE.finditer(text)), *_encoded_flags(text)]):
        decoded = _decode_b64(token)
        if decoded:
            if depth >= 3:
                raise ScrubError("base64 nested more than three deep")
            yield token, decoded[0], decoded[1]


def _profiles(text: str) -> Iterator[tuple[str, str]]:
    """(folder name, what follows it) for every Windows, POSIX or URL-encoded profile path."""
    for m in _URL_PROFILE_RE.finditer(text):
        yield m.group(1), "/"
    for m in _PROFILE_RE.finditer(text):
        # "...\SAM\Domains\Account\Users\Names" is a registry key, not a profile folder
        if m.group(1)[1:2] != ":" and text[max(m.start() - 8, 0):m.start()].casefold() == "\\account":
            continue
        who = m.group(2)
        if not who.startswith(("%", "$", "{", "<")):
            yield who, text[m.end():m.end() + 1]


def _name_variants(value: str) -> set[str]:
    """The spellings Windows and tools give one account: joined, slugged, URL-encoded."""
    out = {value}
    parts = [p for p in re.split(r"[ ._-]+", value) if p]
    if len(parts) > 1:
        out.update(sep.join(parts) for sep in ("", " ", "-", "_", ".", "%20", "+"))
        out.update(p for p in parts if len(p) >= 4 and p.casefold() not in _GENERIC)
    return out


def _short_name_re(value: str) -> Optional[str]:
    """8.3 form: first six usable characters (or two plus a hash) and ~N."""
    stem = re.sub(r"[^A-Za-z0-9_$!#%&'()@^`{}-]", "", value)
    if len(stem) < 3 or (len(value) <= 8 and stem == value):
        return None
    return rf"(?<![A-Za-z0-9])(?:{re.escape(stem[:6])}|{re.escape(stem[:2])}[0-9A-F]{{4}})~\d+"


def _address_re(address: str) -> str:
    """A learned address wherever it stands, also where the shape rules do not look
    ("log_10.1.2.3_", "fe80::1.", "addr:fe80::1")."""
    before = r"(?<![0-9a-f.])" if ":" in address else r"(?<![\d.])"
    return rf"{before}{re.escape(address)}(?![0-9a-f:]|\.\d)"


def _whole_word(word: str) -> str:
    return rf"(?<![A-Za-z0-9]){re.escape(word)}(?![A-Za-z0-9])"


class Scrubber:
    """One capture, one random key: learn every identifier, then replace, then verify."""

    def __init__(self, extra_users: Iterable[str] = (), extra_hosts: Iterable[str] = (), key: Optional[bytes] = None):
        self._key = key if key is not None else secrets.token_bytes(32)
        self.distinct: collections.Counter = collections.Counter()
        self.replaced: collections.Counter = collections.Counter()
        self._names: dict[str, tuple[str, str]] = {}   # casefolded spelling -> (pseudonym, category)
        self._sids: dict[str, str] = {}
        self._ips: dict[str, str] = {}
        self._macs: dict[str, str] = {}
        self._devices: dict[str, str] = {}
        self._prefixes: dict[str, str] = {}
        self._short: dict[str, str] = {}   # 8.3 regex -> pseudonym
        self._pseudonyms: set[str] = set()
        self.versions: set[str] = set()    # whole FileVersion values: their quads are not addresses
        self._ip_fields: set[str] = set()
        self._name_re: Optional[re.Pattern] = None
        for host in extra_hosts:
            self.learn_host(host)
        for user in extra_users:
            self.learn_user(user)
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

    def _add_names(self, spellings: set[str], pseudonym: str, category: str) -> None:
        for s in spellings:
            key = s.casefold()
            if len(s) >= 2 and key not in self._names and key not in self._pseudonyms:
                self._names[key] = (pseudonym, category)
                self._name_re = None

    def learn_user(self, value: str) -> None:
        value = value.strip()
        if _public_user(value):
            return
        if _SID_ANY_RE.fullmatch(value):
            self.learn_sid(value)
            return
        if "\\" in value:
            domain, _, name = value.rpartition("\\")
            self.learn_host(domain)
            self.learn_user(name)
            return
        if value.endswith("$"):
            self.learn_host(value[:-1])
            return
        if "@" in value:
            self.learn_email(value)
            return
        key = value.casefold()
        if len(value) < 2 or key in self._names or key in self._pseudonyms:
            return
        pseudonym = self._unique(lambda n: f"user-{self._h(f'user{n}', key)[:8]}")
        self.distinct["user"] += 1
        self._add_names(_name_variants(value), pseudonym, "user")
        short = _short_name_re(value)
        if short:
            self._short[short] = pseudonym

    def learn_email(self, value: str) -> None:
        key = value.casefold()
        if key in self._names:
            return
        pseudonym = self._unique(lambda n: f"user-{self._h(f'email{n}', key)[:8]}")
        self.distinct["email"] += 1
        self._add_names({value}, pseudonym, "email")

    def learn_host(self, value: str, *, machine: bool = True) -> None:
        """``machine=False`` (a URL host) keeps the first label and the DNS suffix as ordinary words."""
        value = value.strip().strip("\\").rstrip("$")
        if "/" in value:   # a service principal name: "cifs/host.domain:445"
            value = value.split("/")[1]
        if _parse_ip(value) is None and value.count(":") == 1:
            value = value.split(":")[0]
        if _public_domain(value):
            return
        if _parse_ip(value) is not None:
            self.learn_ip(value)
            return
        key = value.casefold()
        if len(value) < 2 or key in self._names or key in self._pseudonyms:
            return
        label = value.split(".", 1)[0]
        # one machine: "name.domain.tld", "name" and the 15-character NetBIOS form
        for known in (label.casefold(), label.casefold()[:15]):
            if known in self._names and self._names[known][1] == "host":
                pseudonym = self._names[known][0]
                break
        else:
            pseudonym = self._unique(lambda n: f"host-{self._h(f'host{n}', key)[:8]}")
            self.distinct["host"] += 1
        spellings = {value}
        if machine:
            if label.casefold() not in _GENERIC and len(label) >= 3:
                spellings.add(label)
            if len(label) > 15:
                spellings.add(label[:15])
        self._add_names(spellings, pseudonym, "host")
        suffix = value.partition(".")[2]
        if machine and "." in suffix:   # "corp.example-ad.local" of "name.corp.example-ad.local"
            self.learn_host(suffix, machine=False)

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
        key = value.lower().replace("-", ":")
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

    def learn_prefix(self, guid: str) -> None:
        m = _GUID_RE.search(guid)
        if not m:
            return
        key = m.group(1).lower()
        if key == "00000000" or key in self._prefixes or key in self._pseudonyms:
            return
        self._prefixes[key] = self._unique(lambda n: self._h(f"guid{n}", key)[:8])
        self.distinct["guid-prefix"] += 1

    # ------------------------------------------------------------- learning ---
    def learn_field(self, kind: str, value: str, where: str) -> None:
        if kind == "user":
            self.learn_user(value)
        elif kind == "host":
            for part in value.split(","):
                self.learn_host(part)
        elif kind == "domain":
            self.learn_host(value)
        elif kind == "account":
            domain, sep, name = value.rpartition("\\")
            if sep:
                self.learn_host(domain)
            self.learn_user(name)
        elif kind == "sid":
            if _CONSTANT_RE.match(value):
                return
            found = _SID_ANY_RE.findall(value)
            if not found or _SID_ANY_RE.sub("", value).strip(" %{},;"):
                raise ScrubError(f"{where}: a SID field holds something that is not a SID")
            for sid in found:
                self.learn_sid(sid)
        elif kind == "ip":
            if _CONSTANT_RE.match(value) or value.casefold() == "localhost":
                return
            parsed = _parse_ip(value)
            if parsed is None:
                raise ScrubError(f"{where}: an address field holds something that is not an address")
            self.learn_ip(value)
            self._ip_fields.add(_unmapped(parsed).compressed)
        elif kind == "nodn":
            if not _CONSTANT_RE.match(value):
                raise ScrubError(f"{where}: a directory name or delegation target is not supported")
        elif kind == "credential":
            if not (_WINDOWS_LIVE_RE.fullmatch(value.split(";", 1)[0]) or _CONSTANT_RE.match(value)
                    or value.casefold() in _PUBLIC_CREDENTIALS):
                raise ScrubError(f"{where}: a stored credential target of an unknown kind")

    def learn_text(self, text: str, depth: int = 0) -> None:
        """Identifiers recognisable by shape, wherever they sit."""
        for m in _SID_ANY_RE.finditer(text):
            self.learn_sid(m.group(0))
        for m in _MAC_RE.finditer(text):
            self.learn_mac(m.group(0))
        for value in self._text_ips(text):
            self.learn_ip(value)
        for who, after in _profiles(text):
            first = who.split(" ", 1)[0]
            # "C:\Users\Public downloads": a public folder followed by an argument
            if not (re.search(r"~\d+$", who) or (first != who and after not in ("\\", "/") and _public_user(first))):
                self.learn_user(who)
        for m in _EMAIL_RE.finditer(text):
            self.learn_email(m.group(0))
        for pattern in (_USER_ARG_RE, _NET_USER_RE):   # "DOMAIN\name" teaches both
            for m in pattern.finditer(text):
                self.learn_user(m.group(1))
        for m in _HOST_ARG_RE.finditer(text):
            self.learn_host(m.group(1).rstrip("."))
        for m in _UNC_RE.finditer(text):
            self.learn_host(m.group(1))
        for m in _URL_RE.finditer(text):
            host = m.group(1).rstrip(".")
            if not any(host.casefold() == s or host.casefold().endswith("." + s) for s in _PUBLIC_URL_SUFFIXES):
                self.learn_host(host, machine=False)
        for m in _WINDOWS_LIVE_RE.finditer(text):
            self.learn_device(m.group(2))
        for _, decoded, _ in _encoded(text, depth):
            self.learn_text(decoded, depth + 1)

    def learn_account_refs(self, texts: Iterable[str]) -> None:
        r"""``KNOWNHOST\name`` names an account; needs every host learned first."""
        hosts = [n for n, (_, category) in self._names.items() if category == "host"]
        if not hosts:
            return
        alt = "|".join(re.escape(h) for h in sorted(hosts, key=len, reverse=True))
        # not after a backslash: "\\HOST\share" names a share, not an account
        ref = re.compile(rf"(?<![A-Za-z0-9\\])(?:{alt})\\{{1,2}}([^\\/:*?\"<>|\s,;=()']+)(?![\\/])", re.I)

        def scan(text: str, depth: int) -> None:
            for m in ref.finditer(text):
                self.learn_user(m.group(1).rstrip("."))
            for _, decoded, _ in _encoded(text, depth):
                scan(decoded, depth + 1)

        for text in texts:
            scan(text, 0)

    def _is_version(self, text: str, start: int, value: str) -> bool:
        """A dotted quad is a file version only where a file version is written."""
        if value in self._ip_fields:
            return False
        return text in self.versions or text[:start].endswith(_VERSION_LABEL)

    def _text_ips(self, text: str) -> Iterator[str]:
        for m in _IPV4_RE.finditer(text):
            value = m.group(0)
            if _parse_ip(value) is None:
                continue
            # WinSxS folder names carry versions between underscores
            if text[max(m.start() - 1, 0):m.start()] == "_" and text[m.end():m.end() + 1] == "_":
                continue
            if self._is_version(text, m.start(), value):
                continue
            yield value
        for m in _V6_RE.finditer(text):
            value = m.group(0)
            # "[Type]::Add" is valid IPv6 syntax; a real address has two groups or more
            if _is_v6(value) and len([g for g in value.split(":") if g]) >= 2:
                yield value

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

        def sid(m: re.Match) -> str:
            fake = self._sids.get(m.group(0).upper())
            return self._count("sid", fake) if fake else m.group(0)

        def mac(m: re.Match) -> str:
            fake = self._macs.get(m.group(0).lower().replace("-", ":"))
            return self._count("mac", fake.replace(":", m.group(1))) if fake else m.group(0)

        def address(m: re.Match) -> str:
            parsed = _parse_ip(m.group(0))
            if parsed is None:
                return m.group(0)
            real = _unmapped(parsed).compressed
            if real not in self._ips or self._is_version(m.string, m.start(), real):
                return m.group(0)
            return self._count("ip", self._ips[real])

        def prefix(m: re.Match) -> str:
            fake = self._prefixes.get(m.group(1).lower())
            if fake is None:
                return m.group(0)
            return self._count("guid-prefix", (fake.upper() if m.group(1).isupper() else fake) + m.group(2))

        def device(m: re.Match) -> str:
            fake = self._devices.get(m.group(2).casefold())
            return m.group(1) + self._count("device-id", fake) if fake else m.group(0)

        text = _SID_ANY_RE.sub(sid, text)
        text = _MAC_RE.sub(mac, text)
        text = _V6_RE.sub(address, text)
        text = _IPV4_RE.sub(address, text)
        for real, fake in self._ips.items():
            if real in text.lower():
                text = re.sub(_address_re(real),
                              lambda m: m.group(0) if self._is_version(m.string, m.start(), real) else self._count("ip", fake),
                              text, flags=re.I)
        text = _GUID_RE.sub(prefix, text)
        text = _WINDOWS_LIVE_RE.sub(device, text)

        def named(m: re.Match) -> str:
            found = self._names.get(m.group(0).casefold())
            return self._count(found[1], found[0]) if found else m.group(0)

        if self._names:
            if self._name_re is None:
                alt = "|".join(re.escape(n) for n in sorted(self._names, key=len, reverse=True))
                # "%5Cname": the letter before the name belongs to a URL escape
                self._name_re = re.compile(rf"(?:(?<![A-Za-z0-9])|(?<=%[0-9A-F]{{2}}))(?:{alt})(?![A-Za-z0-9])", re.I)
            text = self._name_re.sub(named, text)
        for short, pseudonym in self._short.items():
            text = re.sub(short, lambda m: self._count("user", pseudonym), text, flags=re.I)
        return text

    # -------------------------------------------------------------- verify ----
    def leftovers(self, text: str, depth: int = 0) -> list[str]:
        """Categories of anything identifying still in a scrubbed string."""
        hits: set[str] = set()
        low = text.casefold()
        for name, (_, category) in self._names.items():
            if len(name) >= 5 and name not in _GENERIC:
                if name in low:   # inside a longer word too
                    hits.add(category)
            elif name in low and re.search(_whole_word(name), low):
                hits.add(category)
        for short in self._short:
            if re.search(short, text, re.I):
                hits.add("user")
        for m in _SID_ANY_RE.finditer(text):
            if not (_PUBLIC_SID_RE.match(m.group(0)) or m.group(0).casefold() in self._pseudonyms):
                hits.add("sid")
        for real in self._sids:
            parts = real.split("-")
            if parts[2:4] == ["5", "21"] and len(parts) >= 7 and "-".join(parts[4:7]) in low:
                hits.add("sid")
        for m in _MAC_RE.finditer(text):
            key = m.group(0).lower().replace("-", ":")
            if key not in self._pseudonyms and key not in _NO_MAC:
                hits.add("mac")
        if any(mac.replace(":", "") in low for mac in self._macs):
            hits.add("mac")
        for value in self._text_ips(text):
            parsed = _parse_ip(value)
            if parsed is not None and not (_public_ip(parsed) or _unmapped(parsed).compressed in self._pseudonyms):
                hits.add("ip")
        for real in self._ips:
            if real in low and any(not self._is_version(text, m.start(), real) for m in re.finditer(_address_re(real), low)):
                hits.add("ip")
        for who, _ in _profiles(text):
            if not (who.casefold() in self._pseudonyms or _public_user(who)
                    or (_public_user(who.split(" ", 1)[0]) and " " in who)):
                hits.add("profile-path")
        for m in _SLUG_PROFILE_RE.finditer(text):
            rest = low[m.end():]
            if not (rest[:13] in self._pseudonyms or rest.startswith(("public", "default"))):
                hits.add("profile-path")
        for m in _EMAIL_RE.finditer(text):
            if m.group(0).casefold() not in self._pseudonyms:
                hits.add("email")
        for prefix in self._prefixes:
            if prefix in low and re.search(rf"(?<![0-9a-f]){prefix}(?![0-9a-f])", low):
                hits.add("guid-prefix")
        for device in self._devices:
            if device in low:
                hits.add("device-id")
        for m in _WINDOWS_LIVE_RE.finditer(text):
            if m.group(2).casefold() not in self._pseudonyms:
                hits.add("device-id")
        for _, decoded, _ in _encoded(text, depth):
            hits.update(self.leftovers(decoded, depth + 1))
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

    def leaf(kind: Optional[str], path: str, value: object) -> Iterator[tuple[str, str, str]]:
        where = f"line {number}, field {path}"
        if kind is None:
            if not (value is None or isinstance(value, bool) or value in ("", "-")):
                raise ScrubError(f"{where}: a field this tool does not know holds a value")
        elif isinstance(value, str):
            yield kind, path, value
        elif not (value is None or isinstance(value, (bool, int, float))):
            raise ScrubError(f"{where}: unexpected nested value")

    for key, value in record.items():
        kind = _TOP.get(key)
        if kind == "data" and isinstance(value, dict):
            for name, item in value.items():
                yield from leaf(data_fields.get(name), f"EventData.{_safe_name(name)}", item)
        elif kind == "inserts" and isinstance(value, list):
            for index, item in enumerate(value):
                yield from leaf("text", f"StringInserts[{index}]", item)
        else:
            yield from leaf(None if kind in ("data", "inserts") else kind, _safe_name(key), value)


def scrub_capture(raw: bytes, scrubber: Scrubber) -> tuple[bytes, dict]:
    """The scrubbed capture and its counts, or ScrubError. Touches no file."""
    records = parse_capture(raw)
    strings: dict[str, None] = {}   # every distinct string, in input order
    fields: list[tuple[str, str, str]] = []
    events: collections.Counter = collections.Counter()
    for number, _, _, record in records:
        sysmon = record["Channel"].startswith("Microsoft-Windows-Sysmon")
        for kind, path, value in walk_record(record, number):
            strings[value] = None
            if kind not in ("text", "inserts"):
                fields.append((kind, f"line {number}, field {path}", value))
            if path == "EventData.FileVersion":
                scrubber.versions.add(value)
            if sysmon and path in ("EventData.ProcessGuid", "EventData.ParentProcessGuid", "EventData.LogonGuid"):
                scrubber.learn_prefix(value)
        event = record.get("EventID")
        events[f"{record['Channel']} {event if isinstance(event, int) else '?'}"] += 1

    # Hosts first and the longest name first, so "HOST$", "HOST\name" and the NetBIOS form are one machine.
    for kind, where, value in sorted(fields, key=lambda f: (f[0] != "host", -len(f[2]) if f[0] == "host" else 0)):
        scrubber.learn_field(kind, value, where)
    for value in strings:
        scrubber.learn_text(value)
    scrubber.learn_account_refs(strings)

    cache: dict[str, tuple[str, collections.Counter, list[str]]] = {}

    def clean_value(node: object, number: int) -> object:
        if isinstance(node, dict):
            for key in node:
                if key not in _KNOWN_KEYS and scrubber.leftovers(key):
                    raise ScrubError(f"line {number}: a field name is identifying")
            return {k: clean_value(v, number) for k, v in node.items()}
        if isinstance(node, list):
            return [clean_value(v, number) for v in node]
        if isinstance(node, int) and not isinstance(node, bool):
            if scrubber.leftovers(str(node)):
                raise ScrubError(f"line {number}: a number is a known identifier")
            return node
        if not isinstance(node, str):
            return node
        if node not in cache:
            before = scrubber.replaced.copy()
            clean = scrubber.text(node)
            cache[node] = (clean, scrubber.replaced - before, scrubber.leftovers(clean))
        else:
            scrubber.replaced.update(cache[node][1])
        clean, _, hits = cache[node]
        if hits:
            raise ScrubError(f"line {number}: still identifying after scrubbing ({', '.join(hits)})")
        return clean

    out_lines = []
    for number, tag, stamp, record in records:
        body = json.dumps(clean_value(record, number), ensure_ascii=False, separators=(",", ":"))
        out_lines.append(f"{tag}: [{stamp}, {body}]")
    newline = "\r\n" if b"\r\n" in raw else "\n"
    try:
        payload = (newline.join(out_lines) + newline).encode("utf-8")
    except UnicodeEncodeError:
        raise ScrubError("a record holds a lone surrogate and cannot be written") from None
    found = scrubber.distinct - scrubber.given
    return payload, {"records": len(records), "events": dict(sorted(events.items())),
                     "distinct": dict(sorted(found.items())), "given": dict(sorted(scrubber.given.items())),
                     "replaced": dict(sorted(scrubber.replaced.items()))}


# ---------------------------------------------------------------- output -------
def ensure_safe_target(path: Path) -> None:
    """Refuse a path inside a git work tree unless that repository ignores it."""
    target = path.resolve()
    if any(part.casefold() == ".git" for part in target.parts):
        raise ScrubError("refusing to write inside a .git folder")
    repo = next((d for d in target.parents if (d / ".git").exists()), None)
    if repo is None:
        return
    redirects = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR")
    env = {k: v for k, v in os.environ.items() if k not in redirects}
    try:
        code = subprocess.run(["git", "-C", str(repo), "check-ignore", "-q", "--", str(target)],
                              capture_output=True, env=env).returncode
    except OSError:
        code = 1
    if code != 0:
        raise ScrubError(f"refusing to write {path.name}: the target is in a git work tree and not git-ignored")


def render_report(stats: dict, input_digest: str, output_digest: str) -> str:
    lines = ["# Scrub report", "",
             "Counts only. No original value is in this file, and the pseudonym key was not saved.", "",
             f"- Records: {stats['records']}",
             f"- Input SHA-256: `{input_digest}`",
             f"- Output SHA-256 (`{OUT_RECORDS}`): `{output_digest}`",
             "- Verify pass: no learned identifier and no identifier pattern left.", "",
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
    lines += ["", "## Not covered", "",
              "- A name that appears only in free text, in a shape no pattern covers (for example a bare host",
              "  name typed in a command).",
              "- Text hidden by an encoding other than base64.",
              "- Not rewritten on purpose: timestamps, process and logon ids, file hashes, message language,",
              "  public Windows accounts and SIDs, loopback and multicast addresses.",
              "- Read the output before any of it is shared.", ""]
    return "\n".join(lines)


def write_output(out_dir: Path, payload: bytes, report: str) -> None:
    targets = {out_dir / OUT_RECORDS: payload, out_dir / OUT_REPORT: report.encode("utf-8")}
    for target in targets:
        if target.exists():
            raise ScrubError(f"{target.name} already exists in the output folder; choose a new folder")
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    try:
        for target, data in targets.items():
            with open(target, "xb") as handle:
                written.append(target)
                handle.write(data)
    except BaseException:
        for target in written:
            target.unlink(missing_ok=True)
        raise


def local_identifiers() -> tuple[list[str], list[str]]:
    """This machine's account and computer names: they must not survive either."""
    users = [os.environ.get("USERNAME") or os.environ.get("USER") or ""]
    profile = os.environ.get("USERPROFILE") or os.environ.get("HOME") or ""
    users.append(re.split(r"[\\/]", profile.rstrip("\\/"))[-1])
    hosts = [os.environ.get("COMPUTERNAME") or "", os.environ.get("USERDOMAIN") or ""]
    # "user" or "admin" as this machine's account would rewrite every command that uses the word
    return ([u for u in users if u and u.casefold() not in _GENERIC | {"root", "runner"}],
            [h for h in hosts if h and h.casefold() not in _GENERIC])


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--in", dest="source", required=True, type=Path, help="Fluent Bit out_file capture")
    ap.add_argument("--out", required=True, type=Path, help="output folder (outside the repo or git-ignored)")
    ap.add_argument("--user", action="append", default=[], help="another account name to remove (repeatable)")
    ap.add_argument("--host", action="append", default=[], help="another computer name to remove (repeatable)")
    ap.add_argument("--no-local-identifiers", action="store_true",
                    help="do not treat this machine's user and computer name as identifiers")
    args = ap.parse_args(argv)
    try:
        for name in (OUT_RECORDS, OUT_REPORT):
            ensure_safe_target(args.out / name)
        users, hosts = ([], []) if args.no_local_identifiers else local_identifiers()
        raw = args.source.read_bytes()
        payload, stats = scrub_capture(raw, Scrubber(users + args.user, hosts + args.host))
        report = render_report(stats, hashlib.sha256(raw).hexdigest(), hashlib.sha256(payload).hexdigest())
        write_output(args.out, payload, report)
    except ScrubError as exc:
        print(f"refused, nothing written: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:   # a traceback or an exception text could quote a record
        print(f"error, nothing written: {type(exc).__name__}", file=sys.stderr)
        return 2
    print(f"wrote {stats['records']} records and {OUT_REPORT} to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
