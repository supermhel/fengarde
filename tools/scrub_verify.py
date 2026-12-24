#!/usr/bin/env python3
"""The second look at a scrubbed capture: two checks that do not know how it was scrubbed.

``Verifier`` stops the run when a raw value of a name, SID or address field is back (also
inside other words and encodings), or when an address or a SID is left that is not the same
on every machine.

``PublicWords`` turns the question round. It knows no commands, options or places. It names
every word of the scrubbed records that is neither on a list of public words nor a pseudonym
of this run, and a person reads those words before the output is shared. So a name or a
password that no rule foresaw is still seen, unless it is made of public words or of a few
short pieces (NOT_COVERED in ``scrub_capture.py``).

Independent of the detection in ``scrub_capture.py``: neither check asks where a name may
stand. Not independent: both files have rules for the form of an address and of a SID, and
the public accounts and domains below serve both, so a mistake there counts twice.
"""
from __future__ import annotations

import base64
import binascii
import functools
import html
import ipaddress
import re
import unicodedata
from pathlib import Path
from typing import Iterable, Iterator, Optional
from urllib.parse import unquote

# ------------------------------------------------------------ public facts -----
PUBLIC_USERS = frozenset(s.casefold() for s in (
    "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "Lokaler Dienst", "Netzwerkdienst",
    "ANONYMOUS-ANMELDUNG", "Administrator", "Administrators", "Administratoren", "Guest", "Guests", "Gast", "Gäste",
    "DefaultAccount", "defaultuser0", "Users", "Benutzer", "None", "Kein", "Backup Operators",
    "Sicherungs-Operatoren", "ContainerAdministrator", "ContainerUser", "TrustedInstaller", "Everyone", "Jeder",
    "LocalSystem", "Public", "Default", "Default User", "All Users", "Shared", "Remote Desktop Users",
    "Remotedesktopbenutzer", "Power Users", "Hauptbenutzer"))
PUBLIC_DOMAINS = frozenset(s.casefold() for s in (
    "WORKGROUP", "NT AUTHORITY", "NT-AUTORITÄT", "NT SERVICE", "NT VIRTUAL MACHINE", "Builtin", "VORDEFINIERT",
    "Window Manager", "Font Driver Host", "User Manager", "localhost", "AzureAD", "MicrosoftAccount", "."))
# Words too common to look for on their own: a part of a longer name, never the name itself.
GENERIC = frozenset("""user host admin test lab local service system account default public owner guest work home utility
    corp corporate company domain network office server client desktop laptop workstation computer machine group team
    mail info support noreply contact root runner git anonymous internal intranet example intern lokal command commands tool
    von van vom der den del dos das des die the and bin ibn""".split())
PUBLIC_HOST_SUFFIXES = ("microsoft.com", "windows.com", "windowsupdate.com", "microsoftonline.com",
                        "live.com", "xboxlive.com", "w3.org", "example.com", "example.org", "example.net")
PUBLIC_HOSTS = frozenset(("windows.net", "login.windows.net", "graph.windows.net", "management.core.windows.net"))
# One label of these names the customer, so they are never public.
TENANT_SUFFIXES = ("core.windows.net", "database.windows.net", "vault.azure.net", "servicebus.windows.net", "windows.net",
                   "azurewebsites.net", "cloudapp.azure.com", "cloudapp.net", "sharepoint.com", "onmicrosoft.com",
                   "azurecr.io", "azure-api.net", "s3.amazonaws.com", "visualstudio.com", "service-now.com",
                   "atlassian.net", "okta.com", "slack.com", "zendesk.com", "myshopify.com")
PRIVATE_SUFFIXES = ("local", "lan", "internal", "intern", "corp", "home", "localdomain", "intra", "intranet", "private",
                    "priv", "domain", "ad", "box", "arpa", "test", "invalid")


# "-ServerName:" of a Windows app and "/MACHINE:" of the linker are no computers.
_NO_COMPUTER = re.compile(r"(?:\w+\.)?appx[0-9a-z#]{12,}(?:\.\w+)?|backgroundtaskhost\.webaccountprovider"
                          r"|i?x[\d#]{1,2}|(?:amd|arm)[\d#]{1,2}", re.I)


def public_host(name: str) -> bool:
    """A name that is the same on every machine."""
    low = name.casefold().rstrip(".")
    if _NO_COMPUTER.fullmatch(low) or low in PUBLIC_HOSTS:
        return True
    if any(low == s or low.endswith("." + s) for s in TENANT_SUFFIXES):
        return False
    return low in PUBLIC_DOMAINS or any(low == s or low.endswith("." + s) for s in PUBLIC_HOST_SUFFIXES)


# ------------------------------------------------------------------ views ------
# Stands for a pseudonym this run issued; no word character and no space for a regex. A noncharacter, so that no sign
# somebody typed (a black square between the letters of a name) is read as one.
MARK = "\ufdd0"
MAX_VIEWS = 200   # a string with more readings than this is refused, not half read
_CHARS_ADDED_BY_SHELLS = str.maketrans("", "", "^`")
# Signs nobody sees inside a word: soft hyphen, zero width and joining signs, and the variation selectors (Japanese too).
_UNSEEN = re.compile("[\u00ad\u180b-\u180f\u200b-\u200f\u2060-\u2064\ufe00-\ufe0f\ufeff\U000e0100-\U000e01ef]")


def _printable(raw: bytes) -> Optional[str]:
    for encoding in (("utf-16-le", "utf-8") if len(raw) % 2 == 0 and b"\0" in raw else ("utf-8",)):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if text and sum(c.isprintable() or c in "\r\n\t" for c in text) >= 0.95 * len(text):
            return text
    return None


def _decoded(text: str) -> Iterator[tuple[str, str]]:
    """(run, plain text) of base64 (also the URL-safe kind) and hex runs that say something readable."""
    for run in set(re.findall(r"[\w+/-]{8,}={0,2}", text, re.A)):
        body = run.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            plain = _printable(base64.b64decode(body + "=" * (-len(body) % 4)))
        except (binascii.Error, ValueError):
            continue
        if plain:
            yield run, plain
    for run in set(re.findall(r"(?:[0-9a-fA-F]{2}){8,}", text)):
        plain = _printable(bytes.fromhex(run))
        if plain:
            yield run, plain


def _readings(t: str) -> list[str]:
    """The text without the escapes of URLs, HTML, shells, JSON and PowerShell, one kind at a time."""
    return [unquote(t), html.unescape(t), t.translate(_CHARS_ADDED_BY_SHELLS),
            re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), t),
            re.sub(r"(['\"])\s*\+\s*\1", "", t), t.replace('\\"', '"'), _UNSEEN.sub("", t)]


def views(text: str) -> list[str]:
    """The text and every reading of it this module knows, at most MAX_VIEWS."""
    seen: dict[str, None] = {}
    queue = [text]
    while queue and len(seen) < MAX_VIEWS:
        t = queue.pop(0)
        if t in seen:
            continue
        seen[t] = None
        queue += [*_readings(t), *(plain for _, plain in _decoded(t))]
    return list(seen)


# ----------------------------------------------------------- addresses, SIDs ---
_GUID = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{8})(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}(?![0-9a-fA-F])")
_SERVICE_OR_ZONE = re.compile(r"^[\"']?(?:termsrv|cifs|host|https?|ldap|mssqlsvc|wsman|rpcss|krbtgt|dns|gc|restrictedkrbhost|kadmin"
                              r"|nfs|ftp)/|%\d+$", re.I)   # HOST/name, fe80::1%12


def _public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    ip = mapped or ip
    if ip.version == 4:
        # loopback, "any", multicast groups, netmasks, broadcast, and a bare /8 ("4.0.0.0")
        return ip.is_loopback or ip.is_unspecified or ip.is_multicast or value.startswith("255.") or value.endswith(".0.0.0")
    return ip.is_loopback or ip.is_unspecified or (ip.is_multicast and ":1:ff" not in str(ip))


def _addresses(text: str) -> Iterator[str]:
    # any separator, any neighbour that is not a digit
    for m in re.finditer(r"(?<!\d)(\d{1,3})([._-])(\d{1,3})\2(\d{1,3})\2(\d{1,3})(?!\d)", text):
        octets = [int(m[i]) for i in (1, 3, 4, 5)]
        if max(octets) > 255:
            continue
        a, b = octets[:2]
        private = (a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254)
                   or (a == 100 and 64 <= b <= 127))
        quad = ".".join(map(str, octets))
        if _public_ip(quad):
            continue
        if m[2] == ".":
            around = text[max(m.start() - 2, 0):m.start()], text[m.end():m.end() + 2]
            if not private and (re.search(r"\d\.$", around[0]) or re.match(r"\.\d", around[1])):
                continue   # five numbers and more: a version, not an address
            if re.search(r"_[0-9a-f]{16}_$", text[:m.start()][-18:], re.I) and text[m.end():m.end() + 1] == "_" and not private:
                continue   # a WinSxS folder name
            yield "ip"
        elif private:
            yield "ip"
    for m in re.finditer(r"[0-9a-fA-F]{0,4}(?::{1,2}[0-9a-fA-F]{1,4}){1,8}", text):
        run = m[0]
        groups = [g for g in run.split(":") if g]
        if ("::" in run and len(groups) >= 2) or len(groups) >= 7:
            if not _public_ip(run):
                yield "ip"
        elif len(groups) == 6 and all(len(g) == 2 for g in groups):
            if run.strip(":").lower() not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                yield "mac"
    no_guids = _GUID.sub(" ", text)
    if re.search(r"ipv6-literal|in-addr\.arpa|ip6\.arpa|(?<![0-9a-z-])(?:fe80|f[cd][0-9a-f]{2})-[0-9a-f-]{4,}", no_guids, re.I):
        yield "ip"
    for m in re.finditer(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}([-. _]))(?:[0-9a-fA-F]{2}\1){4}[0-9a-fA-F]{2}(?![0-9a-fA-F])"
                         r"|(?<![0-9a-fA-F])[0-9a-fA-F]{4}[.:-][0-9a-fA-F]{4}[.:-][0-9a-fA-F]{4}(?![0-9a-fA-F])"
                         r"|(?:(?<![0-9a-zA-Z])|(?<=0x)|(?<=0X))[0-9a-fA-F]{12}(?![0-9a-zA-Z])"
                         r"|(?<![0-9a-fA-F-])[0-9a-fA-F]{6}[:-][0-9a-fA-F]{6}(?![0-9a-fA-F-])", no_guids):
        digits = re.sub(r"[^0-9a-f]", "", m[0].lower())
        labelled = re.search(r"mac\W{0,3}$|(?:addr|address|adresse)\W{1,3}$", no_guids[:m.start()], re.I)
        if len(set(digits)) > 1 and (labelled or re.search(r"[a-f]", digits) or re.match(r"\d\d([-:])\d\d\1", m[0])):
            yield "mac"


def _public_sid(numbers: list[int]) -> bool:
    authority, subs = numbers[0], numbers[1:]
    if authority != 5:
        return authority in (0, 1, 2, 3, 16) and len(subs) == 1
    first = subs[0]
    return ((len(subs) == 1 and (first < 21 or first in (113, 114))) or (first in (32, 64) and max(subs) < 1000)
            or (first in (80, 90, 93, 96) and max(subs[1:]) < 100))


def _sids(text: str) -> Iterator[str]:
    for m in re.finditer(r"s([-_])1\1(\d+(?:\1\d+)+)", text, re.I):
        if not _public_sid([int(n) for n in re.split(r"[-_]", m[2])]):
            yield "sid"
    if re.search(r"\d{7,10}[-_]\d{7,10}[-_]\d{7,10}", text):
        yield "sid"


def _private_quad(version: str) -> bool:
    return bool(re.match(r"10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.", version)) and "ip" in set(_addresses(version))


# ------------------------------------------------------------------ verifier ---
def _loose(name: str) -> str:
    """A regex for the name in which a letter outside ASCII may be written any way (ö, oe, o, a mangled code)."""
    folded = unicodedata.normalize("NFC", name.casefold())
    if sum(c.isascii() and c.isalnum() for c in folded) < 3:
        return f"(?:{re.escape(folded)}|{re.escape(unicodedata.normalize('NFD', folded))})"
    return "".join(re.escape(c) if c.isascii() else ".{0,3}" for c in folded)


class Verifier:
    """Checks scrubbed strings. ``forbid`` takes raw field values straight from the records."""

    def __init__(self) -> None:
        self._anywhere: dict[str, str] = {}   # regex -> category, inside words too
        self._edges: dict[str, str] = {}      # short names: at the start or end of a word
        self._words: dict[str, str] = {}      # three letters and fewer, and ordinary words: a word of its own
        self._issued: set[str] = set()
        self._issued_re: Optional[re.Pattern] = None
        self._forbidden: list[tuple[re.Pattern, str]] = []
        self._seen: set[tuple[str, str]] = set()

    def forbid(self, kind: str, value: str) -> None:
        """``value`` is a raw identity field (kind user, host, sid, ip, prefix): it may not come back."""
        value = _SERVICE_OR_ZONE.sub("", value.strip()) if kind == "host" else value.strip()
        if (kind, value) in self._seen or not value or value == "-" or value.startswith("%"):
            return
        self._seen.add((kind, value))
        self._forbidden = []
        if kind == "prefix":
            self._anywhere[value.casefold()] = "guid-prefix"
            self._anywhere["".join(reversed(re.findall("..", value.casefold())))] = "guid-prefix"
            return
        if kind == "sid":
            for m in re.finditer(r"21((?:-\d+){3})", value):
                self._anywhere[re.escape(m[1][1:])] = "sid"
            return
        if kind == "ip":
            if not _public_ip(value.split("%")[0]):
                self._anywhere[rf"(?<!\d){re.escape(value.casefold())}(?!\d)"] = "ip"
            return
        for piece in re.split(r"[\\/@]+", value):
            piece = piece.strip().rstrip("$")
            low = piece.casefold()
            if (not piece or low in PUBLIC_USERS or low in PUBLIC_DOMAINS or public_host(piece) or _public_ip(piece)
                    or re.fullmatch(r"nt.?autorit.{0,2}t|(?:dwm|umfd)-\d+", low) or low.startswith("s-1-")):
                continue
            words = [w for w in re.split(r"[\W_]+", piece) if w]
            joined = [r"[\W_]{0,3}".join(_loose(w) for w in words)] if len(words) > 1 else []
            for w in dict.fromkeys([piece] + (words if len(words) > 1 else [])):
                short = w is not piece and (w.casefold() in GENERIC or w.isdigit() or len(w) < 3
                                            or (len(w) < 8 and re.fullmatch(r"[0-9a-fA-F]+", w)))
                if short:
                    continue
                group = self._words if w.casefold() in GENERIC or len(w) < 4 else self._edges if len(w) == 4 else self._anywhere
                group[_loose(w)] = kind
            for j in joined:
                self._anywhere[j] = kind
            if kind == "host" and len(piece) > 15:
                self._anywhere[_loose(piece[:15])] = kind
            letters = "".join(c for c in piece if c.isalnum() and c.isascii())
            if len(letters) >= 6:
                self._anywhere[re.escape(letters[:6].casefold()) + r"~\d"] = kind
            for encoding in ("utf-8", "utf-16-le"):   # the name inside base64 that does not decode as text
                for form in {piece, piece.lower(), piece.upper()} if len(piece) >= 6 else ():
                    raw = form.encode(encoding, "replace")
                    for shift in range(3):
                        core = base64.b64encode(b"\0" * shift + raw)[4 if shift else 0:]
                        core = core[:(len(raw) + shift) // 3 * 4 - (4 if shift else 0)]
                        if len(core) >= 8:
                            self._anywhere["(?-i:" + re.escape(core.decode()) + ")"] = kind

    def issue(self, pseudonyms: Iterable[str]) -> None:
        """The pseudonyms of this run. They are taken out before the text is judged."""
        new = set(pseudonyms)
        if new != self._issued:
            self._issued, self._issued_re = new, None

    def issued_prefix(self, prefix: str) -> bool:
        return prefix.casefold() in self._issued

    def blank(self, text: str) -> str:
        """The text with every pseudonym of this run replaced by MARK."""
        text = text.replace(MARK, "\u25a1")   # only this module writes the mark
        if self._issued_re is None:
            forms = []
            for p in sorted(self._issued, key=len, reverse=True):
                if re.fullmatch(r"[0-9a-f]{8}", p):
                    continue   # a GUID prefix is judged with its GUID; it may be all digits
                if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", p):
                    forms.append(r"(?<![0-9a-f])" + p.replace(":", "[-:._ ]?") + r"(?![0-9a-f])")
                elif re.fullmatch(r"[0-9.]+", p):
                    forms.append(r"(?<!\d)" + p.replace(".", "[-._]") + r"(?!\d)")
                else:
                    forms.append(re.escape(p) + (r"(?!\d)" if p[-1].isdigit() and p[:4] != "user" else ""))
            self._issued_re = re.compile("|".join(forms) or r"(?!)", re.I)
        return self._issued_re.sub(MARK, text)

    def findings(self, text: str, version: str = "") -> list[str]:
        """Categories of what looks identifying. ``version`` is the FileVersion of the same record."""
        if version and re.fullmatch(r"\d+(?:\.\d+){3}", version) and version == text:
            text = "" if not _private_quad(version) else text
        elif version and not _private_quad(version):
            text = re.sub(rf"(?m)^(FileVersion: ){re.escape(version)}(?=\r?$)", r"\1", text)
        hits: set[str] = set()
        if not self._forbidden:
            groups = ((self._anywhere, "{}"), (self._edges, r"(?:(?<![^\W\d_]){0}|{0}(?![^\W\d_]))"),
                      (self._words, r"(?<![^\W\d_]){0}(?![^\W\d_])"))
            for table, form in groups:
                for category in sorted(set(table.values())):
                    alt = "|".join(sorted((k for k, c in table.items() if c == category), key=len, reverse=True))
                    self._forbidden.append((re.compile(form.format(f"(?:{alt})"), re.I | re.S), category))
        readings = views(text)
        if len(readings) >= MAX_VIEWS:
            hits.add("encoded-data")
        for view in readings:
            t = self.blank(view)
            for pattern, category in self._forbidden:
                if category not in hits and (pattern.search(t) or pattern.search(t.casefold())):
                    hits.add(category)
            hits.update(_addresses(t))
            hits.update(_sids(t))
        return sorted(hits)

# -------------------------------------------------------------- public words ---
WORD_FILE = Path(__file__).resolve().parent / "scrub_public_words.txt"   # the only source of public words
# Signs that belong to the letter before them (vowel signs, accents), and the joiners; \w does not hold them.
_SIGNS = "[" + "".join(chr(c) for c in (*range(0x300, 0x1F000), *range(0xE0100, 0xE01F0))
                       if unicodedata.category(chr(c))[0] == "M") + "\u200c\u200d]"
_WORD = re.compile(rf"[^\W_]+(?:{_SIGNS}+[^\W_]*)*")
# A value whose words are joined by these is judged as a whole too: four signs that keys and passwords hold, and any
# sign outside ASCII that stands between two letters (a black square).
_ODD = rf"(?:(?!{MARK}|{_SIGNS})[^\x00-\x7f\w\s])"
_IN_WORD = rf"(?:[^\W_]|{_SIGNS})"
_JOINS = re.compile(rf"[+/_-]|{_ODD}")
_JOINED = re.compile(rf"(?:{_IN_WORD}|[+/_-]|(?<={_IN_WORD}){_ODD}+(?={_IN_WORD}))+")
# One word of letters as a switch ("-Force", "/all") or a folder ("tmp/"): the word itself is all there is to judge.
_SWITCH_OR_FOLDER = re.compile(r"(?:--?|//?)?[^\W\d_]+/?")
# Four or more single letters or short numbers in a row, whatever stands between them: a spelled name, a phone number.
_SHORT = rf"(?:[^\W\d_](?!{_SIGNS})|\d{{1,3}})(?![^\W_])"
_ROW = re.compile(rf"(?<![^\W_]){_SHORT}(?:(?:(?!{MARK})[\W_])+{_SHORT}){{3,}}")
_ONE = re.compile(_SHORT)
_CORE = re.compile(r"[^\W_](?:.*[^\W_])?", re.S)   # a value without the signs around it


def _spelled(values: Iterable[str]) -> Iterator[str]:
    """Four or more single letters or short numbers, one to a field or line. A value of signs only does not end a row."""
    row: list[str] = []
    for value in [*values, "end of the row"]:
        found = _CORE.search(value)
        core = found.group() if found else ""
        if _ONE.fullmatch(core):
            row.append(core)
        elif core:
            if len(row) >= 4:
                yield " ".join(row)
            row = []
# Loopback, 0.0.0.0 and netmasks. Any other address that the scrubber keeps (multicast, 37.0.0.0) is a row of four.
_QUAD = re.compile(r"(?<![\d.])(?:127(?:\.\d{1,3}){3}|0\.0\.0\.0|255(?:\.(?:0|128|192|224|240|248|252|254|255)){3})(?![\d.])")
_PUBLIC_FORMS = re.compile(r"NT.?AUTORIT.{0,2}T(?![^\W_])"      # NT-AUTORITÄT, its umlaut lost by the shipper
                           r"|(?<![^\W_])S-1(?:-\d+)+"          # the Verifier has stopped any SID that is not a constant
                           # numbers the lab kit appends: FBLAB-S1, fblabs1, fblab-g-c01, "FBLAB-G01 n123" (to 2026-12-15)
                           r"|(?<![^\W_])FBLAB(?:-[A-Z]|s)\d{1,2}(?: n\d{1,4})?(?![^\W_])|(?<=fblab-g-)[cw]\d\d(?!\d)",
                           re.I)
# Fields that hold a number, an id, a time or a hash. Only a value of exactly that form passes unread.
_MACHINE_FIELDS = frozenset("""ProviderGuid Qualifiers EventID Version Level Task Opcode Keywords TimeCreated EventRecordID ActivityID
    RelatedActivityID ProcessID ThreadID UtcTime CreationUtcTime ProcessGuid ProcessId LogonGuid LogonId TerminalSessionId Hashes
    ParentProcessGuid ParentProcessId SourcePort DestinationPort FileVersion CallerProcessId ClientProcessId CountOfCredentialsReturned
    ElevatedToken FailureReason ImpersonationLevel IpPort KeyLength LogonType NewProcessId NewUacValue OldUacValue PasswordLastSet
    PrimaryGroupId ProcessCreationTime ReadOperation ReturnCode Status SubStatus SubjectLogonId TargetLinkedLogonId TargetLogonGuid
    TargetLogonId TokenElevationType Type UserAccountControl VirtualAccount AccountExpires""".split())
_MACHINE_VALUE = re.compile(
    r"\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?|0x[0-9a-f]{1,16}|-?\d{1,20}|\s*(?:%%\d{4}\s*)+"
    r"|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?: ?[+-]\d{4}|Z)?|(?:(?:MD5|SHA1|SHA256|IMPHASH)=[0-9a-f]{32,64},?)+"
    r"|\d+(?:\.\d+){1,3}(?: \(WinBuild\.160101\.0800\))?", re.I)


# Windows or the lab kit use these words too, but they are common names: a person looks at them. Not every name is here.
_NAMES = frozenset("""anna art ben bill carol chen daisy dean dev don drew eve faith frank gene grace grant guy hans heinz hope ina
    iris jack jan jean joy jim kai karl kay lee leo ma mark max may mia nick olive otto page pat paul penny peter pia ray ren rob
    robin rich rose ruth sam skip sue ted tim tom uta uwe victor wade will
    allen alt best blau feld frei gross haupt kurz lang lange le long rot schutz schwarz short weiss""".split())


@functools.lru_cache(maxsize=1)
def _load_public_words() -> frozenset[str]:
    lines = [line for line in WORD_FILE.read_text(encoding="utf-8").splitlines() if line[:1] not in ("#", "[")]
    return frozenset(w.casefold() for t in [*lines, *PUBLIC_USERS, *PUBLIC_DOMAINS] for w in _WORD.findall(t)
                     if not w.isdigit()) - _NAMES


def _powershell_text(run: str, plain: str) -> bool:
    """The run is what PowerShell's -EncodedCommand takes for this ASCII text, and nothing else: only then does the clear
    text stand for it on the list. Every second byte is zero, so a number, a key or a password does not get here by chance.
    Any other run that happens to decode is listed as it is written, with what it decodes to."""
    return plain.isascii() and base64.b64encode(plain.encode("utf-16-le")).decode().rstrip("=") == run.rstrip("=")


class PublicWords:
    """Names the words of scrubbed records that no public list holds."""

    def __init__(self, verifier: Verifier) -> None:
        self._known = _load_public_words()
        self._verifier = verifier
        self._cache: dict[tuple[str, int], tuple[str, ...]] = {}   # a text too deep to decode is not judged in full

    def unknown(self, text: str, depth: int = 0) -> tuple[str, ...]:
        """Every word of the text, in every reading of it, that is not known to be harmless, as it is written.

        Not named: a single letter, and a number of one or two digits, with fewer than four of these in a row."""
        key = text, min(depth, 4)
        if key not in self._cache:
            out: list[str] = []
            t = _PUBLIC_FORMS.sub(MARK, self._verifier.blank(unicodedata.normalize("NFC", text)))
            for run, plain in _decoded(t) if depth < 4 else ():
                if len(run) >= 16:
                    out += self.unknown(plain, depth + 1)
                    if _powershell_text(run, plain):
                        t = re.sub(rf"(?<![\w+/-]){re.escape(run)}(?![\w+/=-])", MARK, t)
                    elif _JOINS.search(run):
                        out.append(run)   # its words may all be public
            for reading in _readings(t) if depth < 4 else ():
                if reading != t:
                    out += self.unknown(reading, depth + 1)
            for m in _GUID.finditer(t):
                if not self._verifier.issued_prefix(m[1]):
                    out.append(m[0])
            t = _QUAD.sub(MARK, _GUID.sub(MARK, t))
            out += (re.sub(r"\s", " ", m[0]) for m in _ROW.finditer(t))
            out += (w for w in _WORD.findall(t) if self._named(w))
            out += (v for v in _JOINED.findall(t) if _JOINS.search(v) and not _SWITCH_OR_FOLDER.fullmatch(v)
                    and any(map(self._named, _WORD.findall(v))))
            self._cache[key] = tuple(dict.fromkeys(out))
        return self._cache[key]

    def _named(self, word: str) -> bool:
        return len(word) > 2 if word.isdigit() else len(word) > 1 and word.casefold() not in self._known

    def of_record(self, record: dict) -> Iterator[tuple[str, str]]:
        """(field, word) for every such word of one scrubbed record."""
        fields = [(k, v) for k, v in record.items() if k not in ("EventData", "StringInserts", "Message")]
        values = set()
        spelled: list[str] = []
        for name, value in [*(record.get("EventData") or {}).items(), *fields]:
            if value is None or isinstance(value, bool):
                continue
            values.add(_bare(value))
            if not (name in _MACHINE_FIELDS and _MACHINE_VALUE.fullmatch(str(value))):
                yield from ((name, w) for w in self.unknown(str(value)))
                if name in (record.get("EventData") or {}):
                    spelled.append(str(value))
        yield from (("EventData", row) for row in _spelled(spelled))
        inserts: list[str] = []
        for item in record.get("StringInserts") or []:
            if item is not None and _bare(item) not in values:
                yield from (("StringInserts", w) for w in self.unknown(str(item)))
                inserts.append(str(item))
        yield from (("StringInserts", row) for row in _spelled(inserts))
        lines: list[str] = []
        for row in str(record.get("Message") or "").splitlines():
            label, colon, value = row.partition(":")   # "label: value of a field": the value was judged with its field
            judged = _bare(value) in values
            yield from (("Message", w) for w in self.unknown(label if judged else row))
            lines.append(row if not colon or (judged and value.strip()) else value)
        yield from (("Message", row) for row in _spelled(lines))


def _bare(value: object) -> str:
    return str(value).strip().strip("{}").casefold()
