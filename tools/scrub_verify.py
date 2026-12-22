#!/usr/bin/env python3
"""The second look at a scrubbed capture: does this text still hold something identifying?

``scrub_capture.py`` learns identifiers and replaces them. This module checks the
result. It imports nothing from that tool and shares no pattern with it, because a
check that uses the detection patterns cannot see what those patterns miss. Only the
lists of public Windows names below are shared: they are facts, not detection.

The check is stricter than the detection. It asks "is everything in this place a
pseudonym or a public name?", not "do I know this value?", so a leftover stops the run
even when nothing learned it. It works on several views of a string (URL, JSON and HTML
escapes undone, cmd and PowerShell quoting characters removed, base64 and hex decoded).

It may refuse harmless text. That is the intended side to err on.
"""
from __future__ import annotations

import base64
import binascii
import html
import ipaddress
import re
import unicodedata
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
PUBLIC_HOST_SUFFIXES = ("microsoft.com", "windows.com", "windows.net", "windowsupdate.com", "microsoftonline.com",
                        "live.com", "xboxlive.com", "w3.org", "example.com", "example.org", "example.net")
# One label of these names the customer, so they are never public.
TENANT_SUFFIXES = ("core.windows.net", "database.windows.net", "vault.azure.net", "servicebus.windows.net",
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
    if _NO_COMPUTER.fullmatch(low):
        return True
    if any(low == s or low.endswith("." + s) for s in TENANT_SUFFIXES):
        return False
    return low in PUBLIC_DOMAINS or any(low == s or low.endswith("." + s) for s in PUBLIC_HOST_SUFFIXES)


# ------------------------------------------------------------------ views ------
MARK = "\u25a0"   # stands for a pseudonym this run issued; no word character and no space for a regex
MAX_VIEWS = 200   # a string with more readings than this is refused, not half read
_CHARS_ADDED_BY_SHELLS = str.maketrans("", "", "^`")


def _printable(raw: bytes) -> Optional[str]:
    for encoding in (("utf-16-le", "utf-8") if len(raw) % 2 == 0 and b"\0" in raw else ("utf-8",)):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if text and sum(c.isprintable() or c in "\r\n\t" for c in text) >= 0.95 * len(text):
            return text
    return None


def _decoded(text: str) -> Iterator[str]:
    """What base64 (also the URL-safe kind) and hex runs say, when they say something readable."""
    for run in set(re.findall(r"[\w+/-]{8,}={0,2}", text, re.A)):
        body = run.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            plain = _printable(base64.b64decode(body + "=" * (-len(body) % 4)))
        except (binascii.Error, ValueError):
            continue
        if plain:
            yield plain
    for run in set(re.findall(r"(?:[0-9a-fA-F]{2}){8,}", text)):
        plain = _printable(bytes.fromhex(run))
        if plain:
            yield plain


def views(text: str) -> list[str]:
    """The text and every reading of it this module knows, at most MAX_VIEWS."""
    seen: dict[str, None] = {}
    queue = [text]
    while queue and len(seen) < MAX_VIEWS:
        t = queue.pop(0)
        if t in seen:
            continue
        seen[t] = None
        queue += [unquote(t), html.unescape(t), t.translate(_CHARS_ADDED_BY_SHELLS),
                  re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), t),
                  re.sub(r"(['\"])\s*\+\s*\1", "", t), t.replace('\\"', '"'), *_decoded(t)]
    return list(seen)


# ---------------------------------------------------------------- one value ----
_PLACEHOLDER = re.compile(
    r"%[\w()]+%?|\$\(.*|\$\{?(?:env|global|script|using):\w+\}?|\$_(?:\.\w+)*|\{\d*\}|<[^<>]*>|[*?.]+|\$(?:null|true|false)", re.I)
_SERVICE_OR_ZONE = re.compile(r"^[\"']?(?:termsrv|cifs|host|https?|ldap|mssqlsvc|wsman|rpcss|krbtgt|dns|gc|restrictedkrbhost|kadmin"
                              r"|nfs|ftp)/|%\d+$", re.I)   # HOST/name, fe80::1%12


def _nameable(value: str) -> bool:
    """True when the value still holds something that is not a pseudonym or a public name."""
    value = _SERVICE_OR_ZONE.sub("", value.strip())
    for part in re.split(r"[\\/]+", value.strip("\"'")):
        part = part.strip().rstrip("$").strip("\"'()[]{},;: ")
        low = part.casefold()
        if (not part or low in GENERIC or low in PUBLIC_USERS or low in PUBLIC_DOMAINS or public_host(part)
                or _PLACEHOLDER.fullmatch(part)
                or re.fullmatch(r"nt.?autorit.{0,2}t|(?:dwm|umfd)-\d+|%%\d+", low)):
            continue
        if _public_ip(part):
            continue
        for word in re.findall(r"\w+", part.replace(MARK, " ")):
            if not re.fullmatch(r"_*\d{0,4}_*", word):
                return True
    return False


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


# ----------------------------------------------------------------- addresses ---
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
    no_guids = re.sub(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", " ", text)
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


# --------------------------------------------------------------- places --------
_ROOTS = (r"users|benutzer|documents and settings|dokumente und einstellungen|utilisateurs|usuarios")
_HOME_ROOTS = r"home|homes|homedirs?|userhomes|profiles?|userdata|userprofiles?"


def _folders(text: str) -> Iterator[str]:
    r"""Every folder directly under a profile root, up to the next separator."""
    flat = re.sub(r"[\\/]+", "/", text)
    pattern = rf"(?:/(?:{_ROOTS})\$?|(?:^|[\s\"'=:,;(>]|/[\w.-]+)/(?:{_HOME_ROOTS})\$?)/([^/\"\r\n]*)(?=([/\"\r\n]|$))"
    for m in re.finditer(pattern, flat, re.I):
        folder, end = m[1], m[2]
        before = flat[:m.start(1)].casefold()
        if before.endswith("domains/account/users/"):
            if folder.casefold() == "names" and end == "/":
                yield re.split(r"[/\s\"']", flat[m.end():].lstrip("/"), maxsplit=1)[0]
                continue
            if folder.casefold().startswith("names") or re.match(r"[0-9a-f]{8}\b", folder, re.I):
                continue
        if end != "/":
            # no separator follows: the folder ends at the first shell operator, option or closing bracket
            folder = re.split(r"\s+(?=[-/&|<>])|\s+\S?:|[&|<>)\]}*?:]", folder)[0]
        elif re.search(r"[:*?<>|&]", folder):
            folder = re.split(r"\s+\S?:|[:*?<>|&]", folder)[0]   # "copy C:\\Users\\M D:\\x"
        yield folder
    for m in re.finditer(r"[-_]users[-_]+([^\\/\s\"']+)", flat, re.I):
        yield re.sub(rf"^{MARK}.*$", MARK, m[1])
    for m in re.finditer(r"onedrive - ([^/\"\r\n]+)", flat, re.I):
        yield "" if m[1].strip().casefold() in ("personal", "persönlich", "privat") else m[1]
    for m in re.finditer(r"/personal/([^/\s\"'?#]+)", flat, re.I):
        yield m[1]


_FOLDER_VARIABLE = re.compile(r"%username%|\$\{?env:username\}?|\$\{?user(?:name)?\}?|\$_(?:\.\w+)?|\$\(.*|<[^<>]*>|\{\d\}|\*", re.I)


def _hosts(text: str) -> Iterator[str]:
    for m in re.finditer(r"(?<![\w\\:%.\u25a0])\\{2,}(?:[?.]\\+(?:unc\\+)?)?([^\\\s\"'<>|/,;)]+)(?=(\\|[\s\"',;)]|$))", text, re.I):
        if re.match(r"\\\\[?.]\\", m[0]) and "unc" not in m[0].casefold():
            continue   # \\?\C:\x, \\.\pipe
        yield m[1]
    for m in re.finditer(r"(?:^|[\s\"'=(,])//([^/\s\"']+)/", text):
        yield m[1]
    for m in re.finditer(r"[a-z][a-z0-9+.-]*://([^/\s\"'?#<>]+)", text, re.I):
        userinfo, _, host = m[1].rpartition("@")
        yield from re.split(r":", userinfo) if userinfo else ()
        yield re.sub(r":\d*$", "", host)
    tenants = "|".join(re.escape(s) for s in TENANT_SUFFIXES)
    private = "|".join(PRIVATE_SUFFIXES)
    for m in re.finditer(rf"[\w-]+(?:\.[\w-]+)*\.(?:{tenants}|{private})(?![\w-]|\.\w)", text, re.I):
        yield m[0]
    # a public domain name without a scheme; one case only, so .NET names stay out
    top = "com|org|net|de|eu|io|at|ch|fr|uk|us|info|biz|cloud|dev|app"
    for m in re.finditer(rf"(?<![\w.\\/@-])(?:(?:[a-z0-9-]+\.)+(?:{top})|(?:[A-Z0-9-]+\.){{2,}}(?:{top.upper()}))(?![\w.-])", text):
        if not re.fullmatch(r"(?:[a-z]:)?(?:more|tree|mode|chcp|format|command|diskcomp|diskcopy|graftabl|edit)\.com", m[0]):
            yield m[0]
    for m in re.finditer(r"(?:desktop|laptop|win|pc|nb|srv|ws|minint|ec2amaz|vm)-(?=[a-z]*\d)[a-z0-9]{5,15}(?![a-z0-9])", text, re.I):
        yield m[0] if not re.fullmatch(r"win-?(?:x|arm)?(?:32|64|86)", m[0], re.I) else ""


def _mails(text: str) -> Iterator[str]:
    for m in re.finditer(r"([^\s\"'<>()\[\]{},;:=@\\/|&]+)@([^\s\"'<>()\[\]{},;:=@\\/|&]+)", text):
        if not re.fullmatch(r"v?\d[\w.+-]*|latest", m[2]):   # package@1.2.3
            yield m[1]
            yield m[2]
    for m in re.finditer(r"([\w.-]+)[/:]([^\s\"'@/]+)@", text):
        if m[1].casefold() not in ("mailto", "sip", "sips", "xmpp", "acct", "smtp"):
            yield m[1]
            yield from m[2].split(":")


# ------------------------------------------------------------ command lines ----
_NAME_KEY = re.compile(r"user(?![-_]?(?:agent|data|mode|profile))|login|account|acct|member|identity|owner|principal|credential"
                       r"|computer|machine|fullname|host(?!ed|ing)|server|(?<![a-z])node(?!js)|domain|tenant|benutzer"
                       r"|konto|rechner|(?:connect|listen)address|peerlist", re.I)
_SECRET_KEY = re.compile(r"pass(?!ive|thru|through|es|age)|pwd|secret|credential|kennwort|api[_-]?key|access[_-]?key|account[_-]?key"
                         r"|key[_-]?material|recovery[_-]?key|(?<!publickey)token(?!elev|iz|type)|bearer"
                         r"|(?:^|[^a-z])(?:sig|pw|psk|ntlm|rc4|aes(?:128|256))$", re.I)
_SHORT = {   # program -> options that take a name or a secret
    **dict.fromkeys(("schtasks",), "s u p ru rp"),
    **dict.fromkeys(("tasklist", "taskkill", "systeminfo", "driverquery", "gpresult", "getmac", "openfiles", "eventcreate",
                     "whoami"), "s u p"),
    **dict.fromkeys(("mstsc",), "v"), **dict.fromkeys(("winrs", "wevtutil"), "r u p"),
    **dict.fromkeys(("psexec", "psexec64", "pskill", "pslist", "psservice", "psloggedon", "psinfo", "paexec"), "u p"),
    **dict.fromkeys(("plink", "pscp", "psftp", "putty", "kitty"), "l pw"), **dict.fromkeys(("ssh", "scp", "sftp"), "l"),
    **dict.fromkeys(("sshpass",), "p"), **dict.fromkeys(("curl", "wget"), "u"), **dict.fromkeys(("mysql", "mysqldump"), "u p h"),
    **dict.fromkeys(("psql", "pg_dump"), "U h"), **dict.fromkeys(("sqlcmd", "osql", "bcp"), "S U P s u p"),
    **dict.fromkeys(("cmdkey",), "add user pass generic delete"), **dict.fromkeys(("nltest",), "server dsgetdc sc_query"),
    **dict.fromkeys(("dsquery", "dsadd", "dsmod", "dsget"), "s u p pwd name samid upn fn ln display email"),
    **dict.fromkeys(("csvde", "ldifde"), "s u p"), "rename-computer": "newname", **dict.fromkeys(("shutdown",), "m"),
    **dict.fromkeys(("crackmapexec", "nxc", "netexec", "evil-winrm", "smbclient", "xfreerdp", "rdesktop"), "u p i H U d v"),
    "manage-bde": "rp pw", "takeown": "s u p", "wsl": "u user", "sudo": "u user", "robocopy": "", "convertto-securestring": "string",
}
_GLUED_SECRET = {"7z": "p hp", "7za": "p hp", "7zr": "p hp", "rar": "p hp", "winrar": "p hp", "mysql": "p", "mysqldump": "p"}
_REACHES_HOST = frozenset(("ping", "tracert", "traceroute", "pathping", "nslookup", "telnet", "ftp", "tftp", "psping", "ssh", "sftp",
                           "test-connection", "test-netconnection", "tnc", "resolve-dnsname", "enter-pssession", "etsn", "nc", "ncat",
                           "nmap", "nbtstat", "test-wsman", "get-adcomputer", "remove-computer", "finger", "quser", "qwinsta", "dig",
                           "new-pssession", "new-cimsession", "dnscmd"))
_ACCOUNT_CMDLET = re.compile(r"(?:new|get|set|remove|enable|disable|add|rename|unlock|search)-(?:local|ad)"
                             r"(?:user|account|group|groupmember|serviceaccount)"
                             r"|unlock-adaccount|set-adaccountpassword|get-credential")
_TOKEN = re.compile(r"[&|;<>\r\n]|(?:\"[^\"]*\"?|'[^'\s]*(?:\s[^'\s]+)*'|[^\s\"&|;<>])+")
_ENDS = frozenset("&|;<>\r\n")


def _segments(text: str) -> Iterator[list[str]]:
    segment: list[str] = []
    for token in _TOKEN.findall(text):
        if token in _ENDS:
            if segment:
                yield segment
            segment = []
        else:
            segment.append(token)
    if segment:
        yield segment


def _program(token: str) -> str:
    name = re.split(r"[\\/\"'=(){}]", token.strip("\"'(){}@ ").casefold())[-1]   # also in "$x=net", '{"c":"net'
    return re.sub(r"\.(?:exe|com|cmd|bat)$", "", name)


def _option(token: str) -> Optional[tuple[str, Optional[str]]]:
    """("name", glued value or None) of -name, --name, /name, /name:value, --name=value."""
    m = re.match(r"[\"']?(?:--?|/)([A-Za-z][\w-]*)(?:([:=])(.*))?$", token, re.S)
    return (m[1], m[3]) if m else None


def _listed(args: list[str], start: int) -> list[str]:
    """The values at ``start``: one, or as many as commas join."""
    out: list[str] = []
    for token in args[start:]:
        if not out and _option(token) and not token.startswith("/."):
            break
        out += [v for v in re.split(r"[,()@]+", token) if v] if "\"" not in token or "," in token else [token]
        if not token.endswith(",") and token not in ("@", "@(", "("):
            following = args[args.index(token, start) + 1:][:1]
            if not (following and following[0].startswith(",")):
                break
    return out


def _after(args: list[str], *names: str) -> str:
    for token, following in zip(args, args[1:]):
        opt = _option(token)
        if opt and opt[0].casefold() in names and opt[1] is None:
            return following
    return ""


# a password may start with "$": it only reads as a variable when its name says what it holds
_NO_VARIABLE = re.compile(r"[\"']?\$(?!\(|\{|env:|_)(?!p\w{0,2}\b|pass|pwd|cred|sec|token|key)\w", re.I)


def _is_value(value: str) -> bool:
    v = value.strip("\"'(){}@ ")
    if not v or v.startswith(("$", "%", "[")) or v.casefold() in ("true", "false", "null", "none", "yes", "no", "*"):
        return False
    if value.startswith("(") and re.match(r"[a-z]+-[a-z]+$", v, re.I):
        return False   # "(Get-Credential)": a call, no value
    return not re.fullmatch(r"TokenElevationType\w+", v)


def _command(text: str, depth: int = 0) -> Iterator[tuple[str, str]]:
    """(category, value) of every place on a command line that takes a name, a host or a secret."""
    for args in _segments(text):
        for i, token in enumerate(args):
            inner = token.strip("\"'")
            if depth < 4 and re.search(r"\s", inner) and inner != token:
                yield from _command(inner, depth + 1)
            opt = _option(token)
            if opt:
                key, glued = opt
                category = "secret" if _SECRET_KEY.search(key) else "name" if _NAME_KEY.search(key) else ""
                if category:
                    values = [v for v in re.split(r",", glued)] if glued else _listed(args, i + 1)
                    if glued and glued.endswith(","):
                        values += _listed(args, i + 1)
                    for v in values:
                        yield category, v
                continue
            rest = args[i + 1:]
            program = _program(token)
            before = [token, *rest]
            ssh = program in ("ssh", "scp", "sftp")
            plain = [a for b, a in zip(before, rest) if not _option(a) and not (ssh and re.fullmatch(r"-[b-zA-Z]", b))]
            if program == "scp":
                yield from (("name", a.split(":")[0]) for a in plain if re.match(r"[\"']?[^\s:@]{2,}:", a))
            if program == "setspn":
                yield from (("name", a) for a in plain)
            if program in _SHORT:
                wanted = _SHORT[program].split()
                for j, a in enumerate(rest):
                    o = _option(a)
                    if o and (o[0] in wanted or o[0].casefold() in wanted):
                        for v in [o[1]] if o[1] else _listed(rest, j + 1):
                            yield ("secret" if o[0].casefold() in ("p", "rp", "pw", "pwd", "pass", "string") else "name"), v
            for flag in _GLUED_SECRET.get(program, "").split():
                for a in rest:
                    m = re.match(rf"[\"']?-{flag}(\S+)$", a, 0 if "mysql" in program else re.I)
                    if m:
                        yield "secret", m[1]
            if program in _REACHES_HOST and plain:
                for v in plain[:1] if program in ("ssh", "sftp", "nc", "ncat", "telnet", "enter-pssession", "new-pssession",
                                                    "new-cimsession", "dnscmd") else plain:
                    yield "name", v
            if program in ("net", "net1") and rest:
                sub, tail = rest[0].casefold().strip("\"'"), [a for a in rest[1:] if not _option(a)]
                if sub in ("user", "users"):
                    yield from (("name", v) for v in tail[:1])
                    yield from (("secret", v) for v in tail[1:2])
                elif sub in ("localgroup", "group"):
                    yield from (("name", v) for v in tail)
                elif sub == "use":
                    yield from (("secret", v) for v in tail if not re.match(r"[\"']?(?:\\\\|[a-z]:|\*|lpt\d|\$)", v, re.I))
                elif sub in ("send", "name"):
                    yield from (("name", v) for v in tail[:1])
            if _ACCOUNT_CMDLET.fullmatch(program):
                yield from (("name", v) for v in plain[:1] if rest and rest[0] == v)
                for j, a in enumerate(rest):
                    o = _option(a)
                    if o and o[0].casefold() in ("name", "newname", "fullname", "description", "displayname", "givenname", "surname"):
                        yield from (("name", v) for v in ([o[1]] if o[1] else _listed(rest, j + 1)))
            if program == "convertto-securestring":
                yield from (("secret", v) for v in plain[:1])
            if program in ("msg", "su", "chown") and plain:
                yield "name", plain[0].split(":")[0]
            if program == "query" and len(plain) > 1 and plain[0].casefold() in ("user", "session"):
                yield "name", plain[1]
            if program in ("icacls", "cacls"):
                for j, a in enumerate(rest[:-1]):
                    if re.match(r"/(?:grant|deny|remove|setowner|findsid|substitute|g|p|r|d)\b", a, re.I):
                        yield "name", rest[j + 1].split(":")[0].lstrip("*")
            if program in ("set", "setx") and len(plain) > 1 and _SECRET_KEY.search(plain[0]) and "=" not in plain[0]:
                yield "secret", plain[1]
            if i == 0 and _after(args, "u", "l") and _after(args, "p"):   # whatever the program is
                yield "name", _after(args, "u", "l")
                yield "secret", _after(args, "p")
            if i == 0:   # a registry value that is named after a secret or a person: /v NAME ... /d VALUE
                named = [_after(args, "v", "name"), _after(args, "d", "value")]
                if all(named):
                    yield "secret" if _SECRET_KEY.search(named[0]) else "name" if _NAME_KEY.search(named[0]) else "", named[1]
    for m in re.finditer(r"credential\s*\(?\s*[\"']([^\"']+)[\"']"
                         r"|(?:gethost\w+|(?:tcp|udp)client|connect\w*|\.send\w*)\s*\(\s*[\"']([^\"']+)[\"']", text, re.I):
        yield "name", m[1] or m[2]
    for m in re.finditer(r"(\w*name|owner|mail)\s+-\w?(?:eq|like|match)\s+[\"']+([^\"']+)"
                         r"|(?:name|caption)\s*(?:=|like)\s*[\"'\\]+([^\"'\\]+)", text, re.I):
        if m[2] and (m[1].casefold() != "name" or re.search(r"-ad|-local|account", text, re.I)):
            yield "name", m[2]
        elif m[3] and re.search(r"account|computersystem|netlogin|\bgroup\b", text, re.I):
            yield "name", m[3]
    for m in re.finditer(r"(?<![\w:\\/.@-])([a-z][\w.-]*):(\d{2,5})(?![\w:.])", text, re.I):
        if int(m[2]) in (21, 22, 23, 25, 53, 80, 88, 135, 139, 389, 443, 445, 636, 1433, 3306, 3389, 5432, 5985, 5986, 8080, 8443):
            yield "name", m[1]
    for m in re.finditer(r"\bcookie:\s*([^\"'\r\n]+)", text, re.I):
        yield "secret", m[1]
    for m in re.finditer(r"\b(?:cifs|termsrv|mssqlsvc|wsman|rpcss|ldap|krbtgt)/([^\s\"'/]+)", text, re.I):
        yield "name", m[1]
    if re.search(r"\bdc=", text, re.I):   # a directory name
        yield from (("name", m[1]) for m in re.finditer(r"\b(?:cn|ou|dc|uid)=([^,;\"'/]+)", text, re.I))
    word = r"(\"[^\"]*\"|'[^']*'|[^\s\"']+)"
    for m in re.finditer(rf"\buser\.\w+[\s=]+{word}|\bcall\s+rename\s+{word}|\bobj=\s*{word}", text, re.I):
        yield "name", m[1] or m[2] or m[3]
    if re.search(r"\bwlan\b", text, re.I):
        yield from (("name", m[1]) for m in re.finditer(rf"\b(?:ssid|name|profile)={word}", text, re.I))
    for m in re.finditer(r"(?:\d{6}-){5,}\d{6}", text):
        yield "secret", "recovery " + m[0]
    # key=value and "key":"value", in any syntax
    for m in re.finditer(r"([A-Za-z_][\w.-]*)[\"']?\s*(=|:(?!\\|/))\s*(\"[^\"\r\n]*\"?|'[^'\r\n]*'?|[^\s\"',;&|)}\]]+)", text):
        if _SECRET_KEY.search(m[1]):
            yield "secret", m[3]
        elif _NAME_KEY.search(m[1]) and (m[2] == "=" or m[3][0] in "\"'"):
            yield "name", m[3]


_TOKENS = re.compile(
    r"AKIA[0-9A-Z]{12,}|ASIA[0-9A-Z]{12,}|gh[opsur]_\w{16,}|github_pat_\w{16,}|glpat-[\w-]{12,}|xox[a-z]-[\w-]{8,}|AIza[\w-]{20,}"
    r"|\bsk-[\w-]{16,}|eyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]*|PRIVATE KEY-----|\b[0-9a-f]{32}:[0-9a-f]{32}\b|\bBearer\s+[^\s\u25a0\"'$]{6,}"
    r"|\bBasic\s+[A-Za-z0-9+/]{8,}", re.I)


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
        self._words: dict[str, str] = {}      # three letters and fewer: a word of its own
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
                group = self._anywhere if len(w) >= 5 and w.casefold() not in GENERIC else self._edges if len(w) == 4 else self._words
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

    def _blank(self, text: str) -> str:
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
            text = "" if not list(_private_quad(version)) else text
        elif version and not list(_private_quad(version)):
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
            t = self._blank(view)
            for pattern, category in self._forbidden:
                if category not in hits and (pattern.search(t) or pattern.search(t.casefold())):
                    hits.add(category)
            hits.update(_addresses(t))
            hits.update(_sids(t))
            if any(_nameable(f) and not _FOLDER_VARIABLE.fullmatch(f) or (f.startswith("$") and not _FOLDER_VARIABLE.fullmatch(f))
                   for f in _folders(t)):
                hits.add("profile-path")
            if any(_nameable(h) for h in _hosts(t)):
                hits.add("host")
            if any(_nameable(p) for p in _mails(t)):
                hits.add("email")
            for category, value in _command(t):
                if category == "secret" and _NO_VARIABLE.match(value):
                    hits.add(category)
                if category and _is_value(value) and _nameable(value):
                    hits.add(category)
            if _TOKENS.search(t):
                hits.add("secret")
            for m in re.finditer(r"FromBase64String\(\s*[\"']([\w+/=-]+)", t, re.I):
                # one encoded word: nothing around it says whether it is a name
                hits.update("encoded-data" for plain in _decoded(m[1])
                            if re.fullmatch(r"[\w.-]{3,}", plain) and _nameable(self._blank(plain)))
            if _unreadable_blob(t):
                hits.add("encoded-data")
            for m in re.finditer(r"windowslive:[^\s;]*name=([^;\s]*)(?:;serviceuri=([^;\s]*))?([^\s]*)", t, re.I):
                if _nameable(m[1]) or (m[2] and _nameable(m[2])) or m[3].strip("*;"):
                    hits.add("device-id")
        return sorted(hits)


def _private_quad(version: str) -> Iterator[str]:
    if re.match(r"10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.", version) and "ip" in set(_addresses(version)):
        yield version


def _unreadable_blob(text: str) -> bool:
    """A long base64 run that does not decode to text: compressed or encrypted, so nobody can check it."""
    for run in re.findall(r"[A-Za-z0-9+/]{60,}={0,2}", text):
        if re.search(r"[a-z]", run) and re.search(r"[A-Z]", run) and re.search(r"\d", run) and max(map(len, run.split("/"))) >= 24:
            try:
                raw = base64.b64decode(run.rstrip("=") + "=" * (-len(run.rstrip("=")) % 4))
            except (binascii.Error, ValueError):
                return True
            if _printable(raw) is None:
                return True
    return False
