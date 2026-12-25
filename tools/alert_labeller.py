#!/usr/bin/env python3
"""Alert labelling tool + real-data lane (WP-2.2).

The owner labels alerts from their own network ONCE and gets per-rule
precision. The lane (every default path is git-ignored):

    dump alerts (alerts.ndjson, make_alert shape) + events (events.ndjson,
    normalized.events docs, siem.ingest_id as the join key)
      ->  python tools/alert_labeller.py export --alerts ... --events ...
      ->  (human) python tools/alert_labeller.py label --alert-id <id> \
             --verdict fp --note "..."
      ->  python tools/alert_labeller.py scrub --dir eval/real/review/ \
             --labels eval/real/labels.jsonl --out eval/real/out/scrubbed/
      ->  python tools/alert_labeller.py publish --src eval/real/out/scrubbed/
             (re-scans every line; refuses on any stamp/digest/ip/host/user hit;
              then lists every word it does not know and stops until a person
              has answered for each one: publish --review)
      ->  python eval/real/grade.py --review-dir eval/real/out/scrubbed/ \
             --labels eval/real/out/scrubbed/labels.jsonl

Privacy rules: everything under ``eval/real/`` that may contain live traffic
is git-ignored, and every OUTPUT path (label/export/scrub/publish/grade) is
refused unless ``git check-ignore`` covers it. SCRUB pseudonymises ips,
hostnames, users and alert ids with HMAC-SHA256 under a secret that is never
written to the output; the stamp is an integrity check, not authenticity, so
``publish`` re-scans the content with patterns of its own and refuses what they
match. Neither step proves a file holds nothing private: docs/guides/labelling.md
lists what passes.

All subcommands are pure file operations; tests are synthetic (tools/test_
alert_labeller.py) and never touch the bus.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

import label_words  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
REAL = ROOT / "eval" / "real"
VERDICTS = ("tp", "fp", "unknown")

# ---- scrub patterns ----------------------------------------------------------
# "(?<![^\W_])" / "(?![^\W_])" = not glued to a letter or digit. Unlike \b, an
# underscore counts as a boundary, so "log_192.168.1.5_old" is still an address.
_IP_RE = re.compile(r"(?<!\d)(?:\d{1,3}\.){3,}\d{1,3}(?!\d)")
# "ip-10-0-0-5", "10_0_0_5"; not the inside of a SID or of a longer number row
_IP_DASHED_RE = re.compile(
    r"(?<!\d)(?<!\d[-_])(?<!S-)\d{1,3}([-_])\d{1,3}\1\d{1,3}\1\d{1,3}(?!\d|[-_]\d)", re.I)
# FTP PORT / PASV: four address numbers and two port numbers, with commas
_IP_COMMA_RE = re.compile(r"(?<![\d,])[1-9]\d{0,2}(?:,\d{1,3}){3}(?=(?:,\d{1,3}){2}(?![\d,]))")
# A candidate only: _v6_part decides. May follow a label ("addr:fe80::1"), may be
# followed by ":", "." or a dotted-quad tail ("2001:db8::10.0.0.5").
_V6_RE = re.compile(
    r"(?<![0-9A-Z])(?<!::)(?=[0-9A-F]{1,4}:|::)[0-9A-F:]{2,60}(?<![0-9A-F]:)"
    r"(?:(?<=:)\d{1,3}(?:\.\d{1,3}){3})?(?![0-9A-Z]|(?:\.\d{1,3}){3})", re.I)
# Where the part before an "@" may begin. A quote inside it ("o'neil") is not a
# new start, which keeps a long "a'a'a'..." linear.
_LOCAL_START = r"(?:(?<![\w.%+'-])|(?<=')(?<![\w.%+'-]')|(?<='')(?<![\w.%+'-]''))"
_EMAIL_RE = re.compile(_LOCAL_START + r"[\w.%+-][\w.%+'-]*@(?:[\w-]+\.)+[^\W\d_](?:[\w-]*[^\W_])")
# What _EMAIL_RE leaves: user@host, user@10.0.0.5, "a b"@x.test, a%40x.test
_AT_RE = re.compile(r"(\"[^\"\r\n]{1,64}\"|" + _LOCAL_START
                    + r"[\w.%+-][\w.%+'-]*?)(@|%40)(?=[\w\[])((?:[\w.-]*\w)?)")
# Everything up to an "@": mail (VERP, SRS) and Kerberos put "=", "&" or "/" in it.
_LOCAL_RE = re.compile(r"(?<![^\s<>()\[\]{}\"',;:|\\@?#])[^\s<>()\[\]{}\"',;:|\\@?#]+(?=@[\w-]+\.[\w-])")
# "to=", "x=1&email=": a key in front of an address, not part of it
_MAIL_KEY_RE = re.compile(
    r"(?:[\w.-]+=[\w.%-]*&)*(?:[\w-]*(?:mail|user|name|from|addr|address|rcpt|sender|login|account|to)|u|q|id)=", re.I)
_REALM_RE = re.compile(r"@(?=[\d.-]*[A-Z])[A-Z0-9-]+(?:\.[A-Z0-9-]+)+(?![\w-])")
_USERINFO_RE = re.compile(r"(?<=://)([^/\s\"'<>:@]+)(?::[^/\s\"'<>]*)?@")
# A dotted name; it is a host up to its last label that looks like a TLD. A label
# that ends in a digit counts too ("dc01.corp.lan1"), file types like ps1 do not.
_DOTTED_RE = re.compile(r"(?<![\w-])[\w-]+(?:\.[\w-]+)+")
_TLD_RE = re.compile(
    r"(?:xn--[\w-]+|[^\W\d_]{2,}|(?!(?:ps|psm|psd|mp|bz|sha|crc|md|base|win|amd|arm|int|uint|utf|ipv|log)\d)"
    r"[^\W\d_]{2,}\d{1,2})(?![^\W_])")
# Host names without a dot: the server of a UNC path or URL, and the names
# Windows setup hands out.
_SERVER_RE = re.compile(
    r"((?<=://)|(?<=:\\/\\/)|(?<![\w:.%)\]}$~+\\/-])[\\/]{2,})([^\W_][\w$-]*)(?![\w$=-]|\.\w)")
# \\?\UNC\server, \Device\Mup\server, and "Path:\\server\share" after text
_UNC_RE = re.compile(r"((?<=\\)(?:UNC|Mup)\\+|(?<!\\)\\\\(?=[\w$-]+\\(?!\\)))([^\W_][\w$-]*)", re.I)
# a personal hidden share: \\server\name$
_SHARE_RE = re.compile(
    r"(?<=\\)(?!(?:ipc|admin|print|fax|sysvol|netlogon|users|wsl)\$)([A-Za-z][\w.-]{1,63})\$(?![\w$])", re.I)
_MACHINE_RE = re.compile(
    r"(?<![^\W_])(?i:DESKTOP|LAPTOP|MININT|WIN)-(?:[A-Z0-9]{7,15}|(?=[a-z]*\d)[a-z0-9]{7,15})(?![^\W_])")
# An AWS ARN names the account number and often the user or bucket.
_ARN_RE = re.compile(r"(?<![^\W_])arn:[\w-]+:[^\s\"',;<>|&]+", re.I)
# A 12-digit AWS account number behind a label
_ACCOUNT_RE = re.compile(
    r"((?:account|owner|recipient)(?:[ _-]?account)?(?:[ _-]?(?:id|number))?\\*[\"']?[ \t]*[:= ][ \t]*\\*[\"']?)"
    r"(\d{12})(?!\d)", re.I)
# LDAP names that end in DC= parts (every Active Directory name does)
_DN_RE = re.compile(
    r"(?<![\w-])(?:(?:CN|OU|DC|UID|O|L|ST|STREET|C)=(?:\\.|[^,=\\\r\n\"<>;/]){0,128},[ ]?){0,32}"
    r"DC=[\w-]+(?:,[ ]?DC=[\w-]+){0,16}", re.I)
_RDN_RE = re.compile(r"(CN|OU|DC|UID|O|L|ST|STREET|C)=((?:\\.|[^,=\\\r\n\"<>;/]){1,128})", re.I)
# DOMAIN\name in text: two segments only, so a longer path is left alone
_DOMAIN_USER_RE = re.compile(
    r"(?<![\w\\/.$%-])([A-Za-z][\w-]{1,14}(?:\.[\w-]+)*)(\\+)([\w$][\w.$-]{0,62}[\w$])(?![\w$\\-]|\.\w)")
# "cifs/SRV1": a Kerberos service name with a host that has no dot
_SPN_RE = re.compile(r"((?<![\w/.])(?:(?i:cifs|ldap|host|mssqlsvc|termsrv|wsman|restrictedkrbhost|rpcss|gc)|HTTP)/)"
                     r"([A-Za-z][\w-]+)(?![\w.-])")
_TILDE_RE = re.compile(r"(?<![\w~\\])~([A-Za-z_][\w.-]{0,63})(?=/)")
# "wmic /node:srv", "-ComputerName srv"
_SWITCH_RE = re.compile(
    r"((?<![\w/])(?:/node:|-computername[ :])[ ]?[\"']?)([^\s\"',;&|<>()$%{\\/-][^\s\"',;&|<>()]{0,255})", re.I)
_NOT_SERVER = frozenset({"localhost", "device", "users", "home", "documents", "windows", "program",
                         "registry", "wsl$"})
# Left of a "\" these are folders, registry hives or built-in authorities, not domains.
_NOT_DOMAIN = frozenset({
    "authority", "service", "builtin", "host", "manager", "apppool", "machine", "windows", "system32",
    "syswow64", "winsxs", "program", "files", "users", "programdata", "appdata", "local", "roaming",
    "locallow", "temp", "tmp", "system", "software", "security", "sam", "hardware", "device", "drivers",
    "config", "tasks", "microsoft", "classes", "currentversion", "services", "run", "runonce", "policies",
    "hklm", "hkcu", "hku", "hkcr", "hkcc", "hkey_users", "desktop", "documents", "downloads", "public",
    "default", "registry", "user", "globalroot", "sessions", "dosdevices", "pipe", "etc", "bin", "lib",
    "var", "usr", "common", "packages", "installer", "assembly", "logs", "data", "cache", "inetpub",
    "wwwroot", "x86", "x64", "release", "debug", "build", "dist", "src", "node_modules", "startup",
    "fonts", "boot", "prefetch", "servicing", "inf"})
_FILE_EXT_RE = re.compile(
    r"\.(?:exe|dll|sys|ps1|psm1|bat|cmd|com|vbs|js|py|sh|msi|lnk|tmp|log|txt|dat|evtx|xml|json|ini|conf|cfg|docx?|"
    r"xlsx?|pdf|zip|db|etl|mui|nls|cat|inf|pf|png|jpg|csv|ya?ml|md|so|ocx|drv|scr|cpl|msc|hta|wsf|jar|bak|old)\Z",
    re.I)
_USER_LABEL = r"user(?:[ _.-]?name)?\\*[\"']?\s*[:=]+>?\s*\\*[\"']?"
_USER_VALUE = (r"(?<=\")[^\"\r\n]{1,256}(?=\")|(?<=')(?:[^'\r\n]|(?<=\w)'(?=\w)){1,256}(?=')"
               r"|(?:[^\s\"',;&|<>]|(?<=\w)'(?=\w)){1,256}")
_USER_RE = re.compile(rf"({_USER_LABEL})({_USER_VALUE})", re.I)
# Other words that label a name in text ("acct=x", "Workstation Name: x").
_HOST_WORDS = (r"(?:s|d|r|l|dvc|src|dst|client|remote|target|source|dest)?[_-]?host(?:[ _-]?name)?"
               r"|(?:target|subject|source|client)?[ _-]?(?:computer|workstation)(?:[ _-]?name)?"
               r"|(?:dev|src|dst|server)[_-]?name|(?:account|target|subject)?[ _-]?domain(?:[ _-]?name)?|fqdn")
_USER_WORDS = (r"acct|(?:target|subject|src|dst)?[ _-]?account(?:[ _-]?name)?|samaccountname|userprincipalname|upn"
               r"|user[_-]?id|(?:s|d|r|src|dst)[_-]?user|login|logon(?:[ _-]?name)?|logname|owner|caller"
               r"|principal(?:[ _-]?name)?|tenant(?:[_-]?id)?|display[ _-]?name|full[ _-]?name")
_LABEL_RE = re.compile(
    rf"(?:(?<![A-Za-z])|(?<=\\[nrt]))((?:(?P<host>{_HOST_WORDS})|{_USER_WORDS})"
    r"\\*[\"']?[ \t]*(?:=>|[:=]+)[ \t]*\\*[\"']?)"
    r"(?P<value>(?<=\")[^\"\r\n]{1,256}(?=\")|(?<=')[^'\r\n]{1,256}(?=')|(?<=\t)[^\t\r\n]{1,256}"
    r"|(?![\w.$-]*=)(?:[^\s\"',;&|<>()\[\]{}=\\]|\\(?=[\w$]))+)", re.I)  # not "login: acct=x"
# Labels searched alone in the raw text, each with the value that may follow it. The
# last entry counts only where a rule took one of its labels: "login: failed" stays.
_WORD_VALUE = (r"(?<=\")[^\"\r\n]{1,256}(?=\")|(?<=')[^'\r\n]{1,256}(?=')|(?<=\t)[^\t\r\n]{1,256}"
               r"|[^\s\"',;&|<>()\[\]{}=]{1,256}")


def _label_alone(words: str) -> re.Pattern:
    return re.compile(rf"(?:(?<![A-Za-z])|(?<=\\[nrt]))(?:{words})\\*[\"']?[ \t]*(?:=>|[:=]+)[ \t]*\\*[\"']?",
                      re.I)


_BEHIND = (
    ("user", re.compile(_USER_LABEL, re.I), re.compile(_USER_VALUE, re.I), False),
    ("host", _label_alone(_HOST_WORDS), re.compile(_WORD_VALUE), False),
    ("user", _label_alone(_USER_WORDS), re.compile(_WORD_VALUE), True),
)
# a drive path or a URL is not a name ("bob:/export" is); the path and address rules take its parts
_PATH_OR_URL_RE = re.compile(
    r"[a-z]:[\\/]|(?:https?|s?ftps?|ssh|telnet|ldaps?|file|smb|cifs|nfs|wss?|tcp|udp|tls|rdp)://", re.I)
# "name@host", as against "@name" or "name@"
_ADDRESS_IN_RE = re.compile(r"(?:[\w.%+-]|(?<=\w)[\"'])(?:@|%40)[\w\[]")
# a quoted key with a string or a list behind it, in JSON held inside a string
_JSON_RE = re.compile(
    r"((?<!\\)\\*\"(?P<key>name|user|host|hostname|owner|login|account|username|email|computer)\\*\"\s*:\s*)"
    r"(\[[^\[\]{}]{0,512}\]|\\*\"[^\"\r\n]{0,256}\")", re.I)
_XML_RE = re.compile(
    r"(<(?:user|computer|hostname|host|workstation|account|domain)(?:\s[^<>]{0,64})?>"
    r"|\bName=\\*[\"']\w{0,32}(?:user|account|computer|workstation|domain|host)\w{0,32}\\*[\"']>)"
    r"([^<>\r\n]{1,256})(?=</)", re.I)
# "user=<name>", "owner=(name)", "acct={name}": a value in brackets behind a label. No two parts side by side may take
# the same character (the value starts and ends with no white space), or a long run of spaces takes hours.
_PARTY_USER = r"(?:(?:source|target|subject|dest(?:ination)?|src|dst)[ _-]?)?user(?:[ _.-]?name)?"
_IN_BRACKETS = r"(?:[^<>()\[\]{}\"'\r\n \t]|(?<=\w)'(?=\w))"
_BRACKET_RE = re.compile(
    # the two look-aheads only save time: a label starts with one of these, and never with two blanks
    rf"((?=[acdfhloprstuw _-])(?![ \t][ \t])"
    rf"(?:(?<![A-Za-z])|(?<=\\[nrt]))(?:(?P<host>{_HOST_WORDS})|{_PARTY_USER}|{_USER_WORDS})"
    r"\\*[\"']?[ \t]*(?:=>|[:=]+)[ \t]*(?:[<(\[{][ \t]*){1,4}(?:\\{0,16}[\"'])?)"
    rf"(?P<value>{_IN_BRACKETS}(?:(?:{_IN_BRACKETS}|[ \t]){{0,254}}?{_IN_BRACKETS})??)"
    r"(?=(?:\\{0,16}[\"'])?[ \t]*[>)\]}])", re.I)
# values behind a label that are not names
_NOT_A_NAME_RE = re.compile(
    r"(?:-+|\(null\)|null|none|nil|n/?a|unknown|true|false|yes|no|localhost|\d+(?:[.:,]\d+)*|0x[0-9a-f]+"
    r"|[$%{<*].*|[\\/].*|[a-z]:[\\/].*)\Z", re.I)
_PSEUDO_RE = re.compile(r"^(?:user|host)-[0-9a-f]{8}\Z")
_ALERT_PSEUDO_RE = re.compile(r"^alert-[0-9a-f]{12}\Z")
# MAC: colon or dash, one separator style per address. No limit on what follows,
# so "mac:<mac>", "<mac>: text" and the iptables MAC= row (two addresses in a
# row) all match. The other spellings are in _MAC_OTHER_RE.
_MAC_RE = re.compile(
    r"(?<![0-9A-Za-z])[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Za-z])")
_MAC_OTHER_RE = re.compile(
    r"(?<![0-9A-Z])(?:[0-9A-F]{4}\.[0-9A-F]{4}\.[0-9A-F]{4}"      # Cisco
    r"|[0-9A-F]{2}(?:_[0-9A-F]{2}){5}"                            # file names
    r"|[0-9A-F]{1,2}(?::[0-9A-F]{1,2}){5}"                        # 0:1b:2c:3:4e:5f
    r"|0x[0-9A-F]{12}"                                            # Windows DHCP events
    r"|(?<!-)[0-9A-F]{4}(?:-[0-9A-F]{4}){2}(?!-)"                 # H3C, Huawei
    r"|(?<!-)[0-9A-F]{6}-[0-9A-F]{6}(?!-)"                        # HP
    r"|(?<!-)(?=[0-9]*[A-F])(?=[A-F]*[0-9])[0-9A-F]{12})(?![0-9A-Z])", re.I)
# Private SIDs: the domain/machine range S-1-5-21-..., and every SID with a long
# number in it (Entra ID S-1-12-1-..., virtual machines, logon sessions). May be
# glued to text ("TaskUserS-1-5-21-...Core"). Well-known SIDs (S-1-5-18,
# S-1-5-32-544, ...) hold short numbers only: public constants, kept readable.
_SID_RE = re.compile(r"S([-_])1\1(?:5\1(?:21)(?:\1\d+)+|\d+(?:\1\d+)*?\1\d{6,}(?:\1\d+)*)", re.I)
_WELLKNOWN_SID_RE = re.compile(r"^S-1-\d+(?:-\d+)*\Z", re.I)
# Profile paths, user segment only. A separator is any run of slashes or
# backslashes (each round of JSON/shell quoting doubles a backslash) or a URL
# escape. The segment may hold spaces and ' , ; ("Sean O'Neill", "Neill, Sean"):
#   1. up to the next separator, whatever is inside;
#   2. up to a closing quote or the end of the line; an apostrophe belongs to the
#      name only between two letters;
#   3. otherwise the first word, so "C:\Users\bob ran x: y" keeps " ran x: y". A
#      spaced name in that position is cut at the space; publish refuses it.
_SEP = r"(?:[\\/]|%5C|%2F)+"
_ROOTS = (r"(?:Users\$?|home\d?|Documents and Settings|(?<=:\\)Profiles|(?<=:/)Profiles"
          r"|(?<=var/)mail|(?<=var/spool/)mail)")
# a separator with an escape in it: the path is URL-escaped from here on
_ESC_SEP = r"[\\/]*(?:%5C|%2F)(?:[\\/]|%5C|%2F)*"
_DOUBLED_ROOT = rf"(?!(?:Users\$?|home\d?){_SEP})"  # "/home//home/x": the folder is the inner one


def _profile_re(skip: str) -> re.Pattern:
    """Root (odd groups) and user segment (even groups), for a plain and for an escaped separator."""
    forms = []
    # Behind a plain slash an escaped one belongs to the folder name: "/home/CORP%5Cbob/x"
    for sep, stop, end in ((r"[\\/]+(?!%5C|%2F)", "", r"[\\/]"), (_ESC_SEP, r"(?!%5C|%2F)", _SEP)):
        inner = stop + r"[^\\/\":*?<>|\r\n\t]"       # inside a segment
        edge = stop + r"[^\\/\":*?<>|\r\n\t ',;]"    # its first and last character
        forms.append(rf"({_ROOTS}{sep}[\"']*){skip}"
                     rf"({edge}(?:(?:{inner}){{0,126}}{edge})?(?={end})"
                     rf"|{edge}(?:(?:(?!'){inner}|(?<=\w)'(?=\w)){{0,126}}{edge})?(?=[\"'\r\n]|$)"
                     rf"|(?:{edge}|(?<=\w)'(?=\w))+)")
    return re.compile(rf"(?:(?<![^\W_])|(?<=%5C)|(?<=%2F))(?<!HKEY_)(?:{'|'.join(forms)})", re.I)


_PROFILE_RE = _profile_re(_DOUBLED_ROOT)
# Then the outer one as well: a profile can itself be called "Home2"
_PROFILE_OUTER_RE = _profile_re("")
_PROFILE_PUBLIC = frozenset({"public", "default", "shared", "all users", "default user"})
# an unexpanded variable or a placeholder where a profile name would be
_PROFILE_VAR_RE = re.compile(
    r"%\w+%|\$\(|\$env:|\$\{?(?:user|username|logname|home|name|u)(?![\w])\}?|\{(?:user|username|name|0)\}", re.I)
_PSEUDO_NET = ipaddress.ip_network("198.18.0.0/15")  # RFC 2544 benchmark range

# Values under these keys are private by key semantics (a bare 'jdoe' matches
# no regex). host-kind keys get host-<h>, the rest user-<h>. Over-scrubbing
# (e.g. process.name) is deliberate: the scrubbed copy is for rule-level grading.
_HOST_KEYS = frozenset({"hostname", "computer", "domain", "host", "fqdn", "workstation", "computername",
                        "computer_name", "host_name", "workstationname", "workstation_name", "domainname",
                        "targetdomainname", "subjectdomainname", "server_name", "servername", "nt_domain",
                        "realm", "sender_domain"})
_NAME_KEYS = _HOST_KEYS | {
    "name", "uid", "username", "user", "account", "upn", "email", "user_name", "targetusername",
    "subjectusername", "src_user", "srcuser", "dst_user", "dstuser", "user_id", "userid", "samaccountname",
    "userprincipalname", "account_name", "accountname", "acct", "logname", "login", "owner", "principal",
    "display_name", "displayname", "full_name", "fullname", "email_addr", "mail", "tenant", "tenant_id",
    "accountid", "account_id", "recipientaccountid", "ownerid", "caller", "run_as", "session_user", "sender",
    "recipient"}
# Fields the WS-2 parsers write a name into under a key too common to list above.
_NAME_PATHS = {("directory", "object_dn"): "user", ("directory", "value"): "user",
               ("ot", "server_id"): "host", ("mcp", "server"): "host"}
# Replaced in their own field only: an attribute value is not a name, and an MCP
# server is often called "files" or "git", which would rewrite every such word.
_NOT_LEARNED = frozenset({("directory", "value"), ("mcp", "server")})
# Never learned as a name: pseudonym prefixes and placeholders
_NEVER_LEARN = frozenset({"user", "host", "alert", "ip6", "mac", "sid", "event", "default", "null", "none",
                          "unknown", "n/a", "localhost"})
# Behind a label, but never a name: label words, placeholders, public folder words
# and the word after an empty field ("user= from 10.0.0.1").
_NOT_BEHIND_RE = re.compile("|".join(
    [_HOST_WORDS, _USER_WORDS, r"user(?:[ _.-]?name)?", "name", "from|for|to|of|on|at|in|by|with|and|or|not|is|was|the",
     *map(re.escape, sorted(_NEVER_LEARN | _NOT_SERVER | _PROFILE_PUBLIC))]), re.I)
# First labels of a host name too common to replace on their own
_GENERIC_LABELS = frozenset({
    "www", "mail", "ftp", "smtp", "imap", "api", "web", "app", "dns", "vpn", "dev", "test", "srv", "server",
    "host", "device", "user", "file", "data", "time", "name", "message", "email", "event", "actor", "auth",
    "cdn", "git", "log", "logs", "proxy", "gateway", "router", "cloud", "portal", "intranet", "admin"})
# Active Directory containers that are not a person or a machine
_AD_CONTAINERS = frozenset({
    "users", "computers", "builtin", "system", "configuration", "schema", "sites", "services",
    "domain controllers", "domain admins", "domain users", "administrators", "managed service accounts",
    "program data", "foreignsecurityprincipals", "deleted objects"})
# Top-level fields that are public rule facts / stamp metadata (never scrubbed).
_SAFE_TOP = frozenset({"rule_id", "rule_title", "level", "score", "time",
                       "event_ids_total", "event_ids_omitted", "verdict", "kind",
                       "deck", "alerts_digest", "scrubbed", "scrub_digest"})
# Top-level fields dropped outright: free text / provenance names.
_DROP_TOP = frozenset({"note", "alerts_source", "events_source"})
# An event id that cannot be a name. Old dumps listed counted values (account
# names) among a distinct-count alert's event_ids.
_OPAQUE_ID_RE = re.compile(
    r"^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|event-[0-9a-f]{12})\Z")


def _is_sid_key(key: str) -> bool:
    k = key.lower()
    return k == "sid" or k.endswith(("_sid", "-sid", ".sid", "usersid"))


def _key_kind(key: str, parent: str = "") -> str:
    """"host", "user" or "": what a value under ``key`` is by its name alone."""
    if key in _HOST_KEYS:
        return "host"
    if key in _NAME_KEYS:
        return "user"
    return _NAME_PATHS.get((parent, key), "")


def _pair_key(node: dict) -> str:
    """{"Name": "TargetUserName", "Value": x}: the key that x really sits under."""
    for k, v in node.items():
        if str(k).lower() in ("name", "key", "field") and isinstance(v, str) and v.lower() in _NAME_KEYS:
            return v.lower()
    return ""


def _utf8(s: str) -> str:
    """``s`` without lone surrogates (a cut emoji), which no UTF-8 file can hold."""
    return s.encode("utf-8", "replace").decode("utf-8")


def _clean(node: object) -> object:
    if isinstance(node, dict):
        return {_utf8(str(k)): _clean(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_clean(v) for v in node]
    return _utf8(node) if isinstance(node, str) else node


def _fold(s: str) -> str:
    return unicodedata.normalize("NFC", s).casefold()


def _profile_user_private(name: str) -> bool:
    """A profile-path user segment that is neither pseudonymised, a public
    profile dir, nor an unexpanded variable (%USERNAME%, $USER)."""
    if _PSEUDO_RE.match(name) or name.lower() in _PROFILE_PUBLIC:
        return False
    return not _PROFILE_VAR_RE.match(name)


def _digest(text: bytes) -> str:
    return hashlib.sha256(text).hexdigest()[:16]


def _is_v6(tok: str) -> bool:
    if tok.count(":") < 2:
        return False
    try:
        ipaddress.IPv6Address(tok)
    except ValueError:
        return False
    return True


def _v6_part(tok: str) -> str:
    """The IPv6 address inside a _V6_RE candidate, or "". One group too many is a
    label made of hex letters ("add:2001:...") or a port."""
    if _is_v6(tok):
        return tok
    for part in (tok.partition(":")[2], tok.rpartition(":")[0]):
        if _is_v6(part) and any(len(g) != 2 for g in part.split(":")):  # else a row of MACs
            return part
    return ""


class Scrubber:
    """One real->pseudonym map per run. Names/ids are HMAC-SHA256 under a
    secret that is never stored in any output (unsalted hashes are
    dictionary-reversible); IPs are keyed the same way but probed until the
    pseudonym is unused, so two real IPs never share one."""

    def __init__(self, secret: Optional[bytes] = None):
        self.key = secret if secret is not None else secrets.token_bytes(32)
        self._ips: dict[str, str] = {}
        self._used: set[str] = set()
        self._known: dict[str, str] = {}   # private value -> "user"|"host"
        self._folded: dict[str, str] = {}  # its casefolded form -> private value
        self._known_re: Optional[re.Pattern] = None
        self._check_re: Optional[re.Pattern] = None
        self._spread_re: Optional[re.Pattern] = None
        self.withheld = 0  # fields replaced whole because a learned name survived in them

    def _h(self, label: str, value: str, n: int) -> str:
        raw = f"{label}:{value}".encode("utf-8", "surrogatepass")
        return hmac.new(self.key, raw, hashlib.sha256).hexdigest()[:n]

    def name(self, kind: str, value: str) -> str:
        return f"{kind}-{self._h(kind, value.lower() if kind == 'host' else value, 8)}"

    def alert_id(self, value: str) -> str:
        # make_alert ids are rule:group:bucket, so they embed the src ip/user
        return f"alert-{self._h('alert', value, 12)}"

    def event_id(self, value: object) -> str:
        if isinstance(value, str) and _OPAQUE_ID_RE.match(value):
            return value
        return f"event-{self._h('event', str(value), 12)}"

    def ip(self, real: str) -> str:
        if real not in self._ips:
            n = 0
            while True:
                idx = int(self._h(f"ip{n}", real, 8), 16) % (_PSEUDO_NET.num_addresses - 2) + 1
                cand = str(_PSEUDO_NET[idx])
                if cand not in self._used:
                    break
                n += 1
            self._used.add(cand)
            self._ips[real] = cand
        return self._ips[real]

    def learn(self, node: object, key: str = "", parent: str = "") -> None:
        """Collect values under name keys so free text elsewhere is cleaned."""
        if isinstance(node, dict):
            pair = _pair_key(node)
            for k, v in node.items():
                if k != "product":  # "Sysmon" is a public name; replacing it everywhere helps nobody
                    kk = str(k).lower()
                    self.learn(v, pair if pair and kk == "value" else kk, key)
        elif isinstance(node, list):
            for v in node:
                self.learn(v, key, parent)
        elif isinstance(node, str):
            node = _utf8(node)
            for dn in _DN_RE.finditer(node):
                self._learn_dn(dn.group(0))
            if _EMAIL_RE.fullmatch(node):
                self._learn_name("user", node.rpartition("@")[0])
            kind = _key_kind(key, parent)
            if not kind or (parent, key) in _NOT_LEARNED:
                return
            self._learn_name(kind, node)
            # "DOMAIN\name" and "name@domain" also teach the name on its own
            m = re.fullmatch(r"([^\\/:@]+)\\+([^\\/:@]+)|([^\\/:@]+)@[^\\/:@]+", node)
            if m and kind != "host":
                if m.group(1):
                    self._learn_name("host", m.group(1))
                self._learn_name("user", m.group(2) or m.group(3))
        elif isinstance(node, (int, float)) and not isinstance(node, bool):
            kind = _key_kind(key, parent)
            if kind and len(str(node)) >= 5:  # a short number would replace counts everywhere
                self._learn_name(kind, str(node))

    def _learn_dn(self, dn: str) -> None:
        parts = [(k.lower(), v.strip()) for k, v in _RDN_RE.findall(dn)]
        labels = [v for k, v in parts if k == "dc"]
        if len(labels) >= 2:
            self._learn_name("host", ".".join(labels))
        if parts and parts[0][0] in ("cn", "uid") and len(parts[0][1]) >= 3 \
                and parts[0][1].lower() not in _AD_CONTAINERS:
            self._learn_name("user", parts[0][1])

    def _learn_name(self, kind: str, value: str) -> None:
        if (len(value) < 2 or _PSEUDO_RE.match(value) or value in self._known
                or value.lower() in _NEVER_LEARN):
            return
        self._known[value] = kind
        self._folded.setdefault(value.casefold(), value)
        self._known_re = self._check_re = self._spread_re = None
        # Windows logs mix "srv.corp.test" with "SRV", and "SRV$" with "SRV"
        if kind == "host" and "." in value and not _IP_RE.fullmatch(value):
            first = value.split(".")[0]
            # not a folder word either: "files.corp.test" must not rewrite "C:\Program Files"
            if len(first) >= 3 and not first.isdigit() and first.lower() not in _GENERIC_LABELS | _NOT_DOMAIN:
                self._learn_name("host", first)
        if value.endswith("$") and len(value) > 3:
            self._learn_name("host", value[:-1])

    def survives(self, text: str) -> bool:
        """Is a learned name still readable in ``text`` once escapes are undone?"""
        if not self._known:
            return False
        if self._check_re is None:
            alt = "|".join(re.escape(_fold(v)) for v in sorted(self._known, key=len, reverse=True))
            self._check_re = re.compile(rf"(?<![^\W_])(?:{alt})(?![^\W_])")
        plain = _OURS_RE.sub(_MARK, _plain(text))
        if any(self._check_re.search(_fold(p)) for p in (plain, plain.replace("+", " "))):
            return True
        # written in pieces: signs, spaces or line breaks between its letters ("a n n a", a black square)
        if self._spread_re is None:
            spread = [r"(?:[^\w\ue000]|_){0,3}".join(map(re.escape, letters)) for v in self._known
                      if len(letters := [c for c in _fold(v) if c.isalnum()]) >= 4]
            self._spread_re = re.compile(rf"(?<![^\W_])(?:{'|'.join(spread) or '(?!)'})(?![^\W_])")
        return bool(self._spread_re.search(_fold(plain)))

    def _as(self, kind: str, value: str) -> str:
        return value if _PSEUDO_RE.match(value) else self.name(kind, value)

    def _names_in(self, value: str, kind: str) -> str:
        """``value`` with every name in it replaced: DOMAIN\\name, name@host, host:port."""
        core = value.rstrip("\\.:!? ")
        if not core or _NOT_A_NAME_RE.match(core):
            return value
        port = re.search(r":\d+\Z", core)
        body = core[:port.start()] if port else core
        parts = re.split(r"([\\/@]+|%5C)", body)
        for i in range(0, len(parts), 2):
            if re.search(r"[^\W_]", parts[i]) and not _IP_RE.fullmatch(parts[i]) \
                    and not _NOT_A_NAME_RE.match(parts[i]):
                parts[i] = self._as(kind if i == len(parts) - 1 else "host", parts[i])
        return "".join(parts) + value[len(body):]

    def text(self, text: str) -> str:
        def v6(m):
            tok = m.group(0)
            part = _v6_part(tok)
            # "::ffff:10.0.0.5": the IPv4 rule below handles the address
            if not part or ("." in part and ipaddress.IPv6Address(part).ipv4_mapped):
                return tok
            return tok.replace(part, f"ip6-{self._h('ip6', part, 8)}")

        def mac(m):
            plain = re.sub(r"[:._-]|^0x", "", ":".join(
                g.zfill(2) for g in m.group(0).lower().replace("-", ":").split(":")))
            return f"mac-{self._h('mac', ':'.join(re.findall('..', plain)), 12)}"

        def rdn(m):
            kind = "host" if m.group(1).lower() == "dc" else "user"
            return f"{m.group(1)}={self._as(kind, m.group(2))}"

        def domain_user(m):
            domain, sep, who = m.groups()
            if (domain.lower() in _NOT_DOMAIN or _FILE_EXT_RE.search(who)
                    or re.match(r"u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}", who)):  # an escaped character
                return m.group(0)
            return self._as("host", domain) + sep + self._as("user", who)

        def local_part(m):
            local = m.group(0)
            key = _MAIL_KEY_RE.match(local)
            keep = key.group(0) if key else ""
            rest = local[len(keep):]
            # "/" is a Kerberos instance only in front of an UPPER-CASE realm; else a path
            if "=" in rest or "&" in rest or ("/" in rest and not rest.startswith("/")
                                              and _REALM_RE.match(m.string, m.end())):
                return keep + self.name("user", rest)
            return local

        def email(m):
            local, _, dom = m.group(0).rpartition("@")
            return f"{self._as('user', local)}@{self.name('host', dom)}"

        def at(m):
            who, sign, where = m.groups()
            if where and not _IP_RE.match(where):  # an address is the IPv4 rule's job
                where = self._as("host", where)
            return self._as("user", who.strip('"')) + sign + where

        def server(m):
            if m.group(2).lower() in _NOT_SERVER:
                return m.group(0)
            return m.group(1) + self._as("host", m.group(2))

        def ipv4(m):
            octets = m.group(0).split(".")
            if len(octets) > 5:  # an address at the end of an SNMP OID: replace it all
                return self.ip(m.group(0))
            return ".".join([self.ip(".".join(octets[:4])), *octets[4:]])  # tcpdump: <ip>.<port>

        def dashed(m):
            octets = re.split("[-_,]", m.group(0))
            return self.ip(".".join(octets)) if all(int(o) < 256 for o in octets) else m.group(0)

        def profile(m):
            who = m.group(m.lastindex)
            if not _profile_user_private(who):
                return m.group(0)
            return m.group(m.lastindex - 1) + self.name("user", who)

        def outer_profile(m):
            root = m.group(m.lastindex - 1).rstrip("\\/\"'").lower()
            who = m.group(m.lastindex).lower()
            if root.endswith(who) or (root.endswith("home") and who == "users"):
                return m.group(0)  # "/home//home/x": the folder written twice is no name
            return profile(m)

        def host(m):
            labels = m.group(0).split(".")
            for i in range(len(labels) - 1, 0, -1):
                tld = _TLD_RE.match(labels[i])
                if tld:
                    real = ".".join([*labels[:i], tld.group(0)])
                    name = real.lstrip("-_.")
                    if name == tld.group(0):  # "_.map": nothing in front of it
                        break
                    return real[:-len(name)] + self.name("host", name) + m.group(0)[len(real):]
            return m.group(0)

        def user(m):
            value = m.group(2)
            core = value.rstrip("\\.:!? ")
            parts = re.split(r"([\\/@]+|%5C)", core)  # DOMAIN\name, name@host
            for i in range(0, len(parts), 2):
                if re.search(r"[^\W_]", parts[i]) and not _IP_RE.fullmatch(parts[i]):
                    parts[i] = self._as("user" if i == len(parts) - 1 else "host", parts[i])
            return m.group(1) + "".join(parts) + value[len(core):]

        def label(m):
            return m.group(1) + self._names_in(m.group("value"), "host" if m.group("host") else "user")

        def bracketed(m):
            value = m.group("value").strip()
            if _NOT_A_NAME_RE.match(value) or not re.search(r"[^\W\d_]", _OURS_RE.sub("", value)):
                return m.group(0)
            return m.group(1) + self.name("host" if m.group("host") else "user", value)

        def quoted(m):
            kind = "host" if m.group("key").lower() in ("host", "hostname", "computer") else "user"
            return m.group(1) + re.sub(r"(?<=\")[^\"\\\[\],\r\n][^\"\\\r\n]*(?=\\*\")",
                                       lambda q: self._names_in(q.group(0), kind), m.group(3))

        def known(m):
            real = m.group(0)
            if real not in self._known:
                real = self._folded.get(real.casefold(), real)
            return self.name(self._known.get(real, "user"), real)

        text = _DN_RE.sub(lambda m: _RDN_RE.sub(rdn, m.group(0)), _utf8(text))
        # An S3 key can hold a profile folder with a space ("arn:aws:s3:::b/home/Ann Smith/x"),
        # where the ARN rule would stop: the folder goes first.
        if "arn:" in text.lower():
            text = _PROFILE_OUTER_RE.sub(outer_profile, _PROFILE_RE.sub(profile, text))
        text = _ARN_RE.sub(lambda m: self.name("user", m.group(0)), text)
        # IPv6 before MAC: six short groups inside an address are not a MAC.
        text = _V6_RE.sub(v6, text)
        text = _MAC_OTHER_RE.sub(mac, _MAC_RE.sub(mac, text))
        text = _SID_RE.sub(
            lambda m: f"sid-{self._h('sid', m.group(0).upper().replace('_', '-'), 8)}", text)
        text = _LOCAL_RE.sub(local_part, text)
        text = _USERINFO_RE.sub(lambda m: self._as("user", m.group(1)) + "@", text)
        text = _PROFILE_OUTER_RE.sub(outer_profile, _PROFILE_RE.sub(profile, text))
        # Rules below can take the label word itself ("host/username:", "x\nuser=",
        # "ssh.account:"), so the user= and label rules run here first as well. A
        # "name@host" waits for the address rules, which tell the name from the host.
        def early(rule):
            return lambda m: m.group(0) if _ADDRESS_IN_RE.search(m.group(0)) else rule(m)

        text = _LABEL_RE.sub(early(label), _USER_RE.sub(early(user), text))
        text = _SPN_RE.sub(lambda m: m.group(1) + self._as("host", m.group(2)), text)
        text = _TILDE_RE.sub(lambda m: "~" + self._as("user", m.group(1)), text)
        text = _DOMAIN_USER_RE.sub(domain_user, text)
        text = _AT_RE.sub(at, _EMAIL_RE.sub(email, text))
        text = _SERVER_RE.sub(server, text)
        text = _UNC_RE.sub(server, text)
        text = _SHARE_RE.sub(lambda m: self._as("user", m.group(1)) + "$", text)
        text = _MACHINE_RE.sub(lambda m: self.name("host", m.group(0)), text)
        text = _SWITCH_RE.sub(lambda m: m.group(1) + self._names_in(m.group(2), "host"), text)
        text = _IP_RE.sub(ipv4, text)
        text = _IP_DASHED_RE.sub(dashed, text)
        text = _IP_COMMA_RE.sub(dashed, text)
        text = _ACCOUNT_RE.sub(lambda m: m.group(1) + self.name("user", m.group(2)), text)
        text = _DOTTED_RE.sub(host, text)
        text = _USER_RE.sub(user, text)
        text = _LABEL_RE.sub(label, text)
        text = _JSON_RE.sub(quoted, text)
        text = _XML_RE.sub(lambda m: m.group(1) + self._names_in(m.group(2), "user"), text)
        text = _BRACKET_RE.sub(bracketed, text)
        if self._known:
            if self._known_re is None:
                alt = "|".join(re.escape(v) for v in sorted(self._known, key=len, reverse=True))
                self._known_re = re.compile(rf"(?<![^\W_])(?:{alt})(?![^\W_])", re.I)
            text = self._known_re.sub(known, text)
        return text

    def _left_behind(self, raw: str, out: str) -> str:
        """``out`` without the names that stand behind a user or host label in ``raw``.

        The rules run one after another, and one can take the label word itself
        ("home/username: x"), so that nothing marks x any more. Comparing with the
        raw text does not depend on their order. It applies to this field only."""
        words = set(re.findall(r"[^\W_]+", re.sub("%5C|%2F|%40", " ", out, flags=re.I)))
        left: dict[str, str] = {}
        seen: set[tuple[str, bool]] = set()  # each part is judged once: "user=user=..." repeats them
        for kind, label, value, only_taken in _BEHIND:
            # fewer labels than in the raw text: a rule took one
            taken = len(label.findall(out)) < len(label.findall(raw))
            if only_taken and not taken:
                continue
            for found in label.finditer(raw):
                v = value.match(raw, found.end())
                if not v or _PATH_OR_URL_RE.match(v.group()):
                    continue
                # behind "name:/export" stands a path, not more names
                head = re.split(r":[\\/]", v.group(), maxsplit=1)[0]
                for part in re.split(r"[\\/@:=]+|(?i:%5C|%2F|%40)", head):
                    part = part.strip(".!?$ ")
                    if (part, taken) in seen:
                        continue
                    seen.add((part, taken))
                    # Where a label was taken, another rule may have rewritten a piece of the
                    # value ("name-10.1.2.3"), so its words count on their own too.
                    single = [w for w in re.findall(r"[^\W_]+", part) if len(w) > 1
                              and not (kind == "host" and w.lower() in _GENERIC_LABELS)] if taken else []
                    for name in (part, *single):
                        first = re.search(r"[^\W_]+", name)
                        if (first and len(name) > 1 and first.group() in words and not _OURS_RE.fullmatch(name)
                                # a long number can be a staff number used as the login
                                and (not _NOT_A_NAME_RE.match(name)
                                     or (re.fullmatch(r"\d{5,}", name) and (taken or kind == "user")))
                                and not _NOT_BEHIND_RE.fullmatch(name)):
                            left[name] = kind
        if not left:
            return out
        names = "|".join(re.escape(p) for p in sorted(left, key=len, reverse=True))
        # group 1: a pseudonym, left as it is. An escaped separator ends a word too.
        rx = re.compile(rf"({_OURS_RE.pattern})|(?:(?<![^\W_])|(?<=(?i:%5C))|(?<=(?i:%2F))|(?<=%40))(?:{names})(?![^\W_])")
        return rx.sub(lambda m: m.group(1) or self.name(left[m.group()], m.group()), out)

    def _checked(self, value: str) -> str:
        """The scrubbed ``value``; a pseudonym for all of it if a learned name is left."""
        out = self._left_behind(_utf8(value), self.text(value))
        if self.survives(out):
            self.withheld += 1
            return self.name("user", value)
        return out

    def _walk(self, node: object, key: str, top: bool, parent: str = "") -> object:
        if isinstance(node, dict):
            out: dict = {}
            pair = _pair_key(node)
            for k, v in node.items():
                if top and k in _DROP_TOP:
                    continue
                if top and k in _SAFE_TOP and not isinstance(v, (dict, list)):
                    out[k] = v
                elif top and k == "missing_event_ids" and isinstance(v, list):
                    out[k] = [self.event_id(x) for x in v]
                else:
                    kk = str(k).lower()
                    out[self._checked(k)] = self._walk(v, pair if pair and kk == "value" else kk, False, key)
            return out
        if isinstance(node, list):
            return [self._walk(v, key, False, parent) for v in node]
        kind = _key_kind(key, parent)
        if isinstance(node, str) and node:
            if key == "alert_id":
                return self.alert_id(node)
            if kind:
                return self.name(kind, node)
            if _is_sid_key(key):
                if _WELLKNOWN_SID_RE.match(node) and not _SID_RE.search(node):
                    return node
                return self.name("user", node)
            return self._checked(node)
        if kind and isinstance(node, (int, float)) and not isinstance(node, bool):
            return self.name(kind, str(node))
        return node

    def scrub_doc(self, doc: dict) -> dict:
        """Recurse into EVERY string leaf and key (no field is assumed public),
        replacing known-private values wherever they appear in free text."""
        doc = _clean(doc)  # type: ignore[assignment]
        self.learn(doc)
        return self._walk(doc, "", True)  # type: ignore[return-value]


# ---- publish re-scan ---------------------------------------------------------
# Written apart from the scrub's patterns, so a shape the scrub cannot see is not
# invisible here by construction. It is stricter on purpose: it first undoes
# quoting and escaping, takes out the pseudonyms the scrub writes, and refuses the
# outlines of identifiers listed below, also inside a longer word. It knows no
# names, so a bare name passes. What both sides share: the key lists, the SID-key
# rule, _SAFE_TOP, _NOT_SERVER, _NOT_DOMAIN, _FILE_EXT_RE and _OPAQUE_ID_RE; a
# gap in one of those is a gap in both. A refused record is fixed in the REVIEW
# file, then scrubbed again.
_MARK = "\ue000"  # stands for one pseudonym; a private-use character, not \w
_OURS_RE = re.compile(r"(?:user|host|sid|ip6|word)-[0-9a-f]{8}|(?:mac|alert|event)-[0-9a-f]{12}"
                      r"|(?<!\d)198\.1[89]\.\d{1,3}\.\d{1,3}(?!\d)")
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
# A user or host pseudonym where a label sits, with a name still behind it: the scrub
# took the label word ("host/username: x"), so nothing else knows x is a name. ":"
# counts only in front of one last word; "host-...: connection reset" is a message.
_NAMED_RE = re.compile(r"(?:user|host)-[0-9a-f]{8}")
_EATEN_LABEL_RE = re.compile(
    "\ue001(?:=[\"']?(?:[^\\W\\d_]|\ue001 {1,2}[A-Z][a-z]{2,})"
    "|[ \t]*:[ \t]+[\"']?[^\\W\\d_][\\w.$-]*[\"']?[ \t]*(?=$|[\r\n\"',;)\\]}]))")
_SCAN = tuple((kind, re.compile(rx, re.I)) for kind, rx in (
    ("sid", r"s[-_.:/ ]?1[-_.:/](?:5[-_.:/]21[-_.:/ ]\d|\d{1,2}(?:[-_.:/]\d{1,10})*[-_.:/]\d{6,10}(?!\d))"),
    ("sid", r"(?<!\d)\d{6,10}([-_])\d{6,10}\1\d{6,10}(?!\d)"),       # a SID without its head
    ("sid", r"01[0-9a-f]{2}0{10}[0-9a-f]{2}15000000[0-9a-f]{8}"),    # a binary SID in hex
    ("mac", r"(?<!\d)[0-9a-f]{1,2}(?::[0-9a-f]{1,2}){5}|(?<!\d)[0-9a-f]{2}([-_.])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}"),
    ("mac", r"(?<![0-9a-f.])[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}(?![0-9a-f]|\.\d)"),
    ("mac", r"(?<![\w-])(?:[0-9a-f]{4}(?:-[0-9a-f]{4}){2}|[0-9a-f]{6}[-:][0-9a-f]{6})(?![\w-])"),
    ("mac", r"(?<!\\b[0-9a-f]{2} )(?<![0-9a-z])(?:[0-9a-f]{2} ){5}[0-9a-f]{2}(?![0-9a-z])(?! [0-9a-f]{2}(?![0-9a-z]))"),
    ("mac", r"(?<![0-9a-f-])(?=[0-9]*[a-f])(?=[a-f]*[0-9])[0-9a-f]{12}(?![0-9a-f])|0x[0-9a-f]{12}(?![0-9a-f])"),
    # twelve digits or twelve letters: a MAC without separators, or an AWS account
    ("mac", r"(?<![\w.-])(?:[0-9]{12}|[a-f]{12})(?![\w-]|\.\w)"),
    # a DHCP client id or DUID, which end in the MAC
    ("mac", r"(?<![0-9a-f])(?:01(?=[0-9]*[a-f])[0-9a-f]{12}|000[13]0001[0-9a-f]{12,20})(?![0-9a-f])"),
    ("ipv4", r"(?<!\d)\d{1,3}(?:\.\d{1,3}){3}(?!\d)"),
    ("ipv4", r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){1,2}\.\*"),
    ("ipv4", r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){2}/(?:[89]|[12]\d|3[0-2])(?!\d)"),
    ("ipv4", r"(?<![\d,])[1-9]\d{0,2}(?:,\d{1,3}){5}(?![\d,])"),      # FTP PORT / PASV
    ("ipv4", r"saddr=0[0-9a-f]{15,}"),                                # auditd socket address in hex
    ("user", r"arn:[\w-]+:[\w-]*:"),  # an AWS ARN
    ("user", rf"{_MARK}'(?!s(?![a-z]))[^\W_]"),                       # "<pseudonym>'Neill"
    # "User Name: <pseudonym> Zedmann", "user=<pseudonym>,Anna": the rest of a name
    ("user", rf"(?:user|account)[ _-]?name\s*[:=]+\s*{_MARK} {{1,2}}(?-i:[A-Z])(?-i:[a-z]){{2,}}"),
    ("user", rf"user\w{{0,16}}\s*[:=]+\s*{_MARK},\s*(?-i:[A-Z])(?-i:[a-z])+(?!\w*\s*[:=])"),
    ("user", r"(?:^|(?<=[\s=:\"'(/]))~[a-z_][\w.-]{0,63}/"),          # ~name/
    ("host", r"(?<![\w/.])(?:(?:cifs|ldap|host|mssqlsvc|termsrv|wsman|restrictedkrbhost|rpcss|gc)|(?-i:HTTP))"
             r"/(?-i:[A-Za-z])[\w-]+(?![\w.-])"),                          # cifs/SRV1
    # an @ between two things of which one is not a pseudonym, text stuck to the
    # local part, and the display name in front of an address
    ("email", rf"[\w.+%'\"!#$&*-]@[\w\[\"{_MARK}]|{_MARK}@[\w\"]|[\w.+%!#$*?~^-]{_MARK}@|[\w\"'.)]\s*<{_MARK}@"),
    ("host", r"[^\W_][-_]*\.(?:xn--[\w-]+|[^\W\d_]{2,})(?![^\W_])"),
    ("host", r"(?<![\w.-])[a-z][\w-]*(?:\.[a-z0-9-]+)*\."            # "dc01.corp.lan1"
             r"(?!(?:ps|psm|psd|mp|bz|sha|crc|md|base|win|amd|arm|int|uint|utf|ipv|log)\d)[a-z]{2,}\d{1,2}(?![\w.-])"),
    ("host", rf"[\w-]\.{_MARK}|{_MARK}\.[^\W\d_]{{2,}}(?![^\W_])"),
    ("host", r"(?:desktop|laptop|minint|win)-(?:(?-i:[A-Z0-9]{6,15})|(?=[a-z]*\d)[a-z0-9]{6,15})(?![^\W_])"),
    ("host", r"(?<![a-z0-9])(?:desktop|laptop)-(?!(?:manager|session|runtime|entries|windows|service|release"
             r"|version|defined|machine)(?![a-z0-9]))[a-z]{7}(?![a-z0-9])"),
))
# Four numbers with dashes or underscores, whatever stands around them. Dates and
# well-known SIDs are taken out first.
_SCAN_DASHED_RE = re.compile(rf"(?<![0-9]){_OCTET}([-_])(?:{_OCTET}\1){{2}}{_OCTET}(?![0-9])")
_SCAN_DATE_RE = re.compile(r"(?<![0-9])(?:19|20)\d\d[-_](?:0\d|1[0-2])[-_](?:[0-2]\d|3[01])"
                           r"(?:[-_t](?:[01]\d|2[0-3])(?:[-_][0-5]\d){1,2})?(?![0-9])", re.I)
_SCAN_SIDHEAD_RE = re.compile(r"(?<![a-z])s-1(?:-\d{1,10})+", re.I)
_SCAN_SERVER_RE = re.compile(rf"(?:://|(?<![\w:.%)\]}}$~+\\/{_MARK}-])[\\/]{{2,}})([^\\/\s:\"'<>?#]+)")
# "Path:\\server\share", \\?\UNC\server, \Device\Mup\server
_SCAN_UNC_RE = re.compile(r"(?:(?<=\\)(?:unc|mup)\\+|(?<!\\)\\\\(?=[\w$-]+\\(?!\\)))([^\\\s\"'?.<>]+)", re.I)
_SCAN_SHARE_RE = re.compile(
    rf"{_MARK}\\+(?!(?:ipc|admin|print|fax|sysvol|netlogon)\$)[a-z][\w.-]{{1,63}}\$(?![\w$])", re.I)
_SCAN_PROFILE_RE = re.compile(
    r"(?<![^\W_])(?<!hkey_)(?:users\$?|home\d?|documents and settings|(?<=:/)profiles|(?<=var/)mail"
    r"|(?<=var/spool/)mail)/(?!(?:users\$?|home\d?)/)[\"']*([^/\r\n\"]*)", re.I)
_SCAN_USER_RE = re.compile(
    r"user(?:[ _.-]?name)?[\"'/]*\s*[:=]+>?\s*/*(\"[^\"\r\n]*|'[^'\r\n]*|[^\s\"',;&|<>]*)", re.I)
# A wider list of labels than the scrub's: refusing is cheap, replacing is not.
_SCAN_LABELS = (
    r"(?!localhost)(?:[a-z]{0,8}[_ -]?host(?:[ _-]?name)?|(?:computer|workstation)(?:[ _-]?name)?"
    r"|(?:dev|src|dst|server|domain|account)[ _-]?name|acct|account|domain|fqdn|samaccountname|userprincipalname"
    r"|upn|user[ _-]?id|[sdr]user|login|logon|logname|owner|caller|principal|tenant|display[ _-]?name"
    r"|full[ _-]?name|cn)")
_SCAN_LABEL_RE = re.compile(
    rf"(?:(?<![a-z])|(?<=\\[nrt])){_SCAN_LABELS}"
    r"[\"'\\]*\]?[ \t]*(?:=>|[:=]+)[ \t]*[\"'\\\[]*(?![\w.$-]*=)([^\s\"',;&|<>()\[\]{}=]*)", re.I)
# "user=<name>", "owner=(name)", "SourceUserName: <<name>>"
_SCAN_USER_LABEL = r"(?:(?:source|target|subject|dest(?:ination)?|src|dst)[ _-]?)?user(?:[ _.-]?name)?"
_SCAN_BRACKET_RE = re.compile(
    rf"(?:(?<![a-z])|(?<=\\[nrt]))(?:{_SCAN_USER_LABEL}|{_SCAN_LABELS})"
    r"[\"'\\]*[ \t]*(?:=>|[:=]+)[ \t]*(?:[<(\[{][ \t]*){1,4}[ \t\"'\\]*"
    r"((?:[^<>()\[\]{}\"\r\n \t'\\][^<>()\[\]{}\"\r\n]*)?)(?![^<>()\[\]{}\"\r\n \t'\\])"
    r"(?![\"\\]*\s*:)", re.I)   # not a JSON key: {"name": ...}
# The second word of a name: "user=<pseudonym> Zedmann". Not one expression: a line is split once into words and
# signs, and _second_words walks them forward. Behind the pseudonym of a user key, every word up to the next "key=" or
# "key:" that looks like a name is refused. In doubt it refuses: a false alarm costs a person one look.
_PIECE_RE = re.compile(r"[=:]+>?|[^\S\r\n]+|[,;()\[\]{}<>\"|]+|[^\s=:,;()\[\]{}<>\"|]+")
_USER_KEY_RE = re.compile(
    r"(?<![a-z])(?:(?:(?:source|target|subject|dest(?:ination)?|src|dst)[ _-]?)?user(?:[ _.-]?name)?|user[ _-]?id|acct"
    r"|account(?:[ _-]?name)?|samaccountname|upn|userprincipalname|[sdr]user|login|logon(?:[ _-]?name)?|logname|owner"
    r"|caller|principal(?:[ _-]?name)?|display[ _-]?name|full[ _-]?name|real[ _-]?name)$")
_USER_KEY_ENDS = ("user", "name", "acct", "account", "upn", "login", "logon", "owner", "caller", "principal", "id")
_FULL_NAME_KEY_RE = re.compile(r"(?:user|display|full|real)[ _.-]?name$")   # also a lower-case word is a name there
# words that follow a name in a log, or start the next field; none of them is taken for a name
_NOT_SECOND = frozenset("""logged logon log login failed succeeded success from on at to for with in by via port is was has
had not and or of the a an ran run started stopped opened closed denied accepted rejected locked unlocked created deleted
added removed changed updated requested attempted connected disconnected session account access password authentication
authorization error warning info ok did does will could cannot out new invalid unknown user host domain workstation source
target subject client server status type reason result action process service message event permission executing command
security group member object privileges exit pid id name code logged-on""".split())
_A_NAME_RE = re.compile(r"[^\W\d_][\w'\u2019-]*")
_FIELD_NAME_RE = re.compile(r"[a-z](?:Id|ID|Type|Name|Guid|GUID|Sid|SID|Address|Port|Domain|Code|Time|Status|Process)$")
_DOMAIN_NAMED_RE = re.compile(rf"{_MARK}\\+{_MARK}")


def _looks_like_a_name(word: str, lower: bool) -> bool:
    word = word.strip(".!?'\"\\*`&+#~^%$@/-")
    return bool(_MARK not in word and _A_NAME_RE.fullmatch(word) and word.lower() not in _NOT_SECOND
                and not _FIELD_NAME_RE.search(word) and (lower or not word[0].islower()))


def _second_words(plain: str) -> int:
    """How many words behind a user's pseudonym look like the rest of the name. One pass over each line."""
    found = 0
    for line in re.split(r"[\r\n]+", re.sub(r"\\+([nrt])?", lambda m: " " if m[1] else m[0], plain)):
        if _MARK not in line:
            continue
        pieces = _PIECE_RE.findall(line)
        looking = lower = False   # behind a user's pseudonym; a lower-case word counts too
        expected: Optional[bool] = None   # a user key was read, its value comes next: does lower case count
        held = before = ""   # the last word, not yet judged, as it may be a key; the word before it
        for i, piece in enumerate(pieces):
            if piece[0] in "=:":
                key = held.strip("\\'*`").lower()[-48:]
                full = f"{before.strip(chr(92) + '*`').lower()[-48:]} {key}"
                names = [k for k in (key, full) if k.endswith(_USER_KEY_ENDS) and _USER_KEY_RE.search(k)]
                if looking and not names and piece[0] == ":":
                    # "Zedmann: denied" may be a name; "usid:41" and "C:\x" are fields and drives
                    after = pieces[i + 1][:1] if i + 1 < len(pieces) else ""
                    if not (after.isdigit() or after in ("\\", "/")):
                        found += _looks_like_a_name(held, lower)
                looking = False
                expected = any(_FULL_NAME_KEY_RE.search(k) for k in names) if names else None
                held = before = ""
            elif _MARK in piece or any(c.isalnum() for c in piece):
                if looking:
                    found += _looks_like_a_name(held, lower)
                before, held = held, piece
                if expected is not None:
                    if _MARK in piece:
                        looking, lower, held = True, expected, ""
                    expected = None
                elif _DOMAIN_NAMED_RE.search(piece):
                    looking, lower, held = True, False, ""
        if looking:
            found += _looks_like_a_name(held, lower)
    return found


# Four or more single letters with anything but letters and digits between them: a name written in pieces.
_SCAN_SPELLED_RE = re.compile(
    rf"(?<![^\W_])[^\W\d_](?:(?:[^\w{_MARK}\ue001]|_)+[^\W\d_](?![^\W_])){{3,}}")
_SCAN_JSON_RE = re.compile(
    r"\"(?:name|user|host|hostname|owner|login|account|username|user_name|email|computer)[\"\\]*\s*:\s*\\*"
    r"(\[[^\[\]{}]*\]|\"[^\"\\\r\n]*)", re.I)
_SCAN_XML_RE = re.compile(
    r"(?:<(?:user|computer|hostname|host|workstation|account|domain)(?:\s[^<>]{0,100})?"
    r"|\bname=[\"'\\]*\w{0,32}(?:user|account|computer|workstation|domain|host)\w{0,32}[\"'\\]*)"
    r">([^<>\r\n]*)<", re.I)
_SCAN_SWITCH_RE = re.compile(r"(?:/node:|-computername[ :])\s*[\"']?([^\s\"',;&|<>()]+)", re.I)
# DOMAIN\name; a pseudonym on one side only is as much a leak as none
_SCAN_DOMAIN_RE = re.compile(
    rf"(?<![\w\\/.$%{_MARK}-])({_MARK}|[a-z][\w.-]{{1,63}})\\+({_MARK}|[\w$][\w.$-]{{0,62}}[\w$])"
    rf"(?![\w$\\{_MARK}-]|\.\w)", re.I)
# "\Foxit " in front of "Reader\": the last words of a folder name with spaces
_SCAN_FOLDER_RE = re.compile(r"\\(?:[A-Z(][\w().&+'-]* )+\Z")
# an LDAP name, and each of its parts
_SCAN_DN_RE = re.compile(r"(?<![\w-])(?:cn|ou|dc|uid)\s*=[^,=\r\n]{0,128},\s*(?:cn|ou|dc|o)\s*=", re.I)
_SCAN_RDN_RE = re.compile(r"(?<![\w-])(cn|ou|dc|uid|o|l|st|street)\s*=([^,;\"'\r\n)<>\]}]{0,256})", re.I)
# everything in front of an "@"
_SCAN_LOCAL_RE = re.compile(r"(?<![^\s<>()\[\]{}\"',;:|\\@?#])[^\s<>()\[\]{}\"',;:|\\@?#]+(?=@)")
_SCAN_KEY_RE = re.compile(
    r"(?:[\w.-]+=[\w.%\ue000-]*&)*(?:[\w-]*(?:mail|user|name|from|addr|address|rcpt|sender|login|account|to)"
    r"|u|q|id)=", re.I)
_SCAN_PUBLIC_RE = re.compile(
    r"\(?null|none|nil|n/?a|unknown|true|false|yes|no|localhost|\d+(?:[.:,/]\d+)*|0x[0-9a-f]+", re.I)


# variation selectors (also the Japanese ones): nobody sees them inside a word
_SELECTORS_RE = re.compile("[\u180b-\u180f\ufe00-\ufe0f\U000e0100-\U000e01ef]")


def _plain(s: str) -> str:
    """``s`` with look-alike characters, URL/HTML/JSON escapes and [.] undone."""
    s = "".join(c for c in unicodedata.normalize("NFKC", s) if unicodedata.category(c) != "Cf")
    s = _SELECTORS_RE.sub("", s)
    for _ in range(3):  # quoted more than once
        s = urllib.parse.unquote(html.unescape(s))
    s = re.sub(r"(?<!\\)\\+u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    # \x40, \x5c: punctuation only, so that a folder called x64 stays a folder
    s = re.sub(r"(?<!\\)\\+x(2[0-9a-fA-F]|3[a-fA-F]|40|5[b-fB-F]|60)", lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r"(?<!\\)\\+/", "/", s).replace("\u3002", ".")
    return re.sub(r"[\[({]([.:@])[\])}]", r"\1", s)


def _value_left(value: str) -> bool:
    """Does a value behind a label still hold (part of) a name?"""
    v = value.strip().rstrip("\\.:!?-")
    if not v or v[0] in "$%{<*/-" or re.match(r"[a-z]:[\\/]", v, re.I) or _SCAN_PUBLIC_RE.fullmatch(v):
        return False
    return bool(re.search(r"[^\W\d_]", v.replace(_MARK, "")))


def _profile_leftover(seg: str) -> bool:
    """Does this path segment after Users/ or home/ still hold (part of) a name?"""
    if seg.startswith(_MARK):
        # "<pseudonym>'Neill", "<pseudonym>, Sean", "<pseudonym> (Marie)": a name the
        # scrub may have cut. A drive letter after it is the next path.
        rest = re.match(r"(?:[._-]|['\u2019,;]? *\(?)([^\W_]+)(:?)", seg[1:])
        return bool(rest and not (len(rest.group(1)) == 1 and rest.group(2)))
    if seg[:1].isspace() or re.match(r"%\w+%|\$\(|\$env:|\$\{?(?:user|username|logname|home|name|u)(?!\w)"
                                     r"|\{(?:user|username|name|0)\}|\*|\.(?:ssh|cache|config|local)(?!\w)"
                                     r"|\.+(?![\w.])", seg, re.I):
        return False
    if re.match(r"(?:public|default(?: user)?|shared|all users)(?![^\W_])", seg, re.I):
        return False
    return bool(re.search(r"[^\W_]", seg))


def _dn_hits(plain: str) -> list[str]:
    if not _SCAN_DN_RE.search(plain):
        return []
    hits = []
    for m in _SCAN_RDN_RE.finditer(plain):
        value = m.group(2)
        if m.group(1).lower() == "dc":  # a DNS label ends at a space
            value = (re.split(r"[\s(]", value.strip()) or [""])[0]
        value = value.strip().rstrip(".:!?\\/")
        if value != _MARK and re.search(r"[^\W_]", value):
            hits.append("ldap-name")
    return hits


def _text_hits(s: str) -> list[str]:
    plain = _OURS_RE.sub(_MARK, _plain(s).replace(_MARK, ""))
    flat = re.sub(r"[\\/]+", "/", plain)  # any number of either separator is one
    hits = [kind for kind, rx in _SCAN for _ in rx.finditer(flat)]
    named = _OURS_RE.sub(_MARK, _NAMED_RE.sub("\ue001", _plain(s).replace("\ue001", "")))
    hits += ["eaten-label" for _ in _EATEN_LABEL_RE.finditer(named)]
    bare = _SCAN_SIDHEAD_RE.sub(" ", _SCAN_DATE_RE.sub(" ", flat))
    hits += ["ipv4" for _ in _SCAN_DASHED_RE.finditer(bare)]
    for m in re.finditer(r"[0-9a-f:]+", flat, re.I):
        groups = [g for g in m.group(0).split(":") if g]
        if (("::" in m.group(0) and any(len(g) in (3, 4) and re.search(r"\d", g) for g in groups))
                or len(groups) >= 8):
            hits.append("ipv6")
    hits += ["profile-path" for m in _SCAN_PROFILE_RE.finditer(flat) if _profile_leftover(m.group(1))]
    hits += ["host" for m in _SCAN_SERVER_RE.finditer(plain)
             if re.match(r"\w", m.group(1)) and m.group(1).lower() not in _NOT_SERVER
             and not re.match(r"(?:cn|ou|dc|uid|o)=", m.group(1), re.I)]
    hits += ["host" for rx in (_SCAN_UNC_RE, _SCAN_SWITCH_RE) for m in rx.finditer(plain)
             if _value_left(m.group(1)) and m.group(1).lower() not in _NOT_SERVER]
    hits += ["user" for _ in _SCAN_SHARE_RE.finditer(plain)]
    hits += ["user" for m in _SCAN_USER_RE.finditer(flat) if re.search(r"[^\W_]", m.group(1))]
    hits += ["labelled-name" for rx in (_SCAN_LABEL_RE, _SCAN_XML_RE) for m in rx.finditer(plain)
             if _value_left(m.group(1))]
    for m in _SCAN_JSON_RE.finditer(plain):
        items = re.findall(r"\"([^\"\\,\[\]]+)", m.group(1))
        hits += ["labelled-name" for item in items if _value_left(item)]
    for m in _SCAN_DOMAIN_RE.finditer(plain):
        domain, who = m.groups()
        if domain[0].isupper() and _SCAN_FOLDER_RE.search(plain, max(0, m.start() - 80), m.start()):
            continue
        if not (domain == who == _MARK) and domain.lower() not in _NOT_DOMAIN and not _FILE_EXT_RE.search(who):
            hits.append("domain-user")
    hits += _dn_hits(plain)
    hits += ["bracketed-name" for m in _SCAN_BRACKET_RE.finditer(plain) if _value_left(m.group(1))]
    hits += ["second-word"] * _second_words(plain)
    hits += ["spelled" for m in _SCAN_SPELLED_RE.finditer(plain) if not _switches(plain, m)]
    for m in _SCAN_LOCAL_RE.finditer(plain):
        key = _SCAN_KEY_RE.match(m.group(0))
        rest = m.group(0)[len(key.group(0)) if key else 0:]
        # "bounce-77-name=<pseudonym>@", "name/<pseudonym>@<pseudonym>"
        if rest and rest != _MARK and (rest[-1] == _MARK or rest[-1].isalnum()) and ("=" in rest or "&" in rest
                                       or (rest.endswith("/" + _MARK) and not rest.startswith(("/", _MARK))
                                           and not plain.startswith("@", m.start() - 1)
                                           and plain.startswith("@" + _MARK, m.end()))):
            hits.append("email")
    return hits


def _switches(text: str, row: re.Match) -> bool:
    """A row of one-letter switches ("-x -z -v") or folders ("/a/b/c"): every letter has the same "-" or "/" before it."""
    before = {text[i - 1] if i else "" for i in (row.start() + m.start() for m in re.finditer(r"[^\W\d_]", row.group()))}
    return before in ({"-"}, {"/"})


def _spelled_fields(values: object) -> bool:
    """Four or more fields or list items in a row that each hold one letter. A value of signs only does not end a row."""
    row = 0
    for value in values:  # type: ignore[attr-defined]
        if not isinstance(value, str):
            row = 0
            continue
        found = re.search(r"[^\W_](?:.*[^\W_])?", _SELECTORS_RE.sub("", value), re.S)   # without the signs around it
        core = found.group() if found else ""
        if re.fullmatch(r"[^\W\d_]", core):
            row += 1
            if row >= 4:
                return True
        elif core:
            row = 0
    return False


def find_private(node: object, path: str = "$", key: str = "", top: bool = True,
                 parent: str = "") -> list[str]:
    """Independent re-scan of a SCRUBBED record: returns 'path: kind' hits
    (never the private value itself). publish uses it because a stamp is
    self-declared and must not be trusted on its own."""
    hits: list[str] = []
    if isinstance(node, (dict, list)) and _spelled_fields(node.values() if isinstance(node, dict) else node):
        hits.append(f"{path}: spelled")
    if isinstance(node, dict):
        pair = _pair_key(node)
        for k, v in node.items():
            if top and k in _SAFE_TOP and not isinstance(v, (dict, list)):
                # Copied as is by the scrub. A rule id looks like a host name, and a
                # rule title may name a program, so a two-part name passes in one.
                found = _text_hits(str(v))
                if k == "rule_id":
                    found = [h for h in found if h not in ("host", "user")]
                elif not re.search(r"[\w-]+(?:\.[\w-]+){2}|\\\\|//", str(v)):
                    found = [h for h in found if h != "host"]
                hits += [f"{path}.{k}: {h}" for h in found]
                continue
            if top and k == "missing_event_ids" and isinstance(v, list):
                hits += [f"{path}.{k}[{i}]: event id not pseudonymised" for i, x in enumerate(v)
                         if not (isinstance(x, str) and _OPAQUE_ID_RE.match(x))]
                continue
            in_key = _text_hits(str(k))
            hits += [f"{path}.<key>: {h}" for h in in_key]
            kk = str(k).lower()
            hits += find_private(v, f"{path}.{'<key>' if in_key else k}",
                                 pair if pair and kk == "value" else kk, False, key)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            hits += find_private(v, f"{path}[{i}]", key, False, parent)
    elif isinstance(node, str) and node:
        if key == "alert_id":
            if not _ALERT_PSEUDO_RE.match(node):
                hits.append(f"{path}: alert_id not pseudonymised")
        elif _key_kind(key, parent):
            if not _PSEUDO_RE.match(node):
                hits.append(f"{path}: name field not pseudonymised")
        elif _is_sid_key(key) and not _PSEUDO_RE.match(node):
            if not re.fullmatch(r"S-1(?:-\d{1,5})+", node, re.I) or node.upper().startswith("S-1-5-21-"):
                hits.append(f"{path}: sid field not pseudonymised")
        else:
            hits += [f"{path}: {h}" for h in _text_hits(node)]
    elif _key_kind(key, parent) and isinstance(node, (int, float)) and not isinstance(node, bool):
        hits.append(f"{path}: name field not pseudonymised")
    return hits


def export_alerts(alerts: list[dict], events: list[dict]) -> list[dict]:
    """Join alerts with their contributing events (siem.ingest_id).

    Pure and total (the testable core). An alert's contributing events are
    its ``event_ids`` that exist in the events dump, in the SAME order as the
    alert carries them; the triggering event (``trigger_event_id``) is always
    included first when present in the dump. Unknown ids are listed under
    ``missing_event_ids``; ids the alert's own cap cut are carried as
    ``event_ids_omitted`` so the reviewer sees the truncation, never a
    silent gap.
    """
    by_id: dict = {}
    for ev in events:
        ii = None
        if isinstance(ev, dict):
            siem = ev.get("siem")
            ii = siem.get("ingest_id") if isinstance(siem, dict) else None
        if isinstance(ii, str) and ii:
            by_id.setdefault(ii, ev)
    out = []
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        aids = alert.get("event_ids")
        ids = list(aids) if isinstance(aids, list) else []
        tid = alert.get("trigger_event_id")
        ordered: list[str] = []
        if isinstance(tid, str) and tid and tid not in ordered:
            ordered.append(tid)
        for i in ids:
            if i not in ordered:
                ordered.append(i)
        om = alert.get("event_ids_omitted")
        omitted = om if isinstance(om, int) and not isinstance(om, bool) and om > 0 else 0
        contrib = []
        missing = []
        for i in ordered:
            if i in by_id:
                contrib.append(by_id[i])
            else:
                missing.append(i)
        rec = {
            "alert_id": alert.get("alert_id"),
            "rule_id": alert.get("rule_id"),
            "rule_title": alert.get("rule_title"),
            "level": alert.get("level"),
            "score": alert.get("score"),
            "time": alert.get("time"),
            "src_endpoint": alert.get("src_endpoint"),
            "contributing_events": contrib,
            "missing_event_ids": missing,
            "event_ids_omitted": omitted,
            "event_ids_total": len(ids) + omitted,
        }
        out.append(rec)
    return out


def load_jsonl(path: Path) -> tuple[list[dict], int]:
    malformed = 0
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            malformed += 1
            continue
        if isinstance(obj, dict):
            out.append(obj)
        else:
            malformed += 1
    return out, malformed


def write_review(out_dir: Path, records: list[dict], src_alerts: Path,
                 src_events: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "alerts.jsonl"
    lines = [json.dumps(r) for r in records]
    # header line carries provenance + the input digests (not the data!)
    header = {"deck": "fengarde-labeller-v1", "kind": "review-export",
              "alerts_source": src_alerts.name,
              "events_source": src_events.name,
              "alerts_digest": _digest(json.dumps(records, sort_keys=True).encode())}
    payload = json.dumps(header) + "\n" + "\n".join(lines) + "\n"
    target.write_text(payload, encoding="utf-8", newline="\n")
    return target


def read_review_file(path: Path) -> list[dict]:
    lines = path.read_text(encoding="utf-8").splitlines()
    out = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict) and "alert_id" in obj:
            out.append(obj)
    return out


def _read_labels(path: Path) -> list[dict]:
    """Strict read: a corrupt line is an error, never silently dropped."""
    if not path.exists():
        return []
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"{path}:{n}: malformed label line ({exc}); refusing to "
                             f"rewrite the file - fix or remove that line by hand") from exc
        if not isinstance(rec, dict) or not isinstance(rec.get("alert_id"), str):
            raise ValueError(f"{path}:{n}: not a label record; refusing to rewrite "
                             f"the file - fix or remove that line by hand")
        out.append(rec)
    return out


def label_append(labels_path: Path, alert_id: str, verdict: str,
                 note: str = "", *, override: bool = False) -> int:
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {VERDICTS}")
    labels_path.parent.mkdir(parents=True, exist_ok=True)
    existing = _read_labels(labels_path)  # raises BEFORE anything is written
    if not override and any(e.get("alert_id") == alert_id for e in existing):
        return 1  # duplicate: use --override
    existing = [e for e in existing if e.get("alert_id") != alert_id]
    existing.append({"alert_id": alert_id, "verdict": verdict, "note": note})
    tmp = labels_path.with_name(labels_path.name + ".tmp")
    with tmp.open("w", encoding="utf-8", newline="\n") as fh:
        for e in existing:
            fh.write(json.dumps(e) + "\n")
    os.replace(tmp, labels_path)  # atomic: a crash never leaves a truncated file
    return 0


def _stamp(rec: dict) -> dict:
    body = {k: v for k, v in rec.items() if k not in ("scrubbed", "scrub_digest")}
    return {**body, "scrubbed": True,
            "scrub_digest": _digest(json.dumps(body, sort_keys=True).encode())}


def _label_view(rec: dict) -> dict:
    """Label records keep only alert_id + verdict (the free-text note is dropped)."""
    if "verdict" in rec:
        return {"alert_id": rec.get("alert_id"), "verdict": rec["verdict"]}
    return rec


def read_jsonl_strict(path: Path) -> list[dict]:
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"{path.name}:{n}: not JSON ({exc})") from exc
        if not isinstance(rec, dict):
            raise ValueError(f"{path.name}:{n}: not a JSON object")
        out.append(rec)
    return out


def _scrubbed_bytes(src: Path, scrubber: Scrubber) -> bytes:
    """A JSONL file scrubbed line by line; every output line is stamped."""
    recs = read_jsonl_strict(src)
    scrubbed = [_stamp(scrubber.scrub_doc(_label_view(r))) for r in recs]
    return "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in scrubbed).encode("utf-8")


def scrub_file(src: Path, dst_dir: Path, scrubber: Scrubber) -> Path:
    payload = _scrubbed_bytes(src, scrubber)  # before anything is written
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / src.name
    dst.write_bytes(payload)
    return dst


def is_scrubbed(doc: dict) -> bool:
    """Stamp present AND digest consistent (integrity only, not authenticity)."""
    return bool(doc.get("scrubbed") is True and isinstance(doc.get("scrub_digest"), str)
                and _stamp(doc)["scrub_digest"] == doc["scrub_digest"])


def read_scrubbed(src_dir: Path) -> list[tuple[str, list[dict]]]:
    """Every file with its records. Validates EVERY line of EVERY file
    (stamp + digest + independent private-value re-scan)."""
    if not src_dir.is_dir():
        raise NotADirectoryError(str(src_dir))
    files = [p for p in sorted(src_dir.iterdir()) if p.is_file() and p.suffix != ".lock"]
    checked: list[tuple[str, list[dict]]] = []
    for nr, path in enumerate(files, 1):
        named = _text_hits(path.stem)
        if named:
            raise ValueError(f"file {nr} of {len(files)}: the file NAME looks private - the lane "
                             f"refuses to publish ({'; '.join(named[:5])})")
        try:
            recs = read_jsonl_strict(path)
            # publish what is scanned below, not the file text: a repeated JSON key
            # would keep a value there that no reader and no scan ever sees
            checked.append((path.name, recs))
            json.dumps(recs, ensure_ascii=False).encode("utf-8")  # half an emoji fails here, not when it is written
        except (ValueError, OSError) as exc:
            raise ValueError(f"{path.name}: unreadable/not JSONL ({exc})") from exc
        if not recs:  # a scrub that failed halfway must not pass as a clean, empty set
            raise ValueError(f"{path.name}: no records - the lane refuses to publish an empty file")
        for n, rec in enumerate(recs, 1):
            if not is_scrubbed(rec):
                raise ValueError(
                    f"{path.name}:{n}: NOT scrubbed - the lane refuses to publish "
                    f"unscrubbed data (run the scrub step first)")
            hits = find_private(rec)
            if hits:
                raise ValueError(
                    f"{path.name}:{n}: stamped but still looks private - the lane "
                    f"refuses to publish ({'; '.join(hits[:5])})")
    return checked


def publish_dir(src_dir: Path, dst_dir: Path, words: Optional[label_words.WordCheck] = None) -> int:
    """Copy scrubbed files only: every line passes read_scrubbed, and a person has
    answered for every word that is not known (label_words.UnknownWords if not).
    Without ``words`` nobody has answered for any."""
    files = read_scrubbed(src_dir)
    words = words or new_word_check(None)
    done = []
    for (name, before), (_, after) in zip(files, words.apply(files)):
        after = [rec if rec == old else _stamp(rec) for old, rec in zip(before, after)]
        for n, rec in enumerate(after, 1):
            if find_private(rec):   # a replaced word can be the label that explained the next one
                raise ValueError(f"{name}:{n}: looks private after a word was replaced - the lane refuses to publish; "
                                 "correct that text in the review file and scrub again")
        done.append((name, "".join(json.dumps(rec, ensure_ascii=False) + "\n" for rec in after).encode("utf-8")))
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name, payload in done:
        (dst_dir / name).write_bytes(payload)
    return len(files)


def new_word_check(answers: Optional[Path]) -> label_words.WordCheck:
    return label_words.WordCheck(label_words.Answers(answers), _OURS_RE)


def ensure_ignored(path: Path, *, is_dir: bool = False) -> None:
    """Refuse an output path that `git check-ignore` does not cover (fail
    closed: git missing / path outside the repo / tracked file all refuse)."""
    probe = (path / ".probe") if is_dir else path
    try:
        rc = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", "--",
                             str(probe.resolve())], capture_output=True).returncode
    except OSError:
        rc = 1
    if rc != 0:
        raise ValueError(f"refusing to write {path}: not covered by .gitignore "
                         f"(live data must stay under the git-ignored eval/real/ area)")


# ---------------------------------------------------------------- CLI -------

def cmd_export(args) -> int:
    try:
        ensure_ignored(args.out, is_dir=True)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    alerts, a_bad = load_jsonl(args.alerts)
    events, e_bad = load_jsonl(args.events)
    records = export_alerts(alerts, events)
    target = write_review(args.out, records, args.alerts, args.events)
    trunc = [r for r in records if r["event_ids_omitted"]]
    print(f"exported {len(records)} review records -> {target} "
          f"(malformed lines skipped: alerts {a_bad}, events {e_bad}; "
          f"events joined: {sum(len(r['contributing_events']) for r in records)})")
    if trunc:
        print(f"TRUNCATED: {len(trunc)} alert(s) lost {sum(r['event_ids_omitted'] for r in trunc)} "
              f"contributing event id(s) to the alert's own cap (event_ids_omitted); "
              f"their review is NOT complete")
    return 0


def cmd_label(args) -> int:
    try:
        ensure_ignored(args.jsonl)
        rc = label_append(args.jsonl, args.alert_id, args.verdict,
                          args.note or "", override=args.override)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if rc == 1:
        print(f"error: alert {args.alert_id} already labelled (use --override)",
              file=sys.stderr)
        return 2
    print(f"labelled {args.alert_id} as {args.verdict} -> {args.jsonl}")
    return 0


def cmd_scrub(args) -> int:
    try:
        ensure_ignored(args.out, is_dir=True)
        secret = args.secret_file.read_bytes().strip() if args.secret_file else None
        if secret is not None and not secret:
            raise ValueError("--secret-file is empty")
        srcs = sorted(p for p in args.dir.iterdir() if p.is_file()) if args.dir.is_dir() \
            else [args.dir]
        skipped = [p.name for p in srcs if p.suffix != ".jsonl"]
        srcs = [p for p in srcs if p.suffix == ".jsonl"]
        if args.labels:
            srcs.append(args.labels)
        scr = Scrubber(secret)
        for path in srcs:  # learn every private name first so free text in ANY file is cleaned
            for rec in read_jsonl_strict(path):
                scr.learn(rec)
        for path in srcs:
            if scr.survives(path.stem):
                raise ValueError("a file NAME holds a name from the records; rename that file")
        payloads = [(path.name, _scrubbed_bytes(path, scr)) for path in srcs]
        args.out.mkdir(parents=True, exist_ok=True)
        for name, payload in payloads:  # only once every file has scrubbed
            (args.out / name).write_bytes(payload)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"scrubbed {len(srcs)} file(s) -> {args.out} (skipped non-.jsonl: {len(skipped)}; "
          f"secret {'from file' if secret else 'random per run, not stored'})")
    if scr.withheld:
        print(f"{scr.withheld} field(s) replaced whole: a name from the records was still readable in them")
    return 0


def cmd_publish(args) -> int:
    try:
        ensure_ignored(args.dst, is_dir=True)
        ensure_ignored(args.words)
        words = new_word_check(args.words)
        if args.review:
            if not sys.stdin.isatty():
                raise ValueError("--review asks a person about one word after the other; it needs a terminal")
            files = read_scrubbed(args.src)
            while found := words.unanswered(files):     # a replacement can leave a new word of a longer one
                if not label_words.review(words, found):
                    print(f"stopped: nothing published; the answers so far are in {args.words}", file=sys.stderr)
                    return 3
        n = publish_dir(args.src, args.dst, words)
    except label_words.UnknownWords as exc:
        print("PRIVATE: this list can hold names and passwords. Do not share it.")
        print("\n".join(label_words.render(exc.found or exc.left)))
        if exc.found:
            print(f"error: nothing published: nobody has answered for {len(exc.found)} word(s) that this tool does not know. "
                  f"Go through them one by one with: publish --review", file=sys.stderr)
        else:
            print(f"error: nothing published: {len(exc.left)} word(s) cannot be replaced where they stand (encoded, one letter "
                  f"in each field, or in a file name). Correct them in the review file, then scrub again", file=sys.stderr)
        return 3
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"published {n} scrubbed file(s) -> {args.dst}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("export", help="join alert dump + event dump into review records")
    p.add_argument("--alerts", required=True, type=Path)
    p.add_argument("--events", required=True, type=Path)
    p.add_argument("--out", type=Path, default=REAL / "review")
    p.set_defaults(fn=cmd_export)

    p = sub.add_parser("label", help="record a tp/fp/unknown verdict")
    p.add_argument("--jsonl", type=Path, default=REAL / "labels.jsonl")
    p.add_argument("--alert-id", required=True)
    p.add_argument("--verdict", required=True, choices=VERDICTS)
    p.add_argument("--note", default=None)
    p.add_argument("--override", action="store_true")
    p.set_defaults(fn=cmd_label)

    p = sub.add_parser("scrub", help="pseudonymise review files (+ labels) with a secret key")
    p.add_argument("--dir", required=True, type=Path, help="review dir (or one .jsonl file)")
    p.add_argument("--labels", type=Path, help="labels.jsonl to scrub in the SAME run "
                   "(alert ids are pseudonymised, so review and labels must share one run)")
    p.add_argument("--out", type=Path, default=REAL / "out" / "scrubbed")
    p.add_argument("--secret-file", type=Path, help="file holding the HMAC secret (keep it "
                   "private); default: random per run, never stored")
    p.set_defaults(fn=cmd_scrub)

    p = sub.add_parser("publish", help="copy scrubbed files, refuse anything else; "
                       "exit 3: there are words nobody has answered for")
    p.add_argument("--src", type=Path, default=REAL / "out" / "scrubbed")
    p.add_argument("--dst", type=Path, default=REAL / "out" / "published")
    p.add_argument("--review", action="store_true", help="ask about each word the tool does not know, one after the other")
    p.add_argument("--words", type=Path, default=REAL / "words.jsonl", help="the answers so far (private, never committed)")
    p.set_defaults(fn=cmd_publish)
    return ap


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
