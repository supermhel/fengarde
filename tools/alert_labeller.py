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
             (re-scans every line; refuses on any stamp/digest/ip/host/user hit)
      ->  python eval/real/grade.py --review-dir eval/real/out/scrubbed/ \
             --labels eval/real/out/scrubbed/labels.jsonl

Privacy rules: everything under ``eval/real/`` that may contain live traffic
is git-ignored, and every OUTPUT path (label/export/scrub/publish/grade) is
refused unless ``git check-ignore`` covers it. SCRUB pseudonymises ips,
hostnames, users and alert ids with HMAC-SHA256 under a secret that is never
written to the output; the stamp is an integrity check, not authenticity, so
``publish`` independently re-scans the content and refuses on any private-
looking value.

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
# A candidate only: _v6_part decides. May follow a label ("addr:fe80::1"), may be
# followed by ":", "." or a dotted-quad tail ("2001:db8::10.0.0.5").
_V6_RE = re.compile(
    r"(?<![0-9A-Z])(?<!::)(?=[0-9A-F]{1,4}:|::)[0-9A-F:]{2,60}(?<![0-9A-F]:)"
    r"(?:(?<=:)\d{1,3}(?:\.\d{1,3}){3})?(?![0-9A-Z]|(?:\.\d{1,3}){3})", re.I)
_EMAIL_RE = re.compile(
    r"(?<![\w.%+-])[\w.%+-][\w.%+'-]*@(?:[\w-]+\.)+[^\W\d_](?:[\w-]*[^\W_])")
# What _EMAIL_RE leaves: user@host, user@10.0.0.5, "a b"@x.test, a%40x.test
_AT_RE = re.compile(
    r"(\"[^\"\r\n]{1,64}\"|(?<![\w.%+-])[\w.%+-][\w.%+'-]*?)(@|%40)(?=[\w\[])((?:[\w.-]*\w)?)")
_USERINFO_RE = re.compile(r"(?<=://)([^/\s\"'<>:@]+)(?::[^/\s\"'<>]*)?@")
# A dotted name; it is a host up to its last label that looks like a TLD.
_DOTTED_RE = re.compile(r"(?<![\w-])[\w-]+(?:\.[\w-]+)+")
_TLD_RE = re.compile(r"(?:xn--[\w-]+|[^\W\d_]{2,})(?![^\W_])")
# Host names without a dot: the server of a UNC path or URL, and the names
# Windows setup hands out.
_SERVER_RE = re.compile(
    r"((?<=://)|(?<![\w:.%)\]}$~+\\/-])[\\/]{2,})([^\W_][\w$-]*)(?![\w$-]|\.\w)")
_MACHINE_RE = re.compile(
    r"(?<![^\W_])(?i:DESKTOP|LAPTOP|MININT|WIN)-(?:[A-Z0-9]{7,15}|(?=[a-z]*\d)[a-z0-9]{7,15})(?![^\W_])")
# An AWS ARN names the account number and often the user or bucket.
_ARN_RE = re.compile(r"(?<![^\W_])arn:[\w-]+:[^\s\"',;<>|&]+", re.I)
_NOT_SERVER = frozenset({"localhost", "device", "users", "home", "documents", "windows", "program",
                         "registry", "wsl$"})
_USER_RE = re.compile(
    r"(user(?:[ _-]?name)?\\*[\"']?\s*[:=]+\s*\\*[\"']?)"
    r"((?<=\")[^\"\r\n]{1,256}(?=\")|(?<=')[^'\r\n]{1,256}(?=')|[^\s\"',;&|<>]{1,256})", re.I)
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
    r"|(?<!-)(?=\d*[A-F])(?=[A-F]*\d)[0-9A-F]{12})(?![0-9A-Z])", re.I)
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
_IN = r"(?!%5C|%2F)[^\\/\":*?<>|\r\n\t]"       # inside a segment
_EDGE = r"(?!%5C|%2F)[^\\/\":*?<>|\r\n\t ',;]"  # its first and last character
_PROFILE_RE = re.compile(
    rf"((?:(?<![^\W_])|(?<=%5C)|(?<=%2F))(?<!HKEY_)(?:Users|home|Documents and Settings){_SEP}[\"']*)"
    rf"({_EDGE}(?:(?:{_IN}){{0,126}}{_EDGE})?(?={_SEP})"
    rf"|{_EDGE}(?:(?:(?!'){_IN}|(?<=\w)'(?=\w)){{0,126}}{_EDGE})?(?=[\"'\r\n]|$)"
    rf"|(?:{_EDGE}|(?<=\w)'(?=\w))+)", re.I)
_PROFILE_PUBLIC = frozenset({"public", "default", "shared", "all users", "default user"})
_PSEUDO_NET = ipaddress.ip_network("198.18.0.0/15")  # RFC 2544 benchmark range

# Values under these keys are private by key semantics (a bare 'jdoe' matches
# no regex). host-kind keys get host-<h>, the rest user-<h>. Over-scrubbing
# (e.g. process.name) is deliberate: the scrubbed copy is for rule-level grading.
_HOST_KEYS = frozenset({"hostname", "computer", "domain", "host", "fqdn", "workstation"})
_NAME_KEYS = _HOST_KEYS | {"name", "uid", "username", "user", "account", "upn", "email"}
# Top-level fields that are public rule facts / stamp metadata (never scrubbed).
_SAFE_TOP = frozenset({"rule_id", "rule_title", "level", "score", "time",
                       "event_ids_total", "event_ids_omitted", "verdict", "kind",
                       "deck", "alerts_digest", "scrubbed", "scrub_digest"})
# Top-level fields dropped outright: free text / provenance names.
_DROP_TOP = frozenset({"note", "alerts_source", "events_source"})


def _is_sid_key(key: str) -> bool:
    k = key.lower()
    return k == "sid" or k.endswith(("_sid", "-sid", ".sid", "usersid"))


def _profile_user_private(name: str) -> bool:
    """A profile-path user segment that is neither pseudonymised, a public
    profile dir, nor an unexpanded variable (%USERNAME%, $USER)."""
    if _PSEUDO_RE.match(name) or name.lower() in _PROFILE_PUBLIC:
        return False
    return not name.startswith(("%", "$", "{"))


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

    def _h(self, label: str, value: str, n: int) -> str:
        return hmac.new(self.key, f"{label}:{value}".encode(), hashlib.sha256).hexdigest()[:n]

    def name(self, kind: str, value: str) -> str:
        return f"{kind}-{self._h(kind, value.lower() if kind == 'host' else value, 8)}"

    def alert_id(self, value: str) -> str:
        # make_alert ids are rule:group:bucket, so they embed the src ip/user
        return f"alert-{self._h('alert', value, 12)}"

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

    def learn(self, node: object, key: str = "") -> None:
        """Collect values under name keys so free text elsewhere is cleaned."""
        if isinstance(node, dict):
            for k, v in node.items():
                if k != "product":  # "Sysmon" is a public name; replacing it everywhere helps nobody
                    self.learn(v, str(k).lower())
        elif isinstance(node, list):
            for v in node:
                self.learn(v, key)
        elif isinstance(node, str) and key in _NAME_KEYS:
            self._learn_name("host" if key in _HOST_KEYS else "user", node)
            # "DOMAIN\name" and "name@domain" also teach the name on its own
            m = re.fullmatch(r"([^\\/:@]+)\\+([^\\/:@]+)|([^\\/:@]+)@[^\\/:@]+", node)
            if m and key not in _HOST_KEYS:
                if m.group(1):
                    self._learn_name("host", m.group(1))
                self._learn_name("user", m.group(2) or m.group(3))

    def _learn_name(self, kind: str, value: str) -> None:
        if (len(value) >= 2 and not _PSEUDO_RE.match(value) and value not in self._known
                and value.lower() not in ("user", "host", "alert", "ip6", "mac", "sid")):  # pseudonym prefixes
            self._known[value] = kind
            self._folded.setdefault(value.casefold(), value)
            self._known_re = None

    def _as(self, kind: str, value: str) -> str:
        return value if _PSEUDO_RE.match(value) else self.name(kind, value)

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
            octets = re.split("[-_]", m.group(0))
            return self.ip(".".join(octets)) if all(int(o) < 256 for o in octets) else m.group(0)

        def profile(m):
            who = m.group(2)
            if not _profile_user_private(who):
                return m.group(0)
            return m.group(1) + self.name("user", who)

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

        def known(m):
            real = m.group(0)
            if real not in self._known:
                real = self._folded.get(real.casefold(), real)
            return self.name(self._known.get(real, "user"), real)

        text = _ARN_RE.sub(lambda m: self.name("user", m.group(0)), text)
        # IPv6 before MAC: six short groups inside an address are not a MAC.
        text = _V6_RE.sub(v6, text)
        text = _MAC_OTHER_RE.sub(mac, _MAC_RE.sub(mac, text))
        text = _SID_RE.sub(
            lambda m: f"sid-{self._h('sid', m.group(0).upper().replace('_', '-'), 8)}", text)
        text = _USERINFO_RE.sub(lambda m: self._as("user", m.group(1)) + "@", text)
        text = _PROFILE_RE.sub(profile, text)
        text = _AT_RE.sub(at, _EMAIL_RE.sub(email, text))
        text = _SERVER_RE.sub(server, text)
        text = _MACHINE_RE.sub(lambda m: self.name("host", m.group(0)), text)
        text = _IP_RE.sub(ipv4, text)
        text = _IP_DASHED_RE.sub(dashed, text)
        text = _DOTTED_RE.sub(host, text)
        text = _USER_RE.sub(user, text)
        if self._known:
            if self._known_re is None:
                alt = "|".join(re.escape(v) for v in sorted(self._known, key=len, reverse=True))
                self._known_re = re.compile(rf"(?<![^\W_])(?:{alt})(?![^\W_])", re.I)
            text = self._known_re.sub(known, text)
        return text

    def _walk(self, node: object, key: str, top: bool) -> object:
        if isinstance(node, dict):
            out: dict = {}
            for k, v in node.items():
                if top and k in _DROP_TOP:
                    continue
                if top and k in _SAFE_TOP:
                    out[k] = v
                else:
                    out[self.text(k)] = self._walk(v, k.lower(), False)
            return out
        if isinstance(node, list):
            return [self._walk(v, key, False) for v in node]
        if isinstance(node, str) and node:
            if key == "alert_id":
                return self.alert_id(node)
            if key in _NAME_KEYS:
                return self.name("host" if key in _HOST_KEYS else "user", node)
            if _is_sid_key(key):
                if _WELLKNOWN_SID_RE.match(node) and not _SID_RE.search(node):
                    return node
                return self.name("user", node)
            return self.text(node)
        if key in _NAME_KEYS and isinstance(node, (int, float)) and not isinstance(node, bool):
            return self.name("host" if key in _HOST_KEYS else "user", str(node))
        return node

    def scrub_doc(self, doc: dict) -> dict:
        """Recurse into EVERY string leaf and key (no field is assumed public),
        replacing known-private values wherever they appear in free text."""
        self.learn(doc)
        return self._walk(doc, "", True)  # type: ignore[return-value]


# ---- publish re-scan ---------------------------------------------------------
# Shares no pattern with the scrub (only the key lists and _NOT_SERVER), so a shape
# the scrub cannot see is not invisible here too. It is stricter on purpose: it
# first undoes quoting and escaping, takes out the pseudonyms the scrub writes, and
# then refuses anything that still has the outline of an identifier, also inside a
# longer word. A refused record is fixed in the REVIEW file, then scrubbed again.
_MARK = "\ue000"  # stands for one pseudonym; a private-use character, not \w
_OURS_RE = re.compile(r"(?:user|host|sid|ip6)-[0-9a-f]{8}|(?:mac|alert)-[0-9a-f]{12}"
                      r"|(?<!\d)198\.1[89]\.\d{1,3}\.\d{1,3}(?!\d)")
_SCAN = tuple((kind, re.compile(rx, re.I)) for kind, rx in (
    ("sid", r"s[-_.:/ ]?1[-_.:/](?:5[-_.:/]21[-_.:/]\d|\d{1,2}(?:[-_.:/]\d{1,10})*[-_.:/]\d{6,10}(?!\d))"),
    ("sid", r"(?<!\d)\d{6,10}([-_])\d{6,10}\1\d{6,10}(?!\d)"),       # a SID without its head
    ("sid", r"01[0-9a-f]{2}0{10}[0-9a-f]{2}15000000[0-9a-f]{8}"),    # a binary SID in hex
    ("mac", r"(?<!\d)[0-9a-f]{1,2}(?::[0-9a-f]{1,2}){5}|(?<!\d)[0-9a-f]{2}([-_.])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}"),
    ("mac", r"(?<![0-9a-f.])[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}(?![0-9a-f]|\.\d)"),
    ("mac", r"(?<![0-9a-f-])(?=\d*[a-f])(?=[a-f]*\d)[0-9a-f]{12}(?![0-9a-f])|0x[0-9a-f]{12}(?![0-9a-f])"),
    ("ipv4", r"(?<!\d)\d{1,3}(?:\.\d{1,3}){3}(?!\d)"),
    ("ipv4", r"(?<!\d)(?<!\d[-_])(?<!s-)(?:1?\d?\d|2[0-4]\d|25[0-5])(?:([-_])(?:1?\d?\d|2[0-4]\d|25[0-5]))"
             r"(?:\1(?:1?\d?\d|2[0-4]\d|25[0-5])){2}(?!\d|[-_]\d)"),
    ("user", r"arn:[\w-]+:[\w-]*:"),  # an AWS ARN
    # an @ between two things of which one is not a pseudonym, text stuck to the
    # local part, and the display name in front of an address
    ("email", rf"[\w.+%'\"!#$&*-]@[\w\[\"{_MARK}]|{_MARK}@[\w\"]|[\w.+%!#$*?~^-]{_MARK}@|[\w\"'.)]\s*<{_MARK}@"),
    ("host", r"[^\W_][-_]*\.(?:xn--[\w-]+|[^\W\d_]{2,})(?![^\W_])"),
    ("host", rf"[\w-]\.{_MARK}|{_MARK}\.[^\W\d_]{{2,}}(?![^\W_])"),
    ("host", r"(?:desktop|laptop|minint|win)-(?:(?-i:[A-Z0-9]{6,15})|(?=[a-z]*\d)[a-z0-9]{6,15})(?![^\W_])"),
))
_SCAN_SERVER_RE = re.compile(rf"(?:://|(?<![\w:.%)\]}}$~+\\/{_MARK}-])[\\/]{{2,}})([^\\/\s:\"'<>?#]+)")
_SCAN_PROFILE_RE = re.compile(
    r"(?<![^\W_])(?<!hkey_)(?:users|home|documents and settings)/[\"']*([^/\r\n\"]*)", re.I)
_SCAN_USER_RE = re.compile(
    r"user(?:[ _-]?name)?[\"'/]*\s*[:=]+\s*/*(\"[^\"\r\n]*|'[^'\r\n]*|[^\s\"',;&|<>]*)", re.I)


def _plain(s: str) -> str:
    """``s`` with look-alike characters, URL/HTML/JSON escapes and [.] undone."""
    s = "".join(c for c in unicodedata.normalize("NFKC", s) if unicodedata.category(c) != "Cf")
    for _ in range(3):  # quoted more than once
        s = urllib.parse.unquote(html.unescape(s))
    s = re.sub(r"(?<!\\)\\+u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    return re.sub(r"[\[({]([.:@])[\])}]", r"\1", s)


def _profile_leftover(seg: str) -> bool:
    """Does this path segment after Users/ or home/ still hold (part of) a name?"""
    if seg.startswith(_MARK):
        # "<pseudonym>'Neill", "<pseudonym>, Sean", "<pseudonym> Marie": a name the
        # scrub may have cut. A drive letter after it is the next path.
        rest = re.match(r"(?:[._-]|['\u2019,;]? ?)([^\W_]+)(:?)", seg[1:])
        return bool(rest and not (len(rest.group(1)) == 1 and rest.group(2)))
    if seg[:1].isspace() or re.match(r"%\w+%|\$[\w{]|\{\w+\}|[*.]", seg):
        return False
    if re.match(r"(?:public|default(?: user)?|shared|all users)(?![^\W_])", seg, re.I):
        return False
    return bool(re.search(r"[^\W_]", seg))


def _text_hits(s: str) -> list[str]:
    plain = _OURS_RE.sub(_MARK, _plain(s).replace(_MARK, ""))
    flat = re.sub(r"[\\/]+", "/", plain)  # any number of either separator is one
    hits = [kind for kind, rx in _SCAN for _ in rx.finditer(flat)]
    for m in re.finditer(r"[0-9a-f:]+", flat, re.I):
        groups = [g for g in m.group(0).split(":") if g]
        if (("::" in m.group(0) and any(len(g) in (3, 4) and re.search(r"\d", g) for g in groups))
                or len(groups) >= 8):
            hits.append("ipv6")
    hits += ["profile-path" for m in _SCAN_PROFILE_RE.finditer(flat) if _profile_leftover(m.group(1))]
    hits += ["host" for m in _SCAN_SERVER_RE.finditer(plain)
             if re.match(r"\w", m.group(1)) and m.group(1).lower() not in _NOT_SERVER]
    hits += ["user" for m in _SCAN_USER_RE.finditer(flat)
             if re.search(r"[^\W_]", m.group(1))]
    return hits


def find_private(node: object, path: str = "$", key: str = "", top: bool = True) -> list[str]:
    """Independent re-scan of a SCRUBBED record: returns 'path: kind' hits
    (never the private value itself). publish uses it because a stamp is
    self-declared and must not be trusted on its own."""
    hits: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if top and k in _SAFE_TOP and not isinstance(v, (dict, list)):
                # copied as is by the scrub; a rule id may look like a host name
                hits += [f"{path}.{k}: {h}" for h in _text_hits(str(v)) if h not in ("host", "user")]
                continue
            in_key = _text_hits(str(k))
            hits += [f"{path}.<key>: {h}" for h in in_key]
            hits += find_private(v, f"{path}.{'<key>' if in_key else k}", str(k).lower(), False)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            hits += find_private(v, f"{path}[{i}]", key, False)
    elif isinstance(node, str) and node:
        if key == "alert_id":
            if not _ALERT_PSEUDO_RE.match(node):
                hits.append(f"{path}: alert_id not pseudonymised")
        elif key in _NAME_KEYS:
            if not _PSEUDO_RE.match(node):
                hits.append(f"{path}: name field not pseudonymised")
        elif _is_sid_key(key) and not _PSEUDO_RE.match(node):
            if not re.fullmatch(r"S-1(?:-\d{1,5})+", node, re.I) or node.upper().startswith("S-1-5-21-"):
                hits.append(f"{path}: sid field not pseudonymised")
        else:
            hits += [f"{path}: {h}" for h in _text_hits(node)]
    elif key in _NAME_KEYS and isinstance(node, (int, float)) and not isinstance(node, bool):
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


def scrub_file(src: Path, dst_dir: Path, scrubber: Scrubber) -> Path:
    """Scrub a JSONL file line by line; every output line is stamped."""
    recs = read_jsonl_strict(src)
    scrubbed = [_stamp(scrubber.scrub_doc(_label_view(r))) for r in recs]
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / src.name
    dst.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in scrubbed),
                   encoding="utf-8", newline="\n")
    return dst


def is_scrubbed(doc: dict) -> bool:
    """Stamp present AND digest consistent (integrity only, not authenticity)."""
    return bool(doc.get("scrubbed") is True and isinstance(doc.get("scrub_digest"), str)
                and _stamp(doc)["scrub_digest"] == doc["scrub_digest"])


def publish_dir(src_dir: Path, dst_dir: Path) -> int:
    """Copy scrubbed files only. Validates EVERY line of EVERY file first
    (stamp + digest + independent private-value re-scan), then copies."""
    if not src_dir.is_dir():
        raise NotADirectoryError(str(src_dir))
    files = [p for p in sorted(src_dir.iterdir()) if p.is_file() and p.suffix != ".lock"]
    checked: list[tuple[str, bytes]] = []
    for nr, path in enumerate(files, 1):
        named = [h for h in _text_hits(path.stem) if h != "host"]
        if named:
            raise ValueError(f"file {nr} of {len(files)}: the file NAME looks private - the lane "
                             f"refuses to publish ({'; '.join(named[:5])})")
        try:
            recs = read_jsonl_strict(path)
            # publish what is scanned below, not the file text: a repeated JSON key
            # would keep a value there that no reader and no scan ever sees
            checked.append((path.name, "".join(
                json.dumps(rec, ensure_ascii=False) + "\n" for rec in recs).encode("utf-8")))
        except (ValueError, OSError) as exc:
            raise ValueError(f"{path.name}: unreadable/not JSONL ({exc})") from exc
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
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name, payload in checked:
        (dst_dir / name).write_bytes(payload)
    return len(files)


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
            scrub_file(path, args.out, scr)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"scrubbed {len(srcs)} file(s) -> {args.out} (skipped non-.jsonl: {len(skipped)}; "
          f"secret {'from file' if secret else 'random per run, not stored'})")
    return 0


def cmd_publish(args) -> int:
    try:
        ensure_ignored(args.dst, is_dir=True)
        n = publish_dir(args.src, args.dst)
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

    p = sub.add_parser("publish", help="copy scrubbed files, refuse anything else")
    p.add_argument("--src", type=Path, default=REAL / "out" / "scrubbed")
    p.add_argument("--dst", type=Path, default=REAL / "out" / "published")
    p.set_defaults(fn=cmd_publish)
    return ap


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
